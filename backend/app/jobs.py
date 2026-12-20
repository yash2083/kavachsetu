"""Planning, queueing and scheduling of scans. People and the scheduler pass through the same checks."""

import random
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import utcnow
from .discovery.client import emergency_stop_engaged
from .discovery.scanner import scope_roots
from .models import AssessmentApproval, Notification, ScanEvent, ScanJob, Schedule, Scope, new_id
from .scope_guard import PROFILES, check_profile, check_request, check_scope_state
from .store import audit

ACTIVE_STATES = ("queued", "running", "paused")
SCHEDULER = "scheduler"
# These end states mean that the target or the approval needs a person before anything runs again.
HOLD_CODES = ("BLOCKED_", "CIRCUIT_", "APPROVAL_", "SCOPE_NOT_ACTIVE", "ASSESSMENT_DISABLED", "CATEGORY_")
MAX_FAILURES = 3


class Refused(Exception):
    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code, self.reason = code, reason


def plan(db: Session, scope: Scope, profile: str) -> dict[str, Any]:
    """The exact targets and the guard's verdict. Sends nothing."""
    now = utcnow()
    approval = db.get(AssessmentApproval, scope.approval_id) if scope.approval_id else None
    verdict = check_scope_state(scope, now, emergency_stop_engaged(db), approval=approval)
    if verdict.allowed:
        verdict = check_profile(scope, profile)
    targets = []
    if verdict.allowed:
        for url in scope_roots(scope):
            result = check_request(scope, url, method="GET", category="http_metadata", now=now, approval=approval)
            if not result.allowed:
                verdict = result
            targets.append(
                {"url": url, "allowed": result.allowed, "code": result.code}
                | {"reason": result.reason, "address": result.pinned_ip}
            )
    optional = ["dns_lookup"] if "dns_lookup" in scope.allowed_categories and get_settings().dns_server else []
    return {
        "allowed": verdict.allowed,
        "code": verdict.code,
        "reason": verdict.reason,
        "targets": targets,
        "profile": profile,
        "categories": [*PROFILES.get(profile, ()), *optional] if verdict.allowed else [],
    }


def limits(scope: Scope) -> dict[str, Any]:
    settings = get_settings()
    return {
        "max_requests_per_job": scope.max_requests_per_job,
        "max_requests_per_day": scope.max_requests_per_day,
        "max_concurrency": scope.max_concurrency,
        "min_delay_ms": scope.min_delay_ms,
        "max_depth": scope.max_depth,
        "timeout_seconds": settings.request_timeout_seconds,
        "stop_conditions": [
            "first 403 or 429 response",
            "5 consecutive server errors",
            "3 consecutive connection failures",
            f"3 consecutive responses slower than {settings.latency_stop_seconds:g} s",
            "approval expiry, kill switch or emergency stop",
        ],
    }


def queue(
    db: Session,
    scope: Scope,
    profile: str,
    actor: str,
    *,
    actor_type: str = "human",
    key: str | None = None,
    retry_of: str | None = None,
    correlation_id: str = "",
) -> ScanJob:
    """Create one queued job, or raise Refused. The refusal is audited and committed."""
    verdict = plan(db, scope, profile)
    who: dict[str, Any] = {"actor": actor, "actor_type": actor_type, "organisation_id": scope.organisation_id}
    if not verdict["allowed"]:
        audit(
            db,
            action="scan.denied",
            object_type="scope",
            object_id=scope.id,
            summary=f"{profile[:40]} refused: {verdict['code']}",
            outcome="denied",
            reason=verdict["reason"],
            correlation_id=correlation_id,
            **who,
        )
        db.commit()
        raise Refused(verdict["code"], verdict["reason"])
    busy = select(ScanJob.id).where(ScanJob.scope_id == scope.id, ScanJob.status.in_(ACTIVE_STATES))
    if db.scalar(busy):
        raise Refused("JOB_ALREADY_ACTIVE", "This scope already has a queued, running or paused job")
    job = ScanJob(
        id=new_id(),
        organisation_id=scope.organisation_id,
        scope_id=scope.id,
        profile=profile,
        requested_by=actor,
        idempotency_key=key,
        retry_of=retry_of,
        synthetic_lab=scope.scope_type == "LAB",
        scope_snapshot={
            "name": scope.name,
            "scope_type": scope.scope_type,
            "targets": [t["url"] for t in verdict["targets"]],
            "addresses": [t["address"] for t in verdict["targets"]],
            "categories": verdict["categories"],
            "authorisation_reference": scope.authorisation_reference,
            "authorising_contact": scope.authorising_contact,
            "expires_at": scope.expires_at.isoformat(),
            "decision": verdict["code"],
            "limits": limits(scope),
        },
    )
    db.add(job)
    db.flush()
    db.add(ScanEvent(scan_job_id=job.id, kind="queued", message=f"Queued by {actor}"))
    audit(
        db,
        action="scan.queued",
        object_type="scan_job",
        object_id=job.id,
        summary=f"{profile} on {scope.name}",
        reason=f"Reference {scope.authorisation_reference}",
        correlation_id=correlation_id,
        **who,
    )
    db.commit()
    return job


# --- schedule ------------------------------------------------------------------------------------------


def _quiet_until(moment: datetime, start: str, end: str) -> datetime:
    """Move a time that falls in quiet hours (UTC) to the end of those hours."""
    if not start or not end:
        return moment
    clock = moment.strftime("%H:%M")
    inside = start <= clock < end if start <= end else clock >= start or clock < end
    if not inside:
        return moment
    hour, minute = map(int, end.split(":"))
    finish = moment.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return finish if finish > moment else finish + timedelta(days=1)


def next_run(schedule: Schedule, after: datetime) -> datetime:
    jitter = timedelta(seconds=random.uniform(0, schedule.jitter_minutes * 60))  # noqa: S311 - load spreading
    return _quiet_until(
        after + timedelta(hours=schedule.interval_hours) + jitter, schedule.quiet_start, schedule.quiet_end
    )


def _hold(db: Session, schedule: Schedule, reason: str) -> None:
    schedule.hold_reason = schedule.last_outcome = reason
    db.add(
        Notification(
            organisation_id=schedule.organisation_id,
            kind="schedule",
            message=f"A schedule is on hold: {reason}",
            link="/monitoring",
        )
    )
    audit(
        db,
        actor=SCHEDULER,
        actor_type="worker",
        action="schedule.held",
        object_type="schedule",
        object_id=schedule.id,
        organisation_id=schedule.organisation_id,
        outcome="denied",
        summary=reason,
    )


def _settle(db: Session, schedule: Schedule) -> bool:
    """Read the result of the previous run. Returns False while it is still running."""
    job = db.get(ScanJob, schedule.last_job_id, populate_existing=True) if schedule.last_job_id else None
    if job is None:
        return True
    if job.status in ACTIVE_STATES:
        return False
    outcome = job.stop_reason or job.status
    if schedule.last_outcome == outcome:
        return True
    schedule.last_outcome = outcome
    if job.status == "completed":
        schedule.failures = 0
        return True
    if outcome.startswith(HOLD_CODES):
        _hold(db, schedule, outcome)
        return True
    schedule.failures += 1
    if schedule.failures >= MAX_FAILURES:
        _hold(db, schedule, f"{schedule.failures} runs in a row did not complete. Last: {outcome}")
    return True


def tick(db: Session, now: datetime | None = None) -> list[ScanJob]:
    """Queue every due run once. A missed period produces one run, not a burst."""
    now = now or utcnow()
    started = []
    enabled = select(Schedule).where(Schedule.enabled.is_(True), Schedule.hold_reason == "")
    for schedule in db.scalars(enabled.order_by(Schedule.next_run_at)).all():
        if not _settle(db, schedule) or schedule.hold_reason or schedule.next_run_at > now:
            continue
        wait = _quiet_until(now, schedule.quiet_start, schedule.quiet_end)
        if wait > now:
            schedule.next_run_at, schedule.last_outcome = wait, "Waiting for quiet hours to end"
            continue
        scope = db.get_one(Scope, schedule.scope_id)
        try:
            job = queue(db, scope, schedule.profile, SCHEDULER, actor_type="worker")
        except Refused as refusal:
            reason = f"{refusal.code}: {refusal.reason}"
            if refusal.code.startswith(HOLD_CODES):
                _hold(db, schedule, reason)
            else:
                schedule.last_outcome, schedule.next_run_at = reason, now + timedelta(minutes=30)
            continue
        schedule.last_job_id, schedule.last_run_at, schedule.last_outcome = job.id, now, ""
        schedule.next_run_at = next_run(schedule, now)
        started.append(job)
    db.commit()
    return started
