"""Scan worker: a separate process that runs one job at a time from the database queue."""

import logging
import signal
import threading
import time
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from . import __version__, logs
from .config import get_settings
from .db import SessionLocal, utcnow
from .discovery.scanner import run_job
from .intel.refresh import refresh
from .models import Notification, ScanEvent, ScanJob, ServiceHeartbeat
from .scheduler import get_scheduler
from .store import audit, expire_evidence

log = logging.getLogger("kavachsetu.worker")
HEARTBEAT_STALE_SECONDS = 20
JOB_STALE_SECONDS = 60


def beat(db: Session, state: str) -> None:
    db.merge(ServiceHeartbeat(name="worker", at=utcnow(), detail={"state": state, "version": __version__}))
    db.commit()


def recover_interrupted(db: Session) -> int:
    """Jobs whose worker died become `interrupted`. They are never restarted automatically."""
    cutoff = utcnow() - timedelta(seconds=JOB_STALE_SECONDS)
    stale = [
        job
        for job in db.scalars(select(ScanJob).where(ScanJob.status.in_(("running", "paused"))))
        if (job.heartbeat_at or job.created_at) < cutoff
    ]
    for job in stale:
        job.status, job.finished_at = "interrupted", utcnow()
        job.stop_reason = "WORKER_LOST: the worker stopped before this job finished"
        db.add(ScanEvent(scan_job_id=job.id, kind="interrupted", message=job.stop_reason))
        audit(
            db,
            actor="scan-worker",
            actor_type="worker",
            action="scan.interrupted",
            object_type="scan_job",
            object_id=job.id,
            organisation_id=job.organisation_id,
            outcome="failure",
            summary=job.stop_reason,
        )
    db.commit()
    return len(stale)


def claim(db: Session) -> ScanJob | None:
    job_id = db.scalar(select(ScanJob.id).where(ScanJob.status == "queued").order_by(ScanJob.created_at).limit(1))
    if job_id is None:
        return None
    now = utcnow()
    # Compare-and-set: a second worker that read the same id matches no row.
    won = db.scalar(
        update(ScanJob)
        .where(ScanJob.id == job_id, ScanJob.status == "queued")
        .values(status="running", started_at=now, heartbeat_at=now)
        .returning(ScanJob.id)
    )
    db.commit()
    return db.get(ScanJob, job_id, populate_existing=True) if won else None


def process_one(db: Session, **client_options: Any) -> ScanJob | None:
    job = claim(db)
    if job is None:
        return None
    log.info("job started", extra={"job_id": job.id, "event": "job.started"})
    run_job(db, job, **client_options)
    refresh(db, job.organisation_id)
    if job.status in ("stopped", "failed", "interrupted"):
        message = f"Scan {job.status}: {job.stop_reason}"
        db.add(Notification(organisation_id=job.organisation_id, kind="scan", message=message, link=f"/jobs/{job.id}"))
    audit(
        db,
        actor="scan-worker",
        actor_type="worker",
        action=f"scan.{job.status}",
        object_type="scan_job",
        object_id=job.id,
        organisation_id=job.organisation_id,
        outcome="success" if job.status == "completed" else "failure",
        summary=f"{job.profile} used {job.request_count} requests",
        reason=job.stop_reason,
    )
    db.commit()
    log.info("job finished", extra={"job_id": job.id, "event": "job.finished", "outcome": job.status})
    return job


def housekeeping(db: Session) -> None:
    removed = expire_evidence(db, get_settings().evidence_retention_days)
    if removed:
        summary = f"Removed the content of {removed} old evidence records"
        audit(
            db,
            actor="scan-worker",
            actor_type="worker",
            action="evidence.expired",
            object_type="evidence",
            object_id="retention",
            summary=summary,
        )
    db.commit()


def main() -> None:
    logs.configure(get_settings().log_level)
    stopping = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stopping.set())
    state = {"now": "idle"}

    def keep_beating() -> None:
        while not stopping.wait(5):
            try:
                with SessionLocal() as session:
                    beat(session, state["now"])
            except SQLAlchemyError:
                log.warning("heartbeat could not be written")

    with SessionLocal() as db:
        recover_interrupted(db)
        beat(db, "idle")
    threading.Thread(target=keep_beating, daemon=True).start()
    log.info("worker ready")
    last_recovery = time.monotonic()
    last_cleanup = float("-inf")
    while not stopping.is_set():
        worked = None
        try:
            with SessionLocal() as db:
                get_scheduler().run_due(db)
                state["now"] = "busy"
                worked = process_one(db)
                if time.monotonic() - last_recovery > 30:
                    recover_interrupted(db)
                    last_recovery = time.monotonic()
                if time.monotonic() - last_cleanup > 86_400:
                    housekeeping(db)
                    last_cleanup = time.monotonic()
        except SQLAlchemyError:
            # A full disk or a lost database must not end the worker; the job is recovered as interrupted later.
            log.exception("database error; retrying")
            stopping.wait(5)
        state["now"] = "idle"
        if worked is None:
            stopping.wait(1)
    with SessionLocal() as db:
        beat(db, "stopped")
    log.info("worker stopped")


if __name__ == "__main__":
    main()
