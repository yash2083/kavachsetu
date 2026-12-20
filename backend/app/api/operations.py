"""Authentication, scopes, scan control, imports and the emergency stop."""

import json
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import jobs
from ..config import get_settings
from ..db import get_db, utcnow
from ..discovery.client import emergency_stop_engaged, requests_last_day
from ..discovery.ct_adapter import CtLookupError, fetch_ct_logs
from ..importers import (
    ImportRejected,
    import_certificates,
    import_dns_records,
    import_indicators,
    import_networks,
    import_openapi,
    import_seed,
)
from ..intel.refresh import refresh
from ..models import (
    AgentRun,
    AssessmentApproval,
    Asset,
    ControlFlag,
    Membership,
    Organisation,
    ScanEvent,
    ScanJob,
    ScanSnapshot,
    Scope,
    User,
    new_id,
)
from ..scope_guard import (
    APPROVAL_CHECKLIST_ITEMS,
    AUTHORISED_ASSESSMENT_AVAILABLE,
    OPERATING_MODES,
    approval_digest,
    check_approval_record,
    check_scope_state,
)
from ..store import audit
from . import schemas as s
from .deps import (
    COOKIE,
    ROLES,
    ApiError,
    Context,
    check_throttle,
    context,
    create_session,
    member_org,
    not_found,
    record_failure,
    require,
    verify_password,
)
from .listing import Paging, paginate

router = APIRouter(prefix="/api/v1")
# A block, instability or exhausted approval needs an operator decision, not a retry button.
RETRYABLE = ("WORKER_LOST", "INTERNAL_ERROR", "NO_RESPONSE", "OPERATOR_STOP")


# --- sessions --------------------------------------------------------------------------------


def _session_out(user: User, session: Any) -> s.SessionOut:
    return s.SessionOut(
        username=user.username,
        role=user.role,
        permissions=sorted(ROLES.get(user.role, set())),
        csrf_token=session.csrf_token,
        expires_at=session.expires_at,
    )


@router.post("/auth/login")
def login(body: s.LoginIn, request: Request, response: Response, db: Session = Depends(get_db)) -> s.SessionOut:
    address = request.client.host if request.client else "unknown"
    keys = [f"user:{body.username.lower()}", f"ip:{address}"]
    check_throttle(db, keys)
    user = db.scalar(select(User).where(User.username == body.username))
    ok = verify_password(user, body.password)
    audit(
        db,
        actor=body.username[:100],
        action="auth.login",
        object_type="user",
        object_id=user.id if user and ok else "unknown",
        outcome="success" if ok else "denied",
        summary="Signed in" if ok else "Sign-in rejected",
        correlation_id=request.state.correlation_id,
    )
    if not ok or user is None:
        record_failure(db, keys)
        db.commit()
        raise ApiError(401, "LOGIN_FAILED", "The username or password is incorrect")
    token, session = create_session(db, user)
    db.commit()
    settings = get_settings()
    response.set_cookie(
        COOKIE,
        token,
        max_age=settings.session_hours * 3600,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        path="/",
    )
    return _session_out(user, session)


@router.get("/auth/session")
def current_session(ctx: Context = Depends(context)) -> s.SessionOut:
    return _session_out(ctx.user, ctx.session)


@router.post("/auth/logout", status_code=204)
def logout(response: Response, ctx: Context = Depends(context)) -> None:
    ctx.audit("auth.logout", "user", ctx.user.id, "Signed out")
    ctx.db.delete(ctx.session)
    ctx.db.commit()
    response.delete_cookie(COOKIE, path="/")


@router.post("/auth/reauthenticate", status_code=204)
def reauthenticate(body: s.PasswordIn, ctx: Context = Depends(context)) -> None:
    keys = [f"user:{ctx.user.username.lower()}"]
    check_throttle(ctx.db, keys)
    ok = verify_password(ctx.user, body.password)
    ctx.audit(
        "auth.reauthenticate",
        "user",
        ctx.user.id,
        "Password confirmed" if ok else "Password confirmation rejected",
        outcome="success" if ok else "denied",
    )
    if not ok:
        record_failure(ctx.db, keys)
        ctx.db.commit()
        raise ApiError(403, "REAUTH_FAILED", "The password is incorrect")
    ctx.session.reauth_at = utcnow()
    ctx.db.commit()


def _org_out(org: Organisation) -> s.OrganisationOut:
    out = s.OrganisationOut.model_validate(org)
    out.operating_mode = OPERATING_MODES.get(org.data_mode, org.data_mode)
    return out


@router.get("/organisations")
def organisations(ctx: Context = Depends(context)) -> list[s.OrganisationOut]:
    rows = ctx.db.scalars(
        select(Organisation)
        .join(Membership, Membership.organisation_id == Organisation.id)
        .where(Membership.user_id == ctx.user.id)
        .order_by(Organisation.created_at)
    )
    return [_org_out(r) for r in rows]


@router.post("/organisations", status_code=201)
def create_organisation(
    body: s.OrganisationIn, ctx: Context = Depends(require("scope.manage", recent_login=True))
) -> s.OrganisationOut:
    """Create an additional workspace (LOCAL_LAB, PUBLIC_SEED, or AUTHORISED_ASSESSMENT)."""
    if get_settings().hosted:
        raise ApiError(403, "HOSTED_ENVIRONMENT", "New workspaces cannot be created in the hosted demo")
    if ctx.db.scalar(select(Organisation.id).where(Organisation.name == body.name)):
        raise ApiError(409, "DUPLICATE_NAME", "A workspace with that name already exists")
    org = Organisation(id=new_id(), name=body.name, description=body.description, data_mode=body.data_mode)
    ctx.db.add(org)
    ctx.db.flush()
    for user_id in ctx.db.scalars(select(User.id)):
        ctx.db.merge(Membership(user_id=user_id, organisation_id=org.id))
    ctx.audit(
        "organisation.created",
        "organisation",
        org.id,
        f"{org.name} ({OPERATING_MODES.get(org.data_mode, org.data_mode)})",
        organisation_id=org.id,
    )
    ctx.db.commit()
    return _org_out(org)


# --- P3-J two-person assessment approvals ----------------------------------------------------


def _approval_out(row: AssessmentApproval) -> s.ApprovalOut:
    out = s.ApprovalOut.model_validate(row)
    verdict = check_approval_record(row, None, utcnow())
    out.valid, out.validity_code, out.validity_reason = verdict.allowed, verdict.code, verdict.reason
    return out


def _get_approval(ctx: Context, org: Organisation, approval_id: str) -> AssessmentApproval:
    row = ctx.db.get(AssessmentApproval, approval_id)
    if row is None or row.organisation_id != org.id:
        raise not_found("Approval")
    return row


@router.get("/organisations/{org_id}/approvals")
def list_approvals(org_id: str, ctx: Context = Depends(context)) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    settings = get_settings()
    rows = ctx.db.scalars(
        select(AssessmentApproval)
        .where(AssessmentApproval.organisation_id == org.id)
        .order_by(AssessmentApproval.created_at.desc())
    )
    return {
        "server_enabled": (AUTHORISED_ASSESSMENT_AVAILABLE or settings.authorised_assessment_enabled)
        and not settings.hosted,
        "hosted": settings.hosted,
        "checklist_items": list(APPROVAL_CHECKLIST_ITEMS),
        "items": [_approval_out(r).model_dump() for r in rows],
    }


@router.post("/organisations/{org_id}/approvals", status_code=201)
def request_approval(
    org_id: str,
    body: s.ApprovalIn,
    ctx: Context = Depends(require("approval.request", recent_login=True)),
) -> s.ApprovalOut:
    """Create a pending P3-J approval record. Requires a DIFFERENT reviewer to approve it."""
    org = member_org(org_id, ctx)
    if org.data_mode != "AUTHORISED_ASSESSMENT":
        raise ApiError(
            409,
            "WRONG_WORKSPACE_MODE",
            "External assessment approvals belong in an AUTHORISED_ASSESSMENT workspace, never Public Seed or Lab.",
        )
    data = body.model_dump()
    data["hosts"] = [h.model_dump() for h in body.hosts]
    data["checklist"] = {k: body.checklist[k].strip() for k in APPROVAL_CHECKLIST_ITEMS}
    row = AssessmentApproval(
        id=new_id(),
        organisation_id=org.id,
        status="pending_second_approval",
        requested_by=ctx.user.username,
        requested_by_role=ctx.user.role,
        requested_at=utcnow(),
        **data,
    )
    row.document_hash = approval_digest(row)
    ctx.db.add(row)
    ctx.audit(
        "approval.requested",
        "approval",
        row.id,
        f"{row.name}: {', '.join(h['host'] for h in row.hosts)} ({row.reference})",
        organisation_id=org.id,
        reason=f"Pending second-person approval; expires {row.expires_at.date().isoformat()}",
    )
    ctx.db.commit()
    return _approval_out(row)


@router.post("/organisations/{org_id}/approvals/{approval_id}/decide")
def decide_approval(
    org_id: str,
    approval_id: str,
    body: s.ApprovalDecisionIn,
    ctx: Context = Depends(require("approval.approve", recent_login=True)),
) -> s.ApprovalOut:
    org = member_org(org_id, ctx)
    row = _get_approval(ctx, org, approval_id)
    if row.status != "pending_second_approval":
        raise ApiError(409, "INVALID_STATE", f"Approval is already {row.status}")
    if body.decision == "approved" and row.requested_by == ctx.user.username:
        ctx.audit(
            "approval.self_approval_denied",
            "approval",
            row.id,
            f"{ctx.user.username} attempted to self-approve {row.name}",
            organisation_id=org.id,
            outcome="denied",
            reason=body.reason,
        )
        ctx.db.commit()
        raise ApiError(403, "SELF_APPROVAL_FORBIDDEN", "A different reviewer must approve this request")
    if row.document_hash != approval_digest(row):
        raise ApiError(409, "APPROVAL_HASH_MISMATCH", "Approval parameters no longer match the signed hash")
    row.status = body.decision
    row.approved_by = ctx.user.username
    row.approved_by_role = ctx.user.role
    row.approved_at = utcnow()
    row.decision_reason = body.reason
    ctx.audit(
        f"approval.{body.decision}",
        "approval",
        row.id,
        f"{body.decision} {row.name} ({row.reference})",
        organisation_id=org.id,
        reason=body.reason,
    )
    ctx.db.commit()
    return _approval_out(row)


@router.post("/organisations/{org_id}/approvals/{approval_id}/revoke")
def revoke_approval(
    org_id: str,
    approval_id: str,
    body: s.ReasonIn,
    ctx: Context = Depends(require("approval.revoke")),
) -> s.ApprovalOut:
    """Immediately revoke an approval and kill-switch + revoke every linked scope."""
    org = member_org(org_id, ctx)
    row = _get_approval(ctx, org, approval_id)
    if row.status == "revoked":
        raise ApiError(409, "ALREADY_REVOKED", "This approval was already revoked")
    row.status = "revoked"
    row.revoked_by = ctx.user.username
    row.revoked_at = utcnow()
    row.revoke_reason = body.reason
    linked = ctx.db.scalars(select(Scope).where(Scope.approval_id == row.id)).all()
    for scope in linked:
        scope.kill_switch = True
        scope.status = "revoked"
    ctx.audit(
        "approval.revoked",
        "approval",
        row.id,
        f"Revoked {row.name} and halted {len(linked)} linked scope(s)",
        organisation_id=org.id,
        reason=body.reason,
    )
    ctx.db.commit()
    return _approval_out(row)


@router.post("/organisations/{org_id}/approvals/{approval_id}/create-scope", status_code=201)
def create_scope_from_approval(
    org_id: str,
    approval_id: str,
    ctx: Context = Depends(require("scope.manage", recent_login=True)),
) -> s.ScopeOut:
    """Create a scope bounded strictly by a valid, unexpired, two-person approved P3-J record."""
    org = member_org(org_id, ctx)
    row = _get_approval(ctx, org, approval_id)
    verdict = check_approval_record(row, None, utcnow())
    if not verdict.allowed:
        ctx.audit(
            "scope.denied",
            "approval",
            row.id,
            f"Refused scope from approval {row.name}: {verdict.code}",
            organisation_id=org.id,
            outcome="denied",
            reason=verdict.reason,
        )
        ctx.db.commit()
        raise ApiError(409, verdict.code, verdict.reason)
    scope = Scope(
        id=new_id(),
        organisation_id=org.id,
        approval_id=row.id,
        name=row.name,
        scope_type=row.scope_type,
        hosts=row.hosts,
        approved_ips=row.approved_ips,
        ports=row.ports,
        url_prefixes=row.url_prefixes,
        prohibited_paths=row.prohibited_paths,
        allowed_methods=row.allowed_methods,
        allowed_categories=row.allowed_categories,
        max_requests_per_job=row.max_requests_per_job,
        max_requests_per_day=row.max_requests_per_day,
        max_concurrency=1,
        min_delay_ms=row.min_delay_ms,
        max_depth=row.max_depth,
        window_start=row.window_start,
        window_end=row.window_end,
        starts_at=row.starts_at,
        expires_at=row.expires_at,
        authorising_contact=row.emergency_contact,
        authorisation_reference=row.reference,
        status="active",
        kill_switch=False,
    )
    ctx.db.add(scope)
    ctx.audit(
        "scope.created_from_approval",
        "scope",
        scope.id,
        f"{scope.name} linked to approval {row.reference}",
        organisation_id=org.id,
        reason=f"Requested by {row.requested_by}, approved by {row.approved_by}",
    )
    ctx.db.commit()
    return _scope_out(ctx, scope)


# --- scopes ----------------------------------------------------------------------------------


def _scope(ctx: Context, org: Organisation, scope_id: str) -> Scope:
    scope = ctx.db.get(Scope, scope_id)
    if scope is None or scope.organisation_id != org.id:
        raise not_found("Scope")
    return scope


def _scope_out(ctx: Context, scope: Scope) -> s.ScopeOut:
    out = s.ScopeOut.model_validate(scope)
    approval = ctx.db.get(AssessmentApproval, scope.approval_id) if scope.approval_id else None
    state = check_scope_state(scope, utcnow(), emergency_stop_engaged(ctx.db), approval=approval)
    out.permitted, out.state_code, out.state_reason = state.allowed, state.code, state.reason
    out.requests_last_day = requests_last_day(ctx.db, scope.id)
    return out


@router.get("/organisations/{org_id}/scopes")
def list_scopes(org_id: str, ctx: Context = Depends(context)) -> list[s.ScopeOut]:
    org = member_org(org_id, ctx)
    rows = ctx.db.scalars(select(Scope).where(Scope.organisation_id == org.id).order_by(Scope.created_at.desc()))
    return [_scope_out(ctx, r) for r in rows]


@router.post("/organisations/{org_id}/scopes", status_code=201)
def create_scope(
    org_id: str, body: s.ScopeIn, ctx: Context = Depends(require("scope.manage", recent_login=True))
) -> s.ScopeOut:
    org = member_org(org_id, ctx)
    if org.data_mode != "LOCAL_LAB":
        raise ApiError(
            409, "WORKSPACE_IS_PASSIVE", "This workspace holds public records. Lab scopes belong in the lab."
        )
    scope = Scope(id=new_id(), organisation_id=org.id, **body.model_dump())
    ctx.db.add(scope)
    ctx.audit(
        "scope.created",
        "scope",
        scope.id,
        f"{scope.name}: {', '.join(h['host'] for h in scope.hosts)} ports {scope.ports}",
        organisation_id=org.id,
        reason=f"Reference {body.authorisation_reference}",
    )
    ctx.db.commit()
    return _scope_out(ctx, scope)


@router.post("/organisations/{org_id}/scopes/{scope_id}/kill-switch")
def scope_kill_switch(
    org_id: str, scope_id: str, body: s.KillSwitchIn, ctx: Context = Depends(require("scope.manage"))
) -> s.ScopeOut:
    org = member_org(org_id, ctx)
    scope = _scope(ctx, org, scope_id)
    scope.kill_switch = body.enabled
    verb = "engaged" if body.enabled else "released"
    ctx.audit(
        f"scope.kill_switch_{verb}",
        "scope",
        scope.id,
        f"Kill switch {verb} for {scope.name}",
        organisation_id=org.id,
        reason=body.reason,
    )
    ctx.db.commit()
    return _scope_out(ctx, scope)


@router.post("/organisations/{org_id}/scopes/{scope_id}/revoke")
def revoke_scope(
    org_id: str, scope_id: str, body: s.ReasonIn, ctx: Context = Depends(require("scope.manage"))
) -> s.ScopeOut:
    """Revocation is final. Re-approving means creating a new scope, which keeps history honest."""
    org = member_org(org_id, ctx)
    scope = _scope(ctx, org, scope_id)
    scope.status = "revoked"
    ctx.audit(
        "scope.revoked",
        "scope",
        scope.id,
        f"Revoked {scope.name}",
        organisation_id=org.id,
        reason=body.reason,
    )
    ctx.db.commit()
    return _scope_out(ctx, scope)


@router.get("/controls/emergency-stop")
def emergency_status(ctx: Context = Depends(context)) -> dict[str, bool]:
    return {"enabled": emergency_stop_engaged(ctx.db)}


@router.post("/controls/emergency-stop")
def emergency_stop(body: s.KillSwitchIn, ctx: Context = Depends(require("emergency.stop"))) -> dict[str, bool]:
    if not body.enabled and not ctx.can("emergency.release"):
        raise ApiError(403, "FORBIDDEN", "Only a platform administrator can release the emergency stop")
    ctx.db.merge(ControlFlag(name="emergency_stop", enabled=body.enabled, updated_at=utcnow()))
    cancelled = 0
    if body.enabled:
        for job in ctx.db.scalars(select(ScanJob).where(ScanJob.status == "queued")):
            job.status, job.control, job.finished_at = "stopped", "stop", utcnow()
            job.stop_reason = "EMERGENCY_STOP: The global emergency stop was engaged"
            ctx.db.add(ScanEvent(scan_job_id=job.id, kind="stopped", message=job.stop_reason))
            cancelled += 1
        for run in ctx.db.scalars(select(AgentRun).where(AgentRun.status.in_(("queued", "running")))):
            run.status, run.finished_at = "cancelled", utcnow()
            run.stop_reason = "EMERGENCY_STOP: The global emergency stop was engaged"
            cancelled += 1
    verb = "engaged" if body.enabled else "released"
    ctx.audit(
        f"emergency_stop.{verb}",
        "control",
        "emergency_stop",
        f"Emergency stop {verb}; {cancelled} queued jobs stopped",
        reason=body.reason,
    )
    ctx.db.commit()
    return {"enabled": body.enabled}


# --- scans -----------------------------------------------------------------------------------


def _job_out(job: ScanJob) -> s.JobOut:
    out = s.JobOut.model_validate(job)
    out.retryable = job.status in ("failed", "interrupted", "cancelled") and job.stop_reason.startswith(RETRYABLE)
    return out


@router.post("/organisations/{org_id}/scans/preview")
def preview_scan(org_id: str, body: s.ScanIn, ctx: Context = Depends(require("scan.control"))) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    scope = _scope(ctx, org, body.scope_id)
    return jobs.plan(ctx.db, scope, body.profile) | {
        "scope_name": scope.name,
        "authorisation_reference": scope.authorisation_reference,
        "expires_at": scope.expires_at,
        "limits": jobs.limits(scope),
    }


def _queue(ctx: Context, scope: Scope, profile: str, key: str | None, retry_of: str | None) -> ScanJob:
    try:
        return jobs.queue(
            ctx.db, scope, profile, ctx.user.username, key=key, retry_of=retry_of, correlation_id=ctx.correlation_id
        )
    except jobs.Refused as exc:
        status = 409 if exc.code == "JOB_ALREADY_ACTIVE" else 403
        raise ApiError(status, exc.code, exc.reason) from exc


@router.post("/organisations/{org_id}/scans", status_code=201)
def start_scan(
    org_id: str,
    body: s.ScanIn,
    response: Response,
    ctx: Context = Depends(require("scan.control")),
    idempotency_key: str | None = Header(default=None, max_length=100),
) -> s.JobOut:
    org = member_org(org_id, ctx)
    same_key = select(ScanJob).where(ScanJob.organisation_id == org.id, ScanJob.idempotency_key == idempotency_key)
    if idempotency_key and (existing := ctx.db.scalar(same_key)):
        response.status_code = 200
        return _job_out(existing)
    scope = _scope(ctx, org, body.scope_id)
    try:
        return _job_out(_queue(ctx, scope, body.profile, idempotency_key, None))
    except IntegrityError:
        ctx.db.rollback()
        raced = ctx.db.scalar(same_key)
        if raced is None:
            raise
        response.status_code = 200
        return _job_out(raced)


def _find_job(ctx: Context, org: Organisation, job_id: str) -> ScanJob:
    job = ctx.db.get(ScanJob, job_id)
    if job is None or job.organisation_id != org.id:
        raise not_found("Job")
    return job


@router.get("/organisations/{org_id}/scans")
def list_scans(
    org_id: str,
    paging: Paging = Depends(),
    status: str = Query("", max_length=20),
    profile: str = Query("", max_length=40),
    ctx: Context = Depends(context),
) -> s.Page[s.JobOut]:
    org = member_org(org_id, ctx)
    stmt = select(ScanJob).where(ScanJob.organisation_id == org.id)
    if status:
        stmt = stmt.where(ScanJob.status == status)
    if profile:
        stmt = stmt.where(ScanJob.profile == profile)
    sorts = {
        "created_at": ScanJob.created_at,
        "status": ScanJob.status,
        "profile": ScanJob.profile,
        "request_count": ScanJob.request_count,
    }
    rows, total = paginate(ctx.db, stmt, paging, sorts, "-created_at", ScanJob.id)
    return s.Page(items=[_job_out(r) for r in rows], total=total, page=paging.page, page_size=paging.page_size)


@router.get("/organisations/{org_id}/scans/{job_id}")
def get_scan(org_id: str, job_id: str, ctx: Context = Depends(context)) -> s.JobDetailOut:
    job = _find_job(ctx, member_org(org_id, ctx), job_id)
    events = ctx.db.scalars(
        select(ScanEvent).where(ScanEvent.scan_job_id == job.id).order_by(ScanEvent.created_at).limit(500)
    )
    snapshot = ctx.db.scalar(select(ScanSnapshot).where(ScanSnapshot.scan_job_id == job.id))
    return s.JobDetailOut(
        **_job_out(job).model_dump(),
        scope_snapshot=job.scope_snapshot,
        events=[s.JobEventOut.model_validate(e) for e in events],
        changes=snapshot.changes[:500] if snapshot else [],
        baseline_job_id=snapshot.baseline_job_id if snapshot else None,
    )


@router.post("/organisations/{org_id}/scans/{job_id}/{action}")
def control_scan(org_id: str, job_id: str, action: str, ctx: Context = Depends(require("scan.control"))) -> s.JobOut:
    org = member_org(org_id, ctx)
    job = _find_job(ctx, org, job_id)
    if action == "retry":
        if not _job_out(job).retryable:
            raise ApiError(409, "NOT_RETRYABLE", "This job ended for a reason that needs operator review")
        scope = _scope(ctx, org, job.scope_id or "")
        return _job_out(_queue(ctx, scope, job.profile, None, job.id))
    allowed = {"pause": ("running",), "resume": ("running", "paused"), "stop": jobs.ACTIVE_STATES}
    if action not in allowed:
        raise ApiError(404, "NOT_FOUND", "Unknown job action")
    if job.status not in allowed[action]:
        raise ApiError(409, "INVALID_TRANSITION", f"A {job.status} job cannot be changed with {action}")
    job.control = {"pause": "pause", "resume": "run", "stop": "stop"}[action]
    if action == "stop" and job.status == "queued":
        job.status, job.finished_at = "cancelled", utcnow()
        job.stop_reason = "OPERATOR_STOP: Cancelled before it started"
    ctx.db.add(ScanEvent(scan_job_id=job.id, kind=action, message=f"{action.title()} requested by {ctx.user.username}"))
    ctx.audit(f"scan.{action}", "scan_job", job.id, f"{action} requested", organisation_id=org.id)
    ctx.db.commit()
    return _job_out(job)


# --- passive imports -------------------------------------------------------------------------


@router.post("/organisations/{org_id}/imports/{kind}", status_code=201)
async def passive_import(
    org_id: str,
    kind: str,
    request: Request,
    asset_id: str = Query("", max_length=32),
    ctx: Context = Depends(require("data.import")),
) -> dict[str, Any]:
    """Body is the raw JSON document. Nothing here contacts the named assets."""
    org = member_org(org_id, ctx)
    try:
        text = (await request.body()).decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ApiError(422, "IMPORT_REJECTED", "The file is not UTF-8 text") from exc
    try:
        if kind == "seed":
            result = import_seed(ctx.db, org, text, ctx.user.username)
        elif kind == "certificates":
            result = import_certificates(ctx.db, org, text, ctx.user.username)
        elif kind == "dns":
            result = import_dns_records(ctx.db, org, text, ctx.user.username)
        elif kind == "indicators":
            result = import_indicators(ctx.db, org, text, ctx.user.username)
        elif kind == "networks":
            result = import_networks(ctx.db, org, text, ctx.user.username)
        elif kind == "openapi":
            asset = ctx.db.get(Asset, asset_id)
            if asset is None or asset.organisation_id != org.id:
                raise not_found("Asset")
            if asset.asset_type != "web_application":
                raise ApiError(409, "WRONG_ASSET_TYPE", "Choose a web application for an API specification")
            result = import_openapi(ctx.db, org, asset, text, ctx.user.username)
        else:
            raise ApiError(404, "NOT_FOUND", "Unknown import type")
    except ImportRejected as exc:
        ctx.db.rollback()
        ctx.audit("import.rejected", "import", kind[:64], str(exc), organisation_id=org.id, outcome="failure")
        ctx.db.commit()
        raise ApiError(422, "IMPORT_REJECTED", str(exc)) from exc
    ctx.audit(
        f"import.{kind}",
        "scan_job",
        result["job_id"],
        json.dumps({k: result[k] for k in ("dataset", "imported")}),
        organisation_id=org.id,
    )
    refresh(ctx.db, org.id)
    ctx.db.commit()
    return result


class CtFetchBody(s.Strict):
    domain: str = Field(min_length=3, max_length=253)


@router.post("/organisations/{org_id}/imports/certificates/fetch", status_code=201)
def fetch_certificates(
    org_id: str,
    body: CtFetchBody,
    ctx: Context = Depends(require("data.import")),
) -> dict[str, Any]:
    """Query public CT logs (`crt.sh`) passively; never contacts the named domain or starts a scan."""
    org = member_org(org_id, ctx)
    try:
        text = fetch_ct_logs(body.domain)
        result = import_certificates(ctx.db, org, text, ctx.user.username)
    except (CtLookupError, ImportRejected) as exc:
        ctx.db.rollback()
        ctx.audit(
            "import.ct_fetch_failed", "import", body.domain[:64], str(exc), organisation_id=org.id, outcome="failure"
        )
        ctx.db.commit()
        raise ApiError(422, "IMPORT_REJECTED", str(exc)) from exc
    ctx.audit(
        "import.certificates_fetch",
        "scan_job",
        result["job_id"],
        json.dumps({"domain": body.domain, "imported": result["imported"]}),
        organisation_id=org.id,
    )
    refresh(ctx.db, org.id)
    ctx.db.commit()
    return result
