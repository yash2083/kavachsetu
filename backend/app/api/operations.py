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
    import_indicators,
    import_networks,
    import_openapi,
    import_seed,
)
from ..intel.refresh import refresh
from ..models import (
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
from ..scope_guard import check_scope_state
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


@router.get("/organisations")
def organisations(ctx: Context = Depends(context)) -> list[s.OrganisationOut]:
    rows = ctx.db.scalars(
        select(Organisation)
        .join(Membership, Membership.organisation_id == Organisation.id)
        .where(Membership.user_id == ctx.user.id)
        .order_by(Organisation.created_at)
    )
    return [s.OrganisationOut.model_validate(r) for r in rows]


# --- scopes ----------------------------------------------------------------------------------


def _scope(ctx: Context, org: Organisation, scope_id: str) -> Scope:
    scope = ctx.db.get(Scope, scope_id)
    if scope is None or scope.organisation_id != org.id:
        raise not_found("Scope")
    return scope


def _scope_out(ctx: Context, scope: Scope) -> s.ScopeOut:
    out = s.ScopeOut.model_validate(scope)
    state = check_scope_state(scope, utcnow(), emergency_stop_engaged(ctx.db))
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
