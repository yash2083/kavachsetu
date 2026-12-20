"""Read models: overview, assets, endpoints, technologies, evidence, audit and health."""

import time
from datetime import timedelta
from typing import Any

import psutil
from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .. import __version__
from ..config import get_settings
from ..db import get_db, utcnow
from ..discovery.client import emergency_stop_engaged
from ..intel import feeds, remarks, retrieval
from ..models import (
    AnalystNote,
    Asset,
    AssetObservation,
    AuditEvent,
    Endpoint,
    Evidence,
    FeedState,
    Organisation,
    Relationship,
    ScanJob,
    ScanSnapshot,
    Schedule,
    ServiceHeartbeat,
    TechnologyFingerprint,
)
from ..redaction import redact
from ..storage import get_evidence_store
from ..store import digest
from ..worker import HEARTBEAT_STALE_SECONDS
from . import schemas as s
from .deps import ApiError, Context, context, member_org, not_found, require
from .listing import Paging, matches, ordered, paginate, to_csv

router = APIRouter(prefix="/api/v1")
STALE_AFTER = timedelta(days=7)
EXPORT_LIMIT = 10_000


# --- assets ----------------------------------------------------------------------------------


class AssetFilters:
    def __init__(
        self,
        asset_type: str = Query("", max_length=120),
        environment: str = Query("", max_length=20),
        ownership_status: str = Query("", max_length=30),
        ownership_confidence: str = Query("", max_length=20),
        lifecycle_status: str = Query("", max_length=40),
        source_class: str = Query("", max_length=30),
        criticality: str = Query("", max_length=20),
        freshness: str = Query("", pattern="^(|fresh|stale|not_assessed)$"),
        needs_review: bool = False,
    ) -> None:
        self.exact = {
            "asset_type": asset_type,
            "environment": environment,
            "ownership_status": ownership_status,
            "ownership_confidence": ownership_confidence,
            "lifecycle_status": lifecycle_status,
            "source_class": source_class,
            "criticality": criticality,
        }
        self.freshness, self.needs_review = freshness, needs_review

    def apply(self, org_id: str, q: str = ""):
        stmt = select(Asset).where(Asset.organisation_id == org_id, Asset.merged_into_id.is_(None))
        for name, value in self.exact.items():
            if value:
                if name == "asset_type" and "," in value:
                    types = [item.strip() for item in value.split(",") if item.strip()]
                    stmt = stmt.where(Asset.asset_type.in_(types))
                else:
                    stmt = stmt.where(getattr(Asset, name) == value)
        cutoff = utcnow() - STALE_AFTER
        if self.freshness == "not_assessed":
            stmt = stmt.where(Asset.live_verified.is_(False))
        elif self.freshness == "stale":
            stmt = stmt.where(Asset.live_verified.is_(True), Asset.last_seen_at < cutoff)
        elif self.freshness == "fresh":
            stmt = stmt.where(Asset.live_verified.is_(True), Asset.last_seen_at >= cutoff)
        if self.needs_review:
            stmt = stmt.where(Asset.ownership_status.in_(("candidate", "disputed", "third_party_candidate")))
        if q:
            stmt = stmt.where(or_(matches(q, Asset.canonical_identifier, Asset.display_name), Asset.id == q))
        return stmt


ASSET_SORTS = {
    "display_name": Asset.display_name,
    "asset_type": Asset.asset_type,
    "environment": Asset.environment,
    "ownership_status": Asset.ownership_status,
    "criticality": Asset.criticality,
    "first_seen_at": Asset.first_seen_at,
    "last_seen_at": Asset.last_seen_at,
    "lifecycle_status": Asset.lifecycle_status,
}


def _find_asset(ctx: Context, org: Organisation, asset_id: str) -> Asset:
    asset = ctx.db.get(Asset, asset_id)
    if asset is None or asset.organisation_id != org.id:
        raise not_found("Asset")
    return asset


def _decorate(db: Session, assets: list[Asset]) -> list[s.AssetOut]:
    ids = [a.id for a in assets]
    tech: dict[str, list[str]] = {}
    for asset_id, product, version in db.execute(
        select(TechnologyFingerprint.asset_id, TechnologyFingerprint.product, TechnologyFingerprint.version)
        .where(TechnologyFingerprint.asset_id.in_(ids))
        .order_by(TechnologyFingerprint.product, TechnologyFingerprint.version.desc())
    ):
        names = tech.setdefault(asset_id, [])
        # Prefer the versioned name when one rule found a version and another did not.
        if not any(n == product or n.startswith(product + " ") for n in names):
            names.append(f"{product} {version}".strip())
    counts: dict[str, int] = {
        row[0]: row[1]
        for row in db.execute(
            select(Endpoint.asset_id, func.count()).where(Endpoint.asset_id.in_(ids)).group_by(Endpoint.asset_id)
        )
    }
    out = []
    for asset in assets:
        item = s.AssetOut.model_validate(asset)
        item.technology_summary, item.endpoint_count = tech.get(asset.id, []), counts.get(asset.id, 0)
        out.append(item)
    return out


@router.get("/organisations/{org_id}/assets")
def list_assets(
    org_id: str,
    paging: Paging = Depends(),
    filters: AssetFilters = Depends(),
    ctx: Context = Depends(context),
) -> s.Page[s.AssetOut]:
    org = member_org(org_id, ctx)
    stmt = filters.apply(org.id, paging.q)
    rows, total = paginate(ctx.db, stmt, paging, ASSET_SORTS, "-last_seen_at", Asset.id)
    return s.Page(items=_decorate(ctx.db, rows), total=total, page=paging.page, page_size=paging.page_size)


def csv_response(ctx: Context, org: Organisation, name: str, body: str, count: int) -> Response:
    ctx.audit(f"export.{name}", "export", name, f"Exported {count} {name} as CSV", organisation_id=org.id)
    ctx.db.commit()
    stamp = utcnow().strftime("%Y%m%d-%H%M")
    filename = f"kavachsetu-{org.data_mode.lower()}-{name}-{stamp}.csv"
    return Response(body, media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/organisations/{org_id}/assets.csv")
def export_assets(
    org_id: str,
    paging: Paging = Depends(),
    filters: AssetFilters = Depends(),
    ctx: Context = Depends(require("data.export")),
) -> Response:
    org = member_org(org_id, ctx)
    stmt = ordered(filters.apply(org.id, paging.q), paging.sort, ASSET_SORTS, "-last_seen_at", Asset.id)
    rows = ctx.db.scalars(stmt.limit(EXPORT_LIMIT)).all()
    header = ["data_label", "asset", "type", "ownership_status", "ownership_confidence", "environment"]
    header += [
        "environment_basis",
        "criticality",
        "lifecycle",
        "live_verified",
        "first_seen_utc",
        "last_seen_utc",
    ]
    body = to_csv(
        header,
        (
            [a.source_class, a.canonical_identifier, a.asset_type, a.ownership_status, a.ownership_confidence]
            + [a.environment, a.environment_basis, a.criticality, a.lifecycle_status, a.live_verified]
            + [a.first_seen_at.isoformat(), a.last_seen_at.isoformat()]
            for a in rows
        ),
    )
    return csv_response(ctx, org, "assets", body, len(rows))


@router.get("/organisations/{org_id}/assets/{asset_id}")
def get_asset(org_id: str, asset_id: str, ctx: Context = Depends(context)) -> s.AssetDetailOut:
    db = ctx.db
    asset = _find_asset(ctx, member_org(org_id, ctx), asset_id)
    observations = db.scalars(
        select(AssetObservation)
        .where(AssetObservation.asset_id == asset.id)
        .order_by(AssetObservation.observed_at.desc(), AssetObservation.id)
        .limit(200)
    )
    edges = db.scalars(
        select(Relationship)
        .where(or_(Relationship.source_asset_id == asset.id, Relationship.target_asset_id == asset.id))
        .order_by(Relationship.relationship_type, Relationship.id)
        .limit(300)
    ).all()
    relationships = []
    for edge in edges:
        outgoing = edge.source_asset_id == asset.id
        other = db.get_one(Asset, edge.target_asset_id if outgoing else edge.source_asset_id)
        relationships.append(
            s.RelationshipOut(
                id=edge.id,
                direction="outgoing" if outgoing else "incoming",
                relationship_type=edge.relationship_type,
                basis=edge.basis,
                confidence=edge.confidence,
                evidence_id=edge.evidence_id,
                last_seen_at=edge.last_seen_at,
                asset_id=other.id,
                asset_name=other.display_name,
                asset_type=other.asset_type,
            )
        )
    notes = db.scalars(
        select(AnalystNote).where(AnalystNote.asset_id == asset.id).order_by(AnalystNote.created_at.desc())
    )
    duplicates = db.scalars(select(Asset.canonical_identifier).where(Asset.merged_into_id == asset.id))
    return s.AssetDetailOut(
        **_decorate(db, [asset])[0].model_dump(),
        observations=[s.ObservationOut.model_validate(o) for o in observations],
        relationships=relationships,
        notes=[s.NoteOut.model_validate(n) for n in notes],
        merged_duplicates=list(duplicates),
    )


def _merge(ctx: Context, org: Organisation, asset: Asset, target_id: str) -> str:
    """Move history to the canonical asset. The duplicate row stays as a redirect; nothing is deleted."""
    db = ctx.db
    target = _find_asset(ctx, org, target_id)
    if target.id == asset.id or target.asset_type != asset.asset_type or target.merged_into_id:
        raise ApiError(409, "INVALID_MERGE", "Choose a different, unmerged asset of the same type")
    for row in db.scalars(select(AssetObservation).where(AssetObservation.asset_id == asset.id)):
        # Keep the original row when the target already holds an identical observation.
        clash = db.scalar(
            select(AssetObservation.id).where(
                AssetObservation.asset_id == target.id,
                AssetObservation.scan_job_id == row.scan_job_id,
                AssetObservation.source_name == row.source_name,
                AssetObservation.observation_hash == row.observation_hash,
            )
        )
        if not clash:
            row.asset_id = target.id
    for earlier in db.scalars(select(Asset).where(Asset.merged_into_id == asset.id)):
        earlier.merged_into_id = target.id
    target.first_seen_at = min(target.first_seen_at, asset.first_seen_at)
    target.last_seen_at = max(target.last_seen_at, asset.last_seen_at)
    asset.merged_into_id = target.id
    return f"{asset.canonical_identifier} merged into {target.canonical_identifier}"


@router.post("/organisations/{org_id}/assets/{asset_id}/review")
def review_asset(
    org_id: str, asset_id: str, body: s.ReviewIn, ctx: Context = Depends(require("asset.review"))
) -> s.AssetOut:
    org = member_org(org_id, ctx)
    asset = _find_asset(ctx, org, asset_id)
    if asset.merged_into_id:
        raise ApiError(409, "ASSET_MERGED", "This asset was merged; review the canonical asset instead")
    if body.duplicate_of:
        summary = _merge(ctx, org, asset, body.duplicate_of)
    elif body.ownership_status:
        summary = f"ownership {asset.ownership_status} -> {body.ownership_status}"
        asset.ownership_status = body.ownership_status
    elif body.environment:
        summary = f"environment {asset.environment} -> {body.environment}"
        asset.environment, asset.environment_basis = body.environment, "analyst"
        asset.environment_confidence = "Unverified" if body.environment == "Unknown" else "High"
    else:
        summary = f"criticality {asset.criticality} -> {body.criticality}"
        asset.criticality = body.criticality or "Not set"
    ctx.audit("asset.reviewed", "asset", asset.id, summary, organisation_id=org.id, reason=body.reason)
    ctx.db.commit()
    return _decorate(ctx.db, [asset])[0]


@router.post("/organisations/{org_id}/assets/{asset_id}/notes", status_code=201)
def add_note(org_id: str, asset_id: str, body: s.NoteIn, ctx: Context = Depends(require("asset.review"))) -> s.NoteOut:
    org = member_org(org_id, ctx)
    asset = _find_asset(ctx, org, asset_id)
    note = AnalystNote(asset_id=asset.id, author=ctx.user.username, body=redact(body.body)[0])
    ctx.db.add(note)
    ctx.audit("asset.note_added", "asset", asset.id, "Analyst note added", organisation_id=org.id)
    ctx.db.commit()
    return s.NoteOut.model_validate(note)


# --- endpoints and technologies --------------------------------------------------------------


def _endpoint_stmt(org_id: str, q: str, **exact: Any):
    stmt = select(Endpoint).where(Endpoint.organisation_id == org_id)
    for name, value in exact.items():
        if value:
            stmt = stmt.where(getattr(Endpoint, name) == value)
    return stmt.where(matches(q, Endpoint.path)) if q else stmt


ENDPOINT_SORTS = {
    "path": Endpoint.path,
    "method": Endpoint.method,
    "api_type": Endpoint.api_type,
    "basis": Endpoint.basis,
    "response_status": Endpoint.response_status,
    "last_seen_at": Endpoint.last_seen_at,
}


def _names(db: Session, ids: set[str]) -> dict[str, str]:
    return {r[0]: r[1] for r in db.execute(select(Asset.id, Asset.display_name).where(Asset.id.in_(ids)))}


@router.get("/organisations/{org_id}/endpoints")
def list_endpoints(
    org_id: str,
    paging: Paging = Depends(),
    asset_id: str = Query("", max_length=32),
    method: str = Query("", max_length=10),
    api_type: str = Query("", max_length=20),
    basis: str = Query("", max_length=20),
    authentication: str = Query("", max_length=20),
    ctx: Context = Depends(context),
) -> s.Page[s.EndpointOut]:
    org = member_org(org_id, ctx)
    stmt = _endpoint_stmt(
        org.id, paging.q, asset_id=asset_id, method=method, api_type=api_type, basis=basis,
        authentication=authentication,
    )  # fmt: skip
    rows, total = paginate(ctx.db, stmt, paging, ENDPOINT_SORTS, "path", Endpoint.id)
    names = _names(ctx.db, {r.asset_id for r in rows})
    items = [s.EndpointOut.model_validate(r).model_copy(update={"asset_name": names[r.asset_id]}) for r in rows]
    return s.Page(items=items, total=total, page=paging.page, page_size=paging.page_size)


@router.get("/organisations/{org_id}/endpoints.csv")
def export_endpoints(
    org_id: str,
    paging: Paging = Depends(),
    asset_id: str = Query("", max_length=32),
    method: str = Query("", max_length=10),
    api_type: str = Query("", max_length=20),
    basis: str = Query("", max_length=20),
    authentication: str = Query("", max_length=20),
    ctx: Context = Depends(require("data.export")),
) -> Response:
    org = member_org(org_id, ctx)
    stmt = _endpoint_stmt(
        org.id, paging.q, asset_id=asset_id, method=method, api_type=api_type, basis=basis,
        authentication=authentication,
    )  # fmt: skip
    rows = ctx.db.scalars(ordered(stmt, paging.sort, ENDPOINT_SORTS, "path", Endpoint.id).limit(EXPORT_LIMIT)).all()
    names = _names(ctx.db, {r.asset_id for r in rows})
    header = ["asset", "method", "path", "parameters", "basis", "api_type", "version", "status"]
    header += ["authentication", "source", "first_seen_utc", "last_seen_utc"]
    body = to_csv(
        header,
        (
            [names[e.asset_id], e.method, e.path, " ".join(e.parameter_names), e.basis, e.api_type]
            + [e.api_version, e.response_status, e.authentication, e.discovery_source]
            + [e.first_seen_at.isoformat(), e.last_seen_at.isoformat()]
            for e in rows
        ),
    )
    return csv_response(ctx, org, "endpoints", body, len(rows))


@router.get("/organisations/{org_id}/technologies")
def list_technologies(
    org_id: str,
    paging: Paging = Depends(),
    asset_id: str = Query("", max_length=32),
    category: str = Query("", max_length=50),
    confidence: str = Query("", max_length=20),
    version_status: str = Query("", max_length=20),
    ctx: Context = Depends(context),
) -> s.Page[s.TechnologyOut]:
    org = member_org(org_id, ctx)
    tech = TechnologyFingerprint
    stmt = select(tech).where(tech.organisation_id == org.id)
    exact = {"asset_id": asset_id, "category": category, "confidence": confidence}
    for name, value in (exact | {"version_status": version_status}).items():
        if value:
            stmt = stmt.where(getattr(tech, name) == value)
    if paging.q:
        stmt = stmt.where(matches(paging.q, tech.product, tech.version))
    sorts = {
        "product": tech.product,
        "category": tech.category,
        "version": tech.version,
        "confidence": tech.confidence,
        "last_seen_at": tech.last_seen_at,
    }
    rows, total = paginate(ctx.db, stmt, paging, sorts, "product", tech.id)
    names = _names(ctx.db, {r.asset_id for r in rows})
    items = [s.TechnologyOut.model_validate(r).model_copy(update={"asset_name": names[r.asset_id]}) for r in rows]
    return s.Page(items=items, total=total, page=paging.page, page_size=paging.page_size)


# --- evidence and audit ----------------------------------------------------------------------


@router.get("/organisations/{org_id}/evidence")
def list_evidence(
    org_id: str,
    paging: Paging = Depends(),
    evidence_type: str = Query("", max_length=50),
    source_class: str = Query("", max_length=30),
    scan_job_id: str = Query("", max_length=32),
    ctx: Context = Depends(context),
) -> s.Page[s.EvidenceOut]:
    org = member_org(org_id, ctx)
    stmt = select(Evidence).where(Evidence.organisation_id == org.id)
    filters = {"evidence_type": evidence_type, "source_class": source_class, "scan_job_id": scan_job_id}
    for name, value in filters.items():
        if value:
            stmt = stmt.where(getattr(Evidence, name) == value)
    if paging.q:
        stmt = stmt.where(
            or_(matches(paging.q, Evidence.source_reference, Evidence.source_name), Evidence.id == paging.q)
        )
    sorts = {"collected_at": Evidence.collected_at, "evidence_type": Evidence.evidence_type}
    rows, total = paginate(ctx.db, stmt, paging, sorts, "-collected_at", Evidence.id)
    return s.Page(
        items=[s.EvidenceOut.model_validate(r) for r in rows],
        total=total,
        page=paging.page,
        page_size=paging.page_size,
    )


@router.get("/organisations/{org_id}/evidence/{evidence_id}")
def get_evidence(
    org_id: str, evidence_id: str, ctx: Context = Depends(require("evidence.read"))
) -> s.EvidenceDetailOut:
    org = member_org(org_id, ctx)
    evidence = ctx.db.get(Evidence, evidence_id)
    if evidence is None or evidence.organisation_id != org.id:
        raise not_found("Evidence")
    ctx.audit("evidence.viewed", "evidence", evidence.id, evidence.evidence_type, organisation_id=org.id)
    ctx.db.commit()
    content = evidence.content
    if not content and evidence.expired_at is None:
        store = get_evidence_store()
        if store.name != "database":
            try:
                content = store.get(evidence.content_hash)
            except (OSError, ValueError):
                content = ""
    return s.EvidenceDetailOut(
        **s.EvidenceOut.model_validate(evidence).model_dump(),
        content=content,
        expired_at=evidence.expired_at,
        hash_verified=digest(content) == evidence.content_hash,
    )


@router.get("/organisations/{org_id}/audit-events")
def list_audit(
    org_id: str,
    paging: Paging = Depends(),
    actor: str = Query("", max_length=100),
    outcome: str = Query("", max_length=20),
    object_id: str = Query("", max_length=64),
    ctx: Context = Depends(require("audit.read")),
) -> s.Page[s.AuditOut]:
    """Workspace events plus platform events such as sign-ins, which belong to no workspace."""
    org = member_org(org_id, ctx)
    stmt = select(AuditEvent).where(or_(AuditEvent.organisation_id == org.id, AuditEvent.organisation_id.is_(None)))
    for name, value in {"actor": actor, "outcome": outcome, "object_id": object_id}.items():
        if value:
            stmt = stmt.where(getattr(AuditEvent, name) == value)
    if paging.q:
        stmt = stmt.where(
            or_(
                matches(paging.q, AuditEvent.action, AuditEvent.summary, AuditEvent.actor),
                AuditEvent.correlation_id == paging.q,
            )
        )
    sorts = {"created_at": AuditEvent.created_at, "action": AuditEvent.action, "actor": AuditEvent.actor}
    rows, total = paginate(ctx.db, stmt, paging, sorts, "-created_at", AuditEvent.id)
    return s.Page(
        items=[s.AuditOut.model_validate(r) for r in rows],
        total=total,
        page=paging.page,
        page_size=paging.page_size,
    )


# --- overview and health ---------------------------------------------------------------------


@router.get("/organisations/{org_id}/overview")
def overview(org_id: str, ctx: Context = Depends(context)) -> dict[str, Any]:
    """Every number here is a count over the same filters the list pages use."""
    org = member_org(org_id, ctx)
    db = ctx.db

    def count(stmt: Any) -> int:
        return db.scalar(select(func.count()).select_from(stmt.subquery())) or 0

    def filtered(environment: str = "", lifecycle: str = "", freshness: str = "", needs_review: bool = False) -> int:
        filters = AssetFilters("", environment, "", "", lifecycle, "", "", freshness, needs_review)
        return count(filters.apply(org.id))

    scans = select(ScanJob).where(ScanJob.organisation_id == org.id)
    last = db.scalar(
        scans.where(ScanJob.status == "completed", ScanJob.scope_id.is_not(None))
        .order_by(ScanJob.finished_at.desc())
        .limit(1)
    )
    snapshots = db.scalars(
        select(ScanSnapshot)
        .where(ScanSnapshot.organisation_id == org.id)
        .order_by(ScanSnapshot.created_at.desc())
        .limit(30)
    ).all()
    changes = [
        c | {"job_id": snap.scan_job_id, "detected_at": snap.created_at, "partial": snap.partial}
        for snap in snapshots
        for c in snap.changes
    ][:12]
    by_type = db.execute(
        select(Asset.asset_type, func.count())
        .where(Asset.organisation_id == org.id, Asset.merged_into_id.is_(None))
        .group_by(Asset.asset_type)
        .order_by(func.count().desc(), Asset.asset_type)
    )
    basis = db.execute(
        select(Endpoint.basis, func.count()).where(Endpoint.organisation_id == org.id).group_by(Endpoint.basis)
    )
    return {
        "generated_at": utcnow(),
        "metrics": {
            "assets": filtered(),
            "new_assets": filtered(lifecycle="newly_discovered"),
            "needs_review": filtered(needs_review=True),
            "endpoints": count(select(Endpoint.id).where(Endpoint.organisation_id == org.id)),
            "unknown_environment": filtered(environment="Unknown"),
        },
        "coverage": {
            "fresh": filtered(freshness="fresh"),
            "stale": filtered(freshness="stale"),
            "not_assessed": filtered(freshness="not_assessed"),
            "stale_after_days": STALE_AFTER.days,
        },
        "assets_by_type": [{"type": t, "count": n} for t, n in by_type],
        "endpoints_by_basis": {b: n for b, n in basis},
        "last_completed_scan": s.JobOut.model_validate(last) if last else None,
        "active_jobs": count(scans.where(ScanJob.status.in_(("queued", "running", "paused")))),
        "recent_jobs": [
            s.JobOut.model_validate(j) for j in db.scalars(scans.order_by(ScanJob.created_at.desc()).limit(6))
        ],
        "recent_changes": changes,
    }


@router.get("/organisations/{org_id}/search")
def search(org_id: str, q: str = Query(min_length=2, max_length=200), ctx: Context = Depends(context)) -> Any:
    """Stored records only. This never starts discovery."""
    org = member_org(org_id, ctx)
    term = q.strip()
    assets = ctx.db.scalars(
        select(Asset)
        .where(
            Asset.organisation_id == org.id,
            Asset.merged_into_id.is_(None),
            or_(matches(term, Asset.canonical_identifier, Asset.display_name), Asset.id == term),
        )
        .order_by(Asset.display_name)
        .limit(8)
    )
    endpoints = ctx.db.scalars(
        select(Endpoint)
        .where(Endpoint.organisation_id == org.id, matches(term, Endpoint.path))
        .order_by(Endpoint.path, Endpoint.id)
        .limit(8)
    )
    tech = TechnologyFingerprint
    products = ctx.db.execute(
        select(tech.product, func.count())
        .where(tech.organisation_id == org.id, matches(term, tech.product))
        .group_by(tech.product)
        .limit(5)
    )
    return {
        "assets": [{"id": a.id, "name": a.display_name, "type": a.asset_type, "seen": a.last_seen_at} for a in assets],
        "endpoints": [{"id": e.id, "path": e.path, "method": e.method, "basis": e.basis} for e in endpoints],
        "technologies": [{"product": p, "count": n} for p, n in products],
        "evidence": retrieval.rank_evidence(ctx.db, org.id, term, limit=5),
    }


def readiness(db: Session) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        revision = db.execute(text("SELECT version_num FROM alembic_version")).scalar()
        database = {"state": "healthy", "detail": f"Schema {revision}"}
    except SQLAlchemyError:
        db.rollback()
        database = {"state": "failed", "detail": "Database is unreachable or not migrated"}
    return database | {"response_ms": round((time.perf_counter() - started) * 1000, 1)}


@router.get("/health")
def health(response: Response, db: Session = Depends(get_db)) -> dict[str, str]:
    """Unauthenticated readiness probe: state only, no detail."""
    state = readiness(db)["state"]
    if state != "healthy":
        response.status_code = 503
    return {"status": state}


@router.get("/system-health")
def system_health(ctx: Context = Depends(context)) -> dict[str, Any]:
    now = utcnow()
    database = readiness(ctx.db)
    beat = ctx.db.get(ServiceHeartbeat, "worker")
    worker: dict[str, Any]
    if beat is None:
        worker = {"state": "unavailable", "detail": "The worker has never reported", "checked_at": None}
    elif beat.detail.get("state") == "stopped":
        worker = {"state": "stopped", "detail": "The worker was shut down", "checked_at": beat.at}
    elif (now - beat.at).total_seconds() > HEARTBEAT_STALE_SECONDS:
        worker = {"state": "unavailable", "detail": "The worker stopped reporting", "checked_at": beat.at}
    else:
        worker = {
            "state": "healthy",
            "detail": f"Worker is {beat.detail.get('state')}",
            "checked_at": beat.at,
        }
    held = ctx.db.scalar(select(func.count()).select_from(Schedule).where(Schedule.hold_reason != "")) or 0
    total = ctx.db.scalar(select(func.count()).select_from(Schedule).where(Schedule.enabled.is_(True))) or 0
    running = worker["state"] == "healthy"
    scheduler = {
        "state": "unavailable" if not running else "warning" if held else "healthy" if total else "idle",
        "detail": f"{total} enabled, {held} on hold" if running else "Schedules run inside the scan worker",
        "checked_at": worker["checked_at"],
    }
    provider = remarks.provider()
    ok, detail = provider.health() if provider else (False, "Not configured. Remarks use templates.")
    model = {"state": "healthy" if ok else "disabled" if provider is None else "unavailable", "detail": detail}
    states = [ctx.db.get(FeedState, name) for name in feeds.SOURCES]
    good = sum(s is not None and s.status == "ok" and not feeds.is_stale(s) for s in states)
    feed = {
        "state": "healthy" if good == len(states) else "warning" if any(states) else "never_imported",
        "detail": f"{good} of {len(states)} sources are current",
    }
    return {
        "environment": get_settings().environment.upper(),
        "version": __version__,
        "release": get_settings().release,
        "hosted": get_settings().hosted,
        "emergency_stop": emergency_stop_engaged(ctx.db),
        "api_memory_mb": round(psutil.Process().memory_info().rss / 1e6, 1),
        "services": [
            {"name": "API", "state": "healthy", "detail": "Serving requests", "checked_at": now},
            {"name": "Database", **database, "checked_at": now},
            {"name": "Scan worker", **worker},
            {"name": "Scheduler", **scheduler},
            {"name": "Local AI model", **model, "checked_at": now},
            {"name": "Vulnerability feeds", **feed, "checked_at": now},
        ],
    }
