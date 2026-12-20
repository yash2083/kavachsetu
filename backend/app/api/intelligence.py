"""Findings, third parties, threats, graph, simulation, remediation, schedules, reports and saved views."""

import json
from collections import Counter
from datetime import date, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .. import graph as g
from ..db import utcnow
from ..intel import feeds, remarks, risk
from ..intel.matching import OPEN_STATES
from ..intel.refresh import refresh
from ..jobs import next_run
from ..models import (
    Asset,
    BusinessService,
    Dependency,
    DistroFix,
    FeedState,
    Finding,
    FindingEvent,
    GraphSnapshot,
    IndicatorMatch,
    Notification,
    Remark,
    Remediation,
    SavedView,
    ScanJob,
    Schedule,
    Scope,
    ServiceMapping,
    Simulation,
    ThirdParty,
    ThreatIndicator,
    User,
    Vulnerability,
    new_id,
)
from ..redaction import redact
from ..scope_guard import PROFILES, check_profile
from . import schemas as s
from .deps import ApiError, Context, context, member_org, not_found, require
from .inventory import csv_response
from .listing import Paging, matches, paginate, to_csv

router = APIRouter(prefix="/api/v1")
ORG = "/organisations/{org_id}"
CLOSED = ("false_positive", "accepted_risk", "resolved")


def _own(ctx: Context, model: Any, row_id: str, org_id: str, what: str) -> Any:
    row = ctx.db.get(model, row_id)
    if row is None or row.organisation_id != org_id:
        raise not_found(what)
    return row


def _page[T](items: list[T], total: int, paging: Paging) -> s.Page[T]:
    return s.Page(items=items, total=total, page=paging.page, page_size=paging.page_size)


def _asset_names(ctx: Context, ids: set[str]) -> dict[str, Asset]:
    return {a.id: a for a in ctx.db.scalars(select(Asset).where(Asset.id.in_(ids)))}


# --- findings ---


class FindingOut(s.Out):
    id: str
    asset_id: str
    asset_name: str = ""
    finding_type: str
    key: str
    product: str
    detected_version: str
    title: str
    severity: str
    applicability: str
    confidence: str
    exploitability: str
    current: bool
    risk_score: float | None
    risk_band: str
    risk_override: str
    validation_priority: bool
    review_status: str
    assignee: str
    due_date: str
    first_seen_at: datetime
    last_seen_at: datetime
    evidence_id: str
    cvss_score: float | None = None
    epss: float | None = None
    kev: bool = False


class FindingDetail(FindingOut):
    assessment: dict[str, Any]
    risk_detail: dict[str, Any]
    false_positive_reason: str
    ticket: str
    recommendation: str
    vulnerability: dict[str, Any] | None
    events: list[dict[str, Any]]
    remarks: list[dict[str, Any]]


TRANSITIONS: dict[str, set[str]] = {
    "new": {"needs_validation", "confirmed", "false_positive", "accepted_risk", "remediation_planned"},
    "needs_validation": {"confirmed", "false_positive", "accepted_risk", "remediation_planned"},
    "confirmed": {"false_positive", "accepted_risk", "remediation_planned", "needs_validation"},
    "remediation_planned": {"remediation_in_progress", "confirmed", "accepted_risk"},
    "remediation_in_progress": {"resolved", "confirmed"},
    "resolved": {"reopened"},
    "false_positive": {"reopened"},
    "accepted_risk": {"reopened"},
    "reopened": {"needs_validation", "confirmed", "false_positive", "accepted_risk", "remediation_planned"},
}
Band = Literal["Critical", "High", "Medium", "Low", "Informational", ""]


class FindingUpdate(s.Strict):
    """One change at a time. A reason is always required."""

    review_status: str | None = None
    assignee: str | None = Field(None, max_length=100)
    due_date: date | None = None
    ticket: str | None = Field(None, max_length=200)
    risk_override: Band | None = None
    reason: str = Field(min_length=3, max_length=1000)


class BulkUpdate(FindingUpdate):
    ids: list[str] = Field(min_length=1, max_length=100)


def _finding_rows(ctx: Context, rows: list[Finding]) -> list[FindingOut]:
    names = _asset_names(ctx, {r.asset_id for r in rows})
    keys = {r.key for r in rows}
    cves = {v.cve_id: v for v in ctx.db.scalars(select(Vulnerability).where(Vulnerability.cve_id.in_(keys)))}
    out = []
    for row in rows:
        item = FindingOut.model_validate(row)
        item.asset_name = names[row.asset_id].display_name
        if vuln := cves.get(row.key):
            item.cvss_score, item.epss, item.kev = vuln.cvss_score, vuln.epss, vuln.kev
        out.append(item)
    return out


class FindingFilters:
    def __init__(
        self,
        severity: str = Query("", max_length=20),
        applicability: str = Query("", max_length=40),
        review_status: str = Query("", max_length=30),
        risk_band: str = Query("", max_length=20),
        finding_type: str = Query("", max_length=30),
        confidence: str = Query("", max_length=20),
        assignee: str = Query("", max_length=100),
        asset_id: str = Query("", max_length=32),
        state: str = Query("open", pattern="^(open|closed|all|)$"),
        kev: bool = False,
        validation_priority: bool = False,
    ) -> None:
        self.exact = {
            "severity": severity,
            "applicability": applicability,
            "review_status": review_status,
            "risk_band": risk_band,
            "finding_type": finding_type,
            "confidence": confidence,
            "assignee": "" if assignee == "unassigned" else assignee,
            "asset_id": asset_id,
        }
        self.unassigned = assignee == "unassigned"
        self.state, self.kev, self.validation_priority = state or "open", kev, validation_priority

    def apply(self, org_id: str, q: str) -> Any:
        stmt = select(Finding).where(Finding.organisation_id == org_id)
        for name, value in self.exact.items():
            if value:
                stmt = stmt.where(getattr(Finding, name) == value)
        is_open = (
            Finding.current.is_(True) & Finding.applicability.in_(OPEN_STATES) & Finding.review_status.not_in(CLOSED)
        )
        if self.state == "open" and not self.exact["review_status"]:
            stmt = stmt.where(is_open)
        elif self.state == "closed":
            stmt = stmt.where(~is_open)
        if self.unassigned:
            stmt = stmt.where(Finding.assignee == "")
        if self.kev:
            stmt = stmt.where(Finding.key.in_(select(Vulnerability.cve_id).where(Vulnerability.kev.is_(True))))
        if self.validation_priority:
            stmt = stmt.where(Finding.validation_priority.is_(True))
        if q:
            on_asset = Finding.asset_id.in_(select(Asset.id).where(matches(q, Asset.display_name)))
            stmt = stmt.where(matches(q, Finding.key, Finding.title, Finding.product) | on_asset)
        return stmt


FINDING_SORTS = {
    "risk_score": func.coalesce(Finding.risk_score, -1.0),
    "key": Finding.key,
    "applicability": Finding.applicability,
    "confidence": Finding.confidence,
    "review_status": Finding.review_status,
    "due_date": Finding.due_date,
    "first_seen_at": Finding.first_seen_at,
    "last_seen_at": Finding.last_seen_at,
}


@router.get(ORG + "/findings")
def list_findings(
    org_id: str, paging: Paging = Depends(), filters: FindingFilters = Depends(), ctx: Context = Depends(context)
) -> s.Page[FindingOut]:
    org = member_org(org_id, ctx)
    stmt = filters.apply(org.id, paging.q)
    rows, total = paginate(ctx.db, stmt, paging, FINDING_SORTS, "-risk_score", Finding.id)
    return _page(_finding_rows(ctx, rows), total, paging)


@router.get(ORG + "/findings.csv")
def export_findings(
    org_id: str,
    paging: Paging = Depends(),
    filters: FindingFilters = Depends(),
    ctx: Context = Depends(require("data.export")),
) -> Response:
    org = member_org(org_id, ctx)
    rows = _finding_rows(ctx, list(ctx.db.scalars(filters.apply(org.id, paging.q).order_by(Finding.key).limit(10_000))))
    header = ["data_label", "finding", "asset", "product", "version", "severity", "cvss", "epss", "kev"]
    header += ["applicability", "confidence", "risk_score", "risk_band", "review_status", "assignee", "due_date"]
    body = to_csv(
        header,
        (
            [org.data_mode, r.key, r.asset_name, r.product, r.detected_version, r.severity, r.cvss_score, r.epss, r.kev]
            + [r.applicability, r.confidence, r.risk_score, r.risk_override or r.risk_band, r.review_status]
            + [r.assignee or "Unassigned", r.due_date]
            for r in rows
        ),
    )
    return csv_response(ctx, org, "findings", body, len(rows))


@router.get(ORG + "/findings/{finding_id}")
def get_finding(org_id: str, finding_id: str, ctx: Context = Depends(context)) -> FindingDetail:
    org = member_org(org_id, ctx)
    row = _own(ctx, Finding, finding_id, org.id, "Finding")
    vuln = ctx.db.get(Vulnerability, row.key)
    fixes = ctx.db.scalars(select(DistroFix).where(DistroFix.cve_id == row.key).order_by(DistroFix.release))
    events = ctx.db.scalars(
        select(FindingEvent).where(FindingEvent.finding_id == row.id).order_by(FindingEvent.created_at.desc())
    )
    notes = ctx.db.scalars(select(Remark).where(Remark.finding_id == row.id).order_by(Remark.created_at.desc()))
    state = ctx.db.get(FeedState, "nvd")
    return FindingDetail(
        **_finding_rows(ctx, [row])[0].model_dump(),
        assessment=row.assessment,
        risk_detail=row.risk_detail,
        false_positive_reason=row.false_positive_reason,
        ticket=row.ticket,
        recommendation=row.recommendation,
        vulnerability=None
        if vuln is None
        else {
            "description": vuln.description,
            "status": vuln.status,
            "cvss_version": vuln.cvss_version,
            "cvss_vector": vuln.cvss_vector,
            "epss_percentile": vuln.epss_percentile,
            "epss_date": vuln.epss_date,
            "kev_added": vuln.kev_added,
            "kev_due": vuln.kev_due,
            "published_at": vuln.published_at,
            "modified_at": vuln.modified_at,
            "references": vuln.references,
            "distribution_fixes": [
                {
                    "release": f"{f.distro} {f.release}",
                    "package": f.package,
                    "status": f.status,
                    "fixed": f.fixed_version,
                }
                for f in fixes
            ],
            "feed_synced_at": state.last_success_at if state else None,
            "feed_stale": feeds.is_stale(state),
        },
        events=[
            {"id": e.id, "at": e.created_at, "actor": e.actor, "kind": e.kind, "before": e.before, "after": e.after}
            | {"comment": e.comment}
            for e in events
        ],
        remarks=[
            {"id": n.id, "at": n.created_at, "source": n.source, "model": n.model, "status": n.status}
            | {"content": n.content, "reviewer": n.reviewer, "fallback_reason": n.fallback_reason}
            for n in notes
        ],
    )


def _update(ctx: Context, org_id: str, finding: Finding, body: FindingUpdate) -> None:
    fields = body.model_dump(exclude={"reason", "ids"}, exclude_none=True)
    if len(fields) != 1:
        raise ApiError(422, "ONE_CHANGE", "Send exactly one change")
    name, value = next(iter(fields.items()))
    before = str(getattr(finding, name))
    if name == "review_status":
        if value not in TRANSITIONS.get(finding.review_status, set()):
            raise ApiError(409, "INVALID_TRANSITION", f"{finding.key} cannot go from {before} to {value}")
        if value == "confirmed" and finding.applicability not in OPEN_STATES:
            raise ApiError(409, "NO_EVIDENCE", "The evidence says this does not apply, so it cannot be confirmed")
        finding.false_positive_reason = redact(body.reason)[0] if value == "false_positive" else ""
    if name == "assignee" and value and not ctx.db.scalar(select(User.id).where(User.username == value)):
        raise ApiError(422, "UNKNOWN_USER", "There is no user with that name")
    if name == "due_date":
        value = value.isoformat()
    setattr(finding, name, value)
    comment = redact(body.reason)[0]
    ctx.db.add(
        FindingEvent(
            finding_id=finding.id, actor=ctx.user.username, kind=name, before=before, after=str(value), comment=comment
        )
    )
    summary = f"{finding.key} {name} {before or 'none'} -> {value or 'none'}"
    ctx.audit("finding.updated", "finding", finding.id, summary, organisation_id=org_id, reason=comment)


@router.post(ORG + "/findings/bulk")
def bulk_update(org_id: str, body: BulkUpdate, ctx: Context = Depends(require("finding.review"))) -> dict[str, int]:
    """All or nothing, so a partly applied change never looks complete."""
    org = member_org(org_id, ctx)
    for finding_id in dict.fromkeys(body.ids):
        _update(ctx, org.id, _own(ctx, Finding, finding_id, org.id, "Finding"), body)
    ctx.db.commit()
    return {"updated": len(set(body.ids))}


@router.post(ORG + "/findings/{finding_id}")
def update_finding(
    org_id: str, finding_id: str, body: FindingUpdate, ctx: Context = Depends(require("finding.review"))
) -> FindingOut:
    org = member_org(org_id, ctx)
    finding = _own(ctx, Finding, finding_id, org.id, "Finding")
    _update(ctx, org.id, finding, body)
    ctx.db.commit()
    return _finding_rows(ctx, [finding])[0]


@router.post(ORG + "/findings/{finding_id}/remarks", status_code=201)
def draft_remark(org_id: str, finding_id: str, ctx: Context = Depends(require("finding.review"))) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    f = _own(ctx, Finding, finding_id, org.id, "Finding")
    vuln = ctx.db.get(Vulnerability, f.key)
    record = {
        "title": f.title[:400],
        "cve": f.key if vuln else None,
        "asset": _asset_names(ctx, {f.asset_id})[f.asset_id].display_name,
        "product": f.product,
        "version": f.detected_version,
        "severity": f.severity,
        "cvss": vuln.cvss_score if vuln else None,
        "kev": bool(vuln and vuln.kev),
        "applicability": f.applicability,
        "supporting": f.assessment.get("supporting", []),
        "contradicting": f.assessment.get("contradicting", []),
        "missing": f.assessment.get("missing", []),
        "recommendation": f.recommendation,
        "evidence_refs": [f.evidence_id],
    }
    # Release the database before a call that may take a minute.
    ctx.db.commit()
    model = remarks.provider()
    # Remote Spaces may only ever process invented SYNTHETIC records — never public-seed or live bank data.
    if model is not None and getattr(model, "is_remote", False) and org.data_mode != "SYNTHETIC":
        result = remarks.draft(record, None)
        result["fallback_reason"] = "Remote model is restricted to SYNTHETIC data only"
    else:
        result = remarks.draft(record, model)
    row = Remark(
        id=new_id(),
        finding_id=f.id,
        source=result["source"],
        model=result["model"],
        prompt_version=remarks.PROMPT_VERSION,
        fallback_reason=result["fallback_reason"],
        content=result["content"],
    )
    ctx.db.add(row)
    ctx.audit("remark.drafted", "finding", f.id, f"Drafted by {row.source} {row.model}".strip(), organisation_id=org.id)
    ctx.db.commit()
    return {"id": row.id, "source": row.source, "fallback_reason": row.fallback_reason, "content": row.content}


class RemarkReview(s.Strict):
    decision: Literal["approved", "rejected"]
    content: remarks.Remark | None = None


@router.post(ORG + "/remarks/{remark_id}")
def review_remark(
    org_id: str, remark_id: str, body: RemarkReview, ctx: Context = Depends(require("finding.review"))
) -> dict[str, str]:
    org = member_org(org_id, ctx)
    row = ctx.db.get(Remark, remark_id)
    if row is None:
        raise not_found("Remark")
    _own(ctx, Finding, row.finding_id, org.id, "Remark")
    if row.status != "draft":
        raise ApiError(409, "ALREADY_REVIEWED", "This remark was already reviewed")
    if body.content:
        edited = json.loads(redact(body.content.model_dump_json())[0])
        row.content = edited | {"evidence_refs": row.content["evidence_refs"]}
    row.status, row.reviewer = body.decision, ctx.user.username
    edited_note = " after editing" if body.content else ""
    ctx.audit(
        f"remark.{body.decision}",
        "finding",
        row.finding_id,
        f"Remark {body.decision}{edited_note}",
        organisation_id=org.id,
    )
    ctx.db.commit()
    return {"status": row.status}


# --- intelligence sources ---


@router.get("/feeds")
def list_feeds(ctx: Context = Depends(context)) -> list[dict[str, Any]]:
    rows = {f.name: f for f in ctx.db.scalars(select(FeedState))}
    out = []
    for name, (_, terms) in feeds.SOURCES.items():
        f = rows.get(name)
        out.append(
            {
                "id": name,
                "status": "never_imported"
                if f is None
                else "stale"
                if f.status == "ok" and feeds.is_stale(f)
                else f.status,
                "source": f.source if f else "",
                "terms": terms,
                "published_at": f.published_at if f else None,
                "last_success_at": f.last_success_at if f else None,
                "last_attempt_at": f.last_attempt_at if f else None,
                "record_count": f.record_count if f else 0,
                "rejected_count": f.rejected_count if f else 0,
                "error": f.error if f else "",
            }
        )
    return out


@router.post("/feeds/{name}", status_code=201)
async def import_feed(name: str, request: Request, ctx: Context = Depends(require("feed.manage"))) -> dict[str, Any]:
    """Offline import of a downloaded feed file. Scheduled downloads run from the command line only."""
    try:
        text = (await request.body()).decode("utf-8-sig")
        state = feeds.ingest(ctx.db, name, text, f"Uploaded by {ctx.user.username}")
    except (feeds.FeedError, UnicodeDecodeError) as exc:
        ctx.audit("feed.rejected", "feed", name[:64], str(exc)[:300], outcome="failure")
        ctx.db.commit()
        raise ApiError(422, "FEED_REJECTED", str(exc)) from exc
    ctx.audit("feed.imported", "feed", name, f"{state.record_count} records, {state.rejected_count} rejected")
    ctx.db.commit()
    return {"records": state.record_count, "rejected": state.rejected_count}


@router.post(ORG + "/intelligence/refresh")
def recompute(org_id: str, ctx: Context = Depends(require("finding.review"))) -> dict[str, int]:
    org = member_org(org_id, ctx)
    result = refresh(ctx.db, org.id)
    ctx.audit("intelligence.refreshed", "organisation", org.id, json.dumps(result), organisation_id=org.id)
    ctx.db.commit()
    return result


# --- third parties ---


@router.get(ORG + "/third-parties")
def list_third_parties(
    org_id: str,
    paging: Paging = Depends(),
    category: str = Query("", max_length=50),
    identity: str = Query("", max_length=20),
    ctx: Context = Depends(context),
) -> s.Page[dict[str, Any]]:
    org = member_org(org_id, ctx)
    stmt = select(ThirdParty).where(ThirdParty.organisation_id == org.id)
    if category:
        stmt = stmt.where(ThirdParty.category == category)
    if identity:
        stmt = stmt.where(ThirdParty.identity == identity)
    if paging.q:
        stmt = stmt.where(matches(paging.q, ThirdParty.name))
    sorts = {"name": ThirdParty.name, "category": ThirdParty.category, "last_seen_at": ThirdParty.last_seen_at}
    rows, total = paginate(ctx.db, stmt, paging, sorts, "name", ThirdParty.id)
    links = list(ctx.db.scalars(select(Dependency).where(Dependency.third_party_id.in_([r.id for r in rows]))))
    names = _asset_names(ctx, {x for d in links for x in (d.source_asset_id, d.via_asset_id)})
    services: dict[str, set[str]] = {}
    joined = select(ServiceMapping.asset_id, BusinessService.name).join(
        BusinessService, BusinessService.id == ServiceMapping.service_id
    )
    for asset_id, service in ctx.db.execute(joined.where(BusinessService.organisation_id == org.id)):
        services.setdefault(asset_id, set()).add(service)
    total_sources = ctx.db.scalar(
        select(func.count(func.distinct(Dependency.source_asset_id))).where(Dependency.organisation_id == org.id)
    )
    items = []
    for r in rows:
        mine = [d for d in links if d.third_party_id == r.id]
        sources = sorted({d.source_asset_id for d in mine}, key=lambda i: names[i].display_name)
        items.append(
            {
                "id": r.id,
                "name": r.name,
                "category": r.category,
                "identity": r.identity,
                "confidence": r.confidence,
                "last_seen_at": r.last_seen_at,
                "dependent_assets": [{"id": i, "name": names[i].display_name} for i in sources],
                "share_of_dependent_assets": round(len(sources) / total_sources, 3) if total_sources else 0,
                "services": sorted({x for i in sources for x in services.get(i, ())}),
                "links": [
                    {"source": names[d.source_asset_id].display_name, "via": names[d.via_asset_id].display_name}
                    | {"kind": d.kind, "basis": d.basis, "evidence_id": d.evidence_id}
                    for d in mine
                ],
            }
        )
    return _page(items, total, paging)


class IdentityReview(s.ReasonIn):
    identity: Literal["inferred", "confirmed", "rejected"]


@router.post(ORG + "/third-parties/{party_id}")
def review_third_party(
    org_id: str, party_id: str, body: IdentityReview, ctx: Context = Depends(require("vendor.review"))
) -> dict[str, str]:
    org = member_org(org_id, ctx)
    row = _own(ctx, ThirdParty, party_id, org.id, "Third party")
    summary = f"{row.name} identity {row.identity} -> {body.identity}"
    row.identity = body.identity
    ctx.audit("third_party.reviewed", "third_party", row.id, summary, organisation_id=org.id, reason=body.reason)
    ctx.db.commit()
    return {"identity": row.identity}


# --- threat intelligence ---


@router.get(ORG + "/indicators")
def list_indicators(
    org_id: str,
    paging: Paging = Depends(),
    category: str = Query("", max_length=40),
    indicator_type: str = Query("", max_length=20),
    validity: str = Query("", pattern="^(|active|expired)$"),
    matched: bool = False,
    ctx: Context = Depends(context),
) -> s.Page[dict[str, Any]]:
    org = member_org(org_id, ctx)
    ti = ThreatIndicator
    stmt = select(ti).where(ti.organisation_id == org.id)
    if category:
        stmt = stmt.where(ti.category == category)
    if indicator_type:
        stmt = stmt.where(ti.indicator_type == indicator_type)
    if validity:
        stmt = stmt.where(ti.expires_at > utcnow() if validity == "active" else ti.expires_at <= utcnow())
    if matched:
        stmt = stmt.where(ti.id.in_(select(IndicatorMatch.indicator_id)))
    if paging.q:
        stmt = stmt.where(matches(paging.q, ti.value, ti.source_name))
    sorts = {"value": ti.value, "last_seen_at": ti.last_seen_at, "expires_at": ti.expires_at, "category": ti.category}
    rows, total = paginate(ctx.db, stmt, paging, sorts, "-last_seen_at", ti.id)
    hits = list(ctx.db.scalars(select(IndicatorMatch).where(IndicatorMatch.indicator_id.in_([r.id for r in rows]))))
    names = _asset_names(ctx, {m.asset_id for m in hits})
    items = [
        {
            "id": r.id,
            "type": r.indicator_type,
            # Shown defanged so that it cannot be opened by accident.
            "value": r.value.replace(".", "[.]").replace("http", "hxxp")
            if r.indicator_type != "certificate"
            else r.value,
            "category": r.category,
            "claim_status": r.claim_status,
            "source": r.source_name,
            "reference": r.source_reference,
            "source_class": r.source_class,
            "handling": r.handling,
            "confidence": r.confidence,
            "first_seen_at": r.first_seen_at,
            "last_seen_at": r.last_seen_at,
            "expires_at": r.expires_at,
            "expired": r.expires_at <= utcnow(),
            "matches": [
                {"id": m.id, "asset_id": m.asset_id, "asset": names[m.asset_id].display_name, "method": m.method}
                | {"explanation": m.explanation, "confidence": m.confidence, "status": m.status, "reason": m.reason}
                for m in hits
                if m.indicator_id == r.id
            ],
        }
        for r in rows
    ]
    return _page(items, total, paging)


class MatchReview(s.ReasonIn):
    status: Literal["confirmed", "dismissed"]


@router.post(ORG + "/indicator-matches/{match_id}")
def review_match(
    org_id: str, match_id: str, body: MatchReview, ctx: Context = Depends(require("finding.review"))
) -> dict[str, str]:
    org = member_org(org_id, ctx)
    row = _own(ctx, IndicatorMatch, match_id, org.id, "Match")
    row.status, row.reviewer, row.reason = body.status, ctx.user.username, redact(body.reason)[0]
    ctx.audit(
        f"threat_match.{body.status}",
        "indicator_match",
        row.id,
        row.explanation,
        organisation_id=org.id,
        reason=body.reason,
    )
    ctx.db.commit()
    return {"status": row.status}


# --- business services ---


class ServiceIn(s.Strict):
    name: str = Field(min_length=3, max_length=200)
    criticality: Literal["Low", "Medium", "High", "Critical"]
    data_sensitivity: Literal["Low", "Medium", "High"] = "Medium"
    availability: Literal["Low", "Medium", "High"] = "Medium"
    owner: str = Field("", max_length=200)
    notes: str = Field("", max_length=2000)


class MappingIn(s.ReasonIn):
    asset_id: str = Field(max_length=32)
    mapped: bool = True


@router.get(ORG + "/services")
def list_services(org_id: str, ctx: Context = Depends(context)) -> list[dict[str, Any]]:
    org = member_org(org_id, ctx)
    rows = ctx.db.scalars(
        select(BusinessService).where(BusinessService.organisation_id == org.id).order_by(BusinessService.name)
    ).all()
    maps = list(ctx.db.scalars(select(ServiceMapping).where(ServiceMapping.service_id.in_([r.id for r in rows]))))
    names = _asset_names(ctx, {m.asset_id for m in maps})
    return [
        {"id": r.id, "name": r.name, "criticality": r.criticality, "data_sensitivity": r.data_sensitivity}
        | {"availability": r.availability, "owner": r.owner, "notes": r.notes}
        | {
            "assets": [
                {"id": m.asset_id, "name": names[m.asset_id].display_name, "reason": m.reason, "mapped_by": m.mapped_by}
                for m in maps
                if m.service_id == r.id
            ]
        }
        for r in rows
    ]


@router.post(ORG + "/services", status_code=201)
def create_service(org_id: str, body: ServiceIn, ctx: Context = Depends(require("service.manage"))) -> dict[str, str]:
    org = member_org(org_id, ctx)
    row = BusinessService(id=new_id(), organisation_id=org.id, **body.model_dump())
    ctx.db.add(row)
    try:
        ctx.db.flush()
    except IntegrityError as exc:
        ctx.db.rollback()
        raise ApiError(409, "DUPLICATE", "A service with this name already exists") from exc
    ctx.audit("service.created", "service", row.id, f"{row.name} ({row.criticality})", organisation_id=org.id)
    ctx.db.commit()
    return {"id": row.id}


@router.post(ORG + "/services/{service_id}/mapping")
def map_service(
    org_id: str, service_id: str, body: MappingIn, ctx: Context = Depends(require("service.manage"))
) -> dict[str, bool]:
    org = member_org(org_id, ctx)
    service = _own(ctx, BusinessService, service_id, org.id, "Service")
    asset = _own(ctx, Asset, body.asset_id, org.id, "Asset")
    row = ctx.db.scalar(
        select(ServiceMapping).where(ServiceMapping.service_id == service.id, ServiceMapping.asset_id == asset.id)
    )
    if body.mapped and row is None:
        ctx.db.add(
            ServiceMapping(service_id=service.id, asset_id=asset.id, reason=body.reason, mapped_by=ctx.user.username)
        )
    elif not body.mapped and row is not None:
        ctx.db.delete(row)
    verb = "mapped to" if body.mapped else "removed from"
    summary = f"{asset.display_name} {verb} {service.name}"
    ctx.audit("service.mapping", "service", service.id, summary, organisation_id=org.id, reason=body.reason)
    ctx.db.flush()
    refresh(ctx.db, org.id)
    ctx.db.commit()
    return {"mapped": body.mapped}


# --- graph, choke points and simulation ---


@router.get(ORG + "/graph")
def get_graph(
    org_id: str, snapshot_id: str = Query("", max_length=32), ctx: Context = Depends(context)
) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    row = _own(ctx, GraphSnapshot, snapshot_id, org.id, "Snapshot") if snapshot_id else g.snapshot(ctx.db, org.id)
    ctx.db.commit()
    result = g.paths(row.graph)
    recent = ctx.db.execute(
        select(GraphSnapshot.id, GraphSnapshot.created_at)
        .where(GraphSnapshot.organisation_id == org.id)
        .order_by(GraphSnapshot.created_at.desc())
        .limit(20)
    )
    return {
        "snapshot_id": row.id,
        "created_at": row.created_at,
        "graph": row.graph,
        "paths": result["paths"][:100],
        "path_count": len(result["paths"]),
        "truncated": result["truncated"],
        "snapshots": [{"id": i, "created_at": at} for i, at in recent],
    }


@router.get(ORG + "/choke-points")
def get_choke_points(
    org_id: str, budget: int = Query(3, ge=1, le=10), ctx: Context = Depends(context)
) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    row = g.snapshot(ctx.db, org.id)
    ctx.db.commit()
    return {"snapshot_id": row.id, "created_at": row.created_at, "model_version": g.MODEL_VERSION} | g.choke_points(
        row.graph, budget
    )


class ActionIn(s.Strict):
    kind: Literal["patch", "isolate", "restrict", "add_control", "remove_dependency"]
    target: str = Field(max_length=200)


class SimulationIn(s.Strict):
    name: str = Field(min_length=3, max_length=200)
    snapshot_id: str = Field(max_length=32)
    actions: list[ActionIn] = Field(min_length=1, max_length=10)


def _simulation(row: Simulation) -> dict[str, Any]:
    return {"id": row.id, "name": row.name, "snapshot_id": row.snapshot_id, "model_version": row.model_version} | {
        "actions": row.actions,
        "before": row.before,
        "after": row.after,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "simulated": True,
    }


@router.get(ORG + "/simulations")
def list_simulations(org_id: str, ctx: Context = Depends(context)) -> list[dict[str, Any]]:
    org = member_org(org_id, ctx)
    rows = select(Simulation).where(Simulation.organisation_id == org.id).order_by(Simulation.created_at.desc())
    return [_simulation(r) for r in ctx.db.scalars(rows.limit(50))]


@router.post(ORG + "/simulations", status_code=201)
def simulate(org_id: str, body: SimulationIn, ctx: Context = Depends(require("simulate"))) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    snap = _own(ctx, GraphSnapshot, body.snapshot_id, org.id, "Snapshot")
    labels = {n["id"]: n["label"] for n in snap.graph["nodes"]}
    try:
        changed = g.apply(snap.graph, [a.model_dump() for a in body.actions])
    except KeyError as exc:
        raise ApiError(
            422, "UNKNOWN_TARGET", "A chosen target is not in this graph, or an earlier action removed it"
        ) from exc
    row = Simulation(
        id=new_id(),
        organisation_id=org.id,
        name=body.name,
        snapshot_id=snap.id,
        model_version=g.MODEL_VERSION,
        actions=[a.model_dump() | {"label": labels[a.target]} for a in body.actions],
        before=g.measure(snap.graph),
        after=g.measure(changed),
        created_by=ctx.user.username,
    )
    ctx.db.add(row)
    ctx.audit("simulation.run", "simulation", row.id, f"{row.name}: {len(row.actions)} actions", organisation_id=org.id)
    ctx.db.commit()
    return _simulation(row)


# --- remediation ---

REMEDIATION_STEPS = {
    "proposed": {"approved", "rejected"},
    "approved": {"implemented", "rejected"},
    "implemented": {"verified", "partially_verified", "still_open", "unable_to_verify"},
    "partially_verified": {"implemented"},
    "still_open": {"implemented"},
    "unable_to_verify": {"implemented"},
}


class RemediationIn(s.Strict):
    title: str = Field(min_length=3, max_length=300)
    action: str = Field(min_length=3, max_length=2000)
    owner: str = Field("", max_length=200)
    finding_ids: list[str] = Field(min_length=1, max_length=100)
    simulation_id: str | None = Field(None, max_length=32)


def _remediation(ctx: Context, row: Remediation) -> dict[str, Any]:
    found = {f.id: f for f in ctx.db.scalars(select(Finding).where(Finding.id.in_(row.finding_ids)))}
    still = [f for f in found.values() if f.current and f.applicability in OPEN_STATES]
    fresh = all(row.implemented_at and f.last_seen_at > row.implemented_at for f in still)
    return {
        "id": row.id,
        "title": row.title,
        "action": row.action,
        "owner": row.owner,
        "status": row.status,
        "expected": row.expected,
        "simulation_id": row.simulation_id,
        "created_at": row.created_at,
        "implemented_at": row.implemented_at,
        "history": row.history,
        "next_steps": sorted(REMEDIATION_STEPS.get(row.status, set())),
        "findings": [{"id": f.id, "key": f.key, "current": f in still} for f in found.values()],
        # What the stored evidence says, shown beside the person's decision and never instead of it.
        "evidence_says": "not_rechecked"
        if not row.implemented_at or (still and not fresh)
        else "still_open"
        if len(still) == len(found)
        else "partially_verified"
        if still
        else "no_longer_observed",
    }


@router.get(ORG + "/remediations")
def list_remediations(org_id: str, ctx: Context = Depends(context)) -> list[dict[str, Any]]:
    org = member_org(org_id, ctx)
    rows = select(Remediation).where(Remediation.organisation_id == org.id).order_by(Remediation.created_at.desc())
    return [_remediation(ctx, r) for r in ctx.db.scalars(rows.limit(100))]


@router.post(ORG + "/remediations", status_code=201)
def create_remediation(
    org_id: str, body: RemediationIn, ctx: Context = Depends(require("finding.review"))
) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    for finding_id in body.finding_ids:
        _own(ctx, Finding, finding_id, org.id, "Finding")
    expected: dict[str, Any] = {}
    if body.simulation_id:
        sim = _own(ctx, Simulation, body.simulation_id, org.id, "Simulation")
        expected = {"paths_before": sim.before["paths"], "paths_after": sim.after["paths"], "simulated": True}
    row = Remediation(id=new_id(), organisation_id=org.id, expected=expected, history=[], **body.model_dump())
    ctx.db.add(row)
    ctx.audit("remediation.proposed", "remediation", row.id, row.title, organisation_id=org.id)
    ctx.db.commit()
    return _remediation(ctx, row)


class StepIn(s.ReasonIn):
    status: str = Field(max_length=30)


@router.post(ORG + "/remediations/{row_id}")
def advance_remediation(
    org_id: str, row_id: str, body: StepIn, ctx: Context = Depends(require("finding.review"))
) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    row = _own(ctx, Remediation, row_id, org.id, "Remediation")
    if body.status not in REMEDIATION_STEPS.get(row.status, set()):
        raise ApiError(409, "INVALID_TRANSITION", f"A {row.status} fix cannot become {body.status}")
    if body.status in ("approved", "rejected") and not ctx.can("remediation.approve"):
        raise ApiError(403, "FORBIDDEN", "Your role cannot approve or reject a fix")
    if body.status == "verified" and _remediation(ctx, row)["evidence_says"] != "no_longer_observed":
        raise ApiError(409, "NOT_VERIFIED", "The latest evidence still shows the finding, or no new scan has run")
    now = utcnow()
    entry = {"at": now.isoformat(), "actor": ctx.user.username, "from": row.status, "to": body.status}
    row.history = [*row.history, entry | {"reason": redact(body.reason)[0]}]
    row.status = body.status
    if body.status == "implemented":
        row.implemented_at = now
    ctx.audit(
        f"remediation.{body.status}", "remediation", row.id, row.title, organisation_id=org.id, reason=body.reason
    )
    ctx.db.commit()
    return _remediation(ctx, row)


# --- schedules and notifications ---


class ScheduleIn(s.Strict):
    scope_id: str = Field(max_length=32)
    profile: str = Field(max_length=40)
    interval_hours: int = Field(48, ge=1, le=720)
    jitter_minutes: int = Field(30, ge=0, le=240)
    quiet_start: str = ""
    quiet_end: str = ""

    _clock = field_validator("quiet_start", "quiet_end")(s.clock)


def _schedule(ctx: Context, row: Schedule) -> dict[str, Any]:
    scope = ctx.db.get_one(Scope, row.scope_id)
    job = ctx.db.get(ScanJob, row.last_job_id) if row.last_job_id else None
    return {"id": row.id, "scope": scope.name, "profile": row.profile, "interval_hours": row.interval_hours} | {
        "jitter_minutes": row.jitter_minutes,
        "quiet_start": row.quiet_start,
        "quiet_end": row.quiet_end,
        "enabled": row.enabled,
        "next_run_at": row.next_run_at,
        "last_run_at": row.last_run_at,
        "last_job_id": row.last_job_id,
        "last_job_status": job.status if job else None,
        "last_outcome": row.last_outcome,
        "failures": row.failures,
        "hold_reason": row.hold_reason,
    }


@router.get(ORG + "/schedules")
def list_schedules(org_id: str, ctx: Context = Depends(context)) -> list[dict[str, Any]]:
    org = member_org(org_id, ctx)
    rows = select(Schedule).where(Schedule.organisation_id == org.id).order_by(Schedule.created_at)
    return [_schedule(ctx, r) for r in ctx.db.scalars(rows)]


@router.post(ORG + "/schedules", status_code=201)
def create_schedule(org_id: str, body: ScheduleIn, ctx: Context = Depends(require("scope.manage"))) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    scope = _own(ctx, Scope, body.scope_id, org.id, "Scope")
    verdict = check_profile(scope, body.profile)
    if body.profile not in PROFILES or not verdict.allowed:
        raise ApiError(403, verdict.code, verdict.reason)
    if bool(body.quiet_start) != bool(body.quiet_end):
        raise ApiError(422, "QUIET_HOURS", "Set both ends of the quiet hours, or neither")
    row = Schedule(
        id=new_id(), organisation_id=org.id, created_by=ctx.user.username, next_run_at=utcnow(), **body.model_dump()
    )
    row.next_run_at = next_run(row, utcnow())
    ctx.db.add(row)
    try:
        ctx.db.flush()
    except IntegrityError as exc:
        ctx.db.rollback()
        raise ApiError(409, "DUPLICATE", "This scope and profile already have a schedule") from exc
    summary = f"{body.profile} on {scope.name} every {body.interval_hours} h"
    ctx.audit("schedule.created", "schedule", row.id, summary, organisation_id=org.id)
    ctx.db.commit()
    return _schedule(ctx, row)


class ScheduleAction(s.ReasonIn):
    action: Literal["enable", "disable", "release", "run_soon"]


@router.post(ORG + "/schedules/{row_id}")
def change_schedule(
    org_id: str, row_id: str, body: ScheduleAction, ctx: Context = Depends(require("scope.manage"))
) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    row = _own(ctx, Schedule, row_id, org.id, "Schedule")
    if body.action in ("enable", "disable"):
        row.enabled = body.action == "enable"
    elif body.action == "release":
        row.hold_reason, row.failures = "", 0
        row.next_run_at = next_run(row, utcnow())
    elif row.hold_reason:
        raise ApiError(409, "ON_HOLD", "Release the hold before running this schedule")
    else:
        row.next_run_at = utcnow()
    ctx.audit(
        f"schedule.{body.action}",
        "schedule",
        row.id,
        f"{row.profile} {body.action}",
        organisation_id=org.id,
        reason=body.reason,
    )
    ctx.db.commit()
    return _schedule(ctx, row)


@router.get(ORG + "/notifications")
def list_notifications(org_id: str, ctx: Context = Depends(context)) -> list[dict[str, Any]]:
    org = member_org(org_id, ctx)
    rows = select(Notification).where(Notification.organisation_id == org.id, Notification.acknowledged_by == "")
    return [
        {"id": n.id, "kind": n.kind, "message": n.message, "link": n.link, "at": n.created_at}
        for n in ctx.db.scalars(rows.order_by(Notification.created_at.desc()).limit(100))
    ]


@router.post(ORG + "/notifications/acknowledge")
def acknowledge(org_id: str, ctx: Context = Depends(require("finding.review"))) -> dict[str, int]:
    org = member_org(org_id, ctx)
    rows = ctx.db.scalars(
        select(Notification).where(Notification.organisation_id == org.id, Notification.acknowledged_by == "")
    ).all()
    for row in rows:
        row.acknowledged_by = ctx.user.username
    ctx.audit(
        "notifications.acknowledged", "organisation", org.id, f"{len(rows)} notifications", organisation_id=org.id
    )
    ctx.db.commit()
    return {"acknowledged": len(rows)}


# --- saved views ---


class ViewIn(s.Strict):
    resource: str = Field(pattern="^[a-z-]{2,40}$")
    name: str = Field(min_length=1, max_length=100)
    query: str = Field(max_length=1000)
    hidden_columns: list[str] = Field(default_factory=list, max_length=20)


@router.get(ORG + "/views")
def list_views(
    org_id: str, resource: str = Query(max_length=40), ctx: Context = Depends(context)
) -> list[dict[str, Any]]:
    org = member_org(org_id, ctx)
    rows = select(SavedView).where(
        SavedView.organisation_id == org.id, SavedView.user_id == ctx.user.id, SavedView.resource == resource
    )
    return [
        {"id": v.id, "name": v.name, "query": v.query, "hidden_columns": v.hidden_columns}
        for v in ctx.db.scalars(rows.order_by(SavedView.name))
    ]


@router.post(ORG + "/views", status_code=201)
def save_view(org_id: str, body: ViewIn, ctx: Context = Depends(context)) -> dict[str, str]:
    org = member_org(org_id, ctx)
    key = (SavedView.user_id == ctx.user.id, SavedView.resource == body.resource, SavedView.name == body.name)
    row = ctx.db.scalar(select(SavedView).where(SavedView.organisation_id == org.id, *key))
    if row is None:
        row = SavedView(id=new_id(), organisation_id=org.id, user_id=ctx.user.id, **body.model_dump())
        ctx.db.add(row)
    row.query, row.hidden_columns = body.query, body.hidden_columns
    ctx.db.commit()
    return {"id": row.id}


@router.delete(ORG + "/views/{view_id}", status_code=204)
def delete_view(org_id: str, view_id: str, ctx: Context = Depends(context)) -> None:
    org = member_org(org_id, ctx)
    row = _own(ctx, SavedView, view_id, org.id, "View")
    if row.user_id != ctx.user.id:
        raise not_found("View")
    ctx.db.delete(row)
    ctx.db.commit()


# --- summary and reports ---


def summary(ctx: Context, org_id: str) -> dict[str, Any]:
    db = ctx.db
    open_rows = list(db.scalars(FindingFilters(**_blank()).apply(org_id, "")))
    matched = (
        select(func.count())
        .select_from(IndicatorMatch)
        .where(IndicatorMatch.organisation_id == org_id, IndicatorMatch.status == "new")
    )
    bands = Counter(f.risk_override or f.risk_band for f in open_rows)
    return {
        "open_findings": len(open_rows),
        "by_band": {b: bands.get(b, 0) for b in ("Critical", "High", "Medium", "Low", "Informational")},
        "by_applicability": dict(Counter(f.applicability for f in open_rows)),
        "needs_validation": sum(f.validation_priority for f in open_rows),
        "unassigned": sum(not f.assignee for f in open_rows),
        "overdue": sum(bool(f.due_date) and f.due_date < utcnow().date().isoformat() for f in open_rows),
        "new_threat_matches": db.scalar(matched) or 0,
        "feeds": [{"name": f["id"], "status": f["status"]} for f in list_feeds(ctx)],
    }


def _blank() -> dict[str, Any]:
    names = (
        "severity",
        "applicability",
        "review_status",
        "risk_band",
        "finding_type",
        "confidence",
        "assignee",
        "asset_id",
    )
    return dict.fromkeys(names, "") | {"state": "open", "kev": False, "validation_priority": False}


@router.get(ORG + "/intelligence/summary")
def get_summary(org_id: str, ctx: Context = Depends(context)) -> dict[str, Any]:
    return summary(ctx, member_org(org_id, ctx).id)


REPORTS = ("executive", "vulnerability", "third-party", "threat", "choke-point")


@router.get(ORG + "/reports/{kind}")
def report(org_id: str, kind: str, ctx: Context = Depends(require("data.export"))) -> dict[str, Any]:
    """Structured report. The interface renders and prints this exact data."""
    org = member_org(org_id, ctx)
    if kind not in REPORTS:
        raise not_found("Report")
    now = utcnow()
    totals = summary(ctx, org.id)
    seen = ctx.db.execute(
        select(func.min(Asset.first_seen_at), func.max(Asset.last_seen_at), func.count()).where(
            Asset.organisation_id == org.id, Asset.merged_into_id.is_(None)
        )
    ).one()
    limits = ["No exploit was attempted. Nothing here shows that an asset can be attacked."]
    bad = [f["name"] for f in totals["feeds"] if f["status"] != "ok"]
    if bad:
        limits.append(f"These sources are missing, failed or stale: {', '.join(bad)}.")
    never = ctx.db.scalar(
        select(func.count()).select_from(Asset).where(Asset.organisation_id == org.id, Asset.live_verified.is_(False))
    )
    if never:
        limits.append(f"{never} assets were never contacted, so nothing is known about their current state.")
    data: dict[str, Any] = {"summary": totals}
    top = Paging(page=1, page_size=20, sort="", q="")
    if kind in ("executive", "vulnerability"):
        top = Paging(page=1, page_size=10 if kind == "executive" else 200, sort="", q="")
        rows, _ = paginate(
            ctx.db, FindingFilters(**_blank()).apply(org.id, ""), top, FINDING_SORTS, "-risk_score", Finding.id
        )
        data["findings"] = [f.model_dump(mode="json") for f in _finding_rows(ctx, rows)]
    if kind in ("executive", "choke-point"):
        data["choke_points"] = g.choke_points(g.snapshot(ctx.db, org.id).graph)
        limits += g.ASSUMPTIONS if kind == "choke-point" else g.ASSUMPTIONS[-1:]
    if kind in ("executive", "third-party"):
        data["third_parties"] = list_third_parties(org.id, top, "", "", ctx).items
        limits.append("A technical dependency does not show a contract with the provider.")
    if kind == "threat":
        data["indicators"] = list_indicators(org.id, top, "", "", "", True, ctx).items
        limits.append("A match shows shared data. It does not identify an attacker or prove an incident.")
    ctx.audit(f"report.{kind}", "report", kind, f"Generated {kind} report", organisation_id=org.id)
    ctx.db.commit()
    return {
        "kind": kind,
        "workspace": org.name,
        "data_mode": org.data_mode,
        "simulated": org.data_mode == "SYNTHETIC",
        "generated_at": now,
        "generated_by": ctx.user.username,
        "data_from": seen[0] or now,
        "data_to": seen[1] or now,
        "asset_count": seen[2],
        "risk_formula": risk.weights()["version"],
        "limitations": limits,
    } | data
