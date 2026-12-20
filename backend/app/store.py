"""Idempotent writes shared by scans and passive imports. Callers own the transaction."""

import hashlib
import json
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import utcnow
from .models import (
    Asset,
    AssetObservation,
    AuditEvent,
    Dependency,
    Endpoint,
    Evidence,
    Finding,
    Relationship,
    TechnologyFingerprint,
    new_id,
)
from .redaction import redact
from .storage import get_evidence_store

BASIS_RANK = {"inferred": 0, "documented": 1, "observed": 2}


def digest(value: Any) -> str:
    raw = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def audit(
    db: Session,
    *,
    actor: str,
    action: str,
    object_type: str,
    object_id: str,
    summary: str,
    organisation_id: str | None = None,
    outcome: str = "success",
    reason: str = "",
    actor_type: str = "human",
    correlation_id: str = "",
) -> None:
    db.add(
        AuditEvent(
            actor=actor,
            actor_type=actor_type,
            action=action,
            object_type=object_type,
            object_id=object_id,
            organisation_id=organisation_id,
            outcome=outcome,
            summary=redact(summary)[0],
            reason=redact(reason)[0],
            correlation_id=correlation_id or new_id(),
        )
    )


def save_evidence(
    db: Session,
    *,
    organisation_id: str,
    scan_job_id: str | None,
    evidence_type: str,
    source_name: str,
    source_reference: str,
    collector: str,
    source_class: str,
    content: str,
    at: datetime,
) -> Evidence:
    # Redact before truncating so a secret cannot survive by straddling the cut.
    text, hits = redact(content)
    limit = get_settings().max_evidence_chars
    stored = text[:limit]
    store = get_evidence_store()
    content_hash = store.put(new_id(), stored)
    inline = stored if store.name == "database" else ""
    evidence = Evidence(
        id=new_id(),
        organisation_id=organisation_id,
        scan_job_id=scan_job_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=redact(source_reference)[0],
        collector=collector,
        source_class=source_class,
        content=inline,
        content_hash=content_hash,
        redactions=hits,
        truncated=len(text) > limit,
        collected_at=at,
    )
    db.add(evidence)
    db.flush()
    return evidence


def upsert_asset(
    db: Session,
    *,
    organisation_id: str,
    asset_type: str,
    identifier: str,
    evidence: Evidence,
    attributes: dict[str, Any],
    confidence: str,
    display_name: str = "",
    live: bool = False,
    ownership_status: str = "candidate",
    ownership_confidence: str = "Unverified",
) -> Asset:
    at = evidence.collected_at
    asset = db.scalar(
        select(Asset).where(
            Asset.organisation_id == organisation_id,
            Asset.asset_type == asset_type,
            Asset.canonical_identifier == identifier,
        )
    )
    if asset is None:
        asset = Asset(
            id=new_id(),
            organisation_id=organisation_id,
            asset_type=asset_type,
            canonical_identifier=identifier,
            display_name=display_name or identifier,
            attributes=attributes,
            first_seen_at=at,
            last_seen_at=at,
            source_class=evidence.source_class,
            live_verified=live,
            ownership_status=ownership_status,
            ownership_confidence=ownership_confidence,
        )
        db.add(asset)
        db.flush()
    else:
        seen_in_this_job = db.scalar(
            select(AssetObservation.id).where(
                AssetObservation.asset_id.in_([asset.id, asset.merged_into_id]),
                AssetObservation.scan_job_id == evidence.scan_job_id,
            )
        )
        if at >= asset.last_seen_at:
            merged = asset.attributes | attributes
            if merged != asset.attributes:
                asset.lifecycle_status = "changed"
                asset.attributes = merged
            elif not seen_in_this_job and evidence.source_name.startswith("scan:"):
                asset.lifecycle_status = "active"
            asset.last_seen_at = at
        asset.first_seen_at = min(asset.first_seen_at, at)
        asset.missed_scans = 0
        asset.live_verified = asset.live_verified or live

    # A merged duplicate keeps its own row; new evidence belongs to the canonical asset.
    target = db.get_one(Asset, asset.merged_into_id) if asset.merged_into_id else asset
    key = digest(attributes)
    exists = db.scalar(
        select(AssetObservation.id).where(
            AssetObservation.asset_id == target.id,
            AssetObservation.scan_job_id == evidence.scan_job_id,
            AssetObservation.source_name == evidence.source_name,
            AssetObservation.observation_hash == key,
        )
    )
    if not exists:
        db.add(
            AssetObservation(
                asset_id=target.id,
                scan_job_id=evidence.scan_job_id,
                source_name=evidence.source_name,
                observed_value=attributes,
                observation_hash=key,
                observed_at=at,
                evidence_id=evidence.id,
                confidence=confidence,
            )
        )
        db.flush()
    return target


def upsert_endpoint(
    db: Session,
    asset: Asset,
    evidence: Evidence,
    *,
    method: str,
    path: str,
    basis: str,
    source: str,
    parameters: list[str] | None = None,
    **fields: Any,
) -> Endpoint:
    """Method "ANY" means the method is unknown. One route is one row: learning the method promotes it."""
    at = evidence.collected_at
    same_path = db.scalars(
        select(Endpoint).where(Endpoint.asset_id == asset.id, Endpoint.path == path).order_by(Endpoint.method)
    ).all()
    endpoint = next((e for e in same_path if e.method == method), None)
    if endpoint is None and same_path and method == "ANY":
        endpoint = same_path[0]
    elif endpoint is None and method != "ANY":
        endpoint = next((e for e in same_path if e.method == "ANY"), None)
        if endpoint:
            endpoint.method = method
    if endpoint is None:
        endpoint = Endpoint(
            id=new_id(),
            organisation_id=asset.organisation_id,
            asset_id=asset.id,
            method=method,
            path=path,
            basis=basis,
            discovery_source=source,
            first_seen_at=at,
            last_seen_at=at,
            evidence_id=evidence.id,
            parameter_names=sorted(set(parameters or [])),
            **({"authentication": "unknown"} | fields),
        )
        db.add(endpoint)
    else:
        endpoint.last_seen_at = max(endpoint.last_seen_at, at)
        endpoint.first_seen_at = min(endpoint.first_seen_at, at)
        endpoint.parameter_names = sorted({*endpoint.parameter_names, *(parameters or [])})
        # A weaker source never overwrites a stronger one.
        if BASIS_RANK[basis] >= BASIS_RANK[endpoint.basis]:
            endpoint.basis, endpoint.discovery_source, endpoint.evidence_id = basis, source, evidence.id
            for name, value in fields.items():
                setattr(endpoint, name, value)
    db.flush()
    return endpoint


def upsert_technology(db: Session, asset: Asset, evidence: Evidence, match: Any) -> TechnologyFingerprint:
    at = evidence.collected_at
    tech = db.scalar(
        select(TechnologyFingerprint).where(
            TechnologyFingerprint.asset_id == asset.id,
            TechnologyFingerprint.product == match.product,
            TechnologyFingerprint.version == match.version,
            TechnologyFingerprint.rule_id == match.rule_id,
        )
    )
    if tech is None:
        tech = TechnologyFingerprint(
            id=new_id(),
            organisation_id=asset.organisation_id,
            asset_id=asset.id,
            product_raw=redact(match.raw)[0],
            product=match.product,
            category=match.category,
            version=match.version,
            version_status=match.version_status,
            rule_id=match.rule_id,
            confidence=match.confidence,
            first_seen_at=at,
            last_seen_at=at,
            evidence_id=evidence.id,
        )
        db.add(tech)
    else:
        tech.last_seen_at, tech.evidence_id = at, evidence.id
        tech.confidence = match.confidence
    db.flush()
    return tech


def upsert_relationship(
    db: Session, source: Asset, target: Asset, evidence: Evidence, *, kind: str, basis: str, confidence: str
) -> None:
    at = evidence.collected_at
    edge = db.scalar(
        select(Relationship).where(
            Relationship.source_asset_id == source.id,
            Relationship.target_asset_id == target.id,
            Relationship.relationship_type == kind,
        )
    )
    if edge is None:
        db.add(
            Relationship(
                organisation_id=source.organisation_id,
                source_asset_id=source.id,
                target_asset_id=target.id,
                relationship_type=kind,
                basis=basis,
                confidence=confidence,
                evidence_id=evidence.id,
                first_seen_at=at,
                last_seen_at=at,
            )
        )
    else:
        edge.last_seen_at, edge.evidence_id = at, evidence.id
    db.flush()


def expire_evidence(db: Session, days: int) -> int:
    """Drop old content that no current record relies on. The row, its source and its hash remain."""
    in_use: set[str] = set()
    for model in (Endpoint, TechnologyFingerprint, Relationship, Finding, Dependency):
        in_use |= set(db.scalars(select(model.evidence_id)))
    cutoff = utcnow() - timedelta(days=days)
    store = get_evidence_store()
    expired_hashes: list[str] = []
    count = 0
    for row in db.scalars(select(Evidence).where(Evidence.created_at < cutoff, Evidence.expired_at.is_(None))):
        if row.id not in in_use:
            row.content, row.expired_at = "", utcnow()
            expired_hashes.append(row.content_hash)
            count += 1
    if store.name != "database" and expired_hashes:
        db.flush()
        for ref in set(expired_hashes):
            still_live = db.scalar(
                select(Evidence.id).where(Evidence.content_hash == ref, Evidence.expired_at.is_(None)).limit(1)
            )
            if still_live is None:
                store.delete(ref)
    return count


def mark_conflicts(db: Session, asset_id: str, since: datetime) -> None:
    """Different exact versions of one product seen in the same scan lower confidence on both."""
    rows = db.scalars(select(TechnologyFingerprint).where(TechnologyFingerprint.asset_id == asset_id)).all()
    versions: dict[str, set[str]] = {}
    for row in rows:
        if row.version_status == "exact" and row.last_seen_at >= since:
            versions.setdefault(row.product, set()).add(row.version)
    for row in rows:
        row.conflict = (
            row.version_status == "exact" and row.last_seen_at >= since and len(versions.get(row.product, ())) > 1
        )
        if row.conflict:
            row.confidence = "Low"
