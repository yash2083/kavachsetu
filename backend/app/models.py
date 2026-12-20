"""Relational source of truth. Every domain row is owned by one organisation (workspace)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .db import UTCDateTime, utcnow


def new_id() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON, datetime: UTCDateTime()}


class Row(Base):
    __abstract__ = True
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


def org_fk() -> Mapped[str]:
    return mapped_column(ForeignKey("organisations.id"), index=True)


class Organisation(Row):
    __tablename__ = "organisations"
    name: Mapped[str] = mapped_column(String(200), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    # LOCAL_LAB | PUBLIC_SEED | AUTHORISED_ASSESSMENT | SYNTHETIC
    data_mode: Mapped[str] = mapped_column(String(30))


class User(Row):
    __tablename__ = "users"
    username: Mapped[str] = mapped_column(String(100), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[str] = mapped_column(String(40))
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class Membership(Base):
    __tablename__ = "memberships"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(ForeignKey("organisations.id"), primary_key=True)


class UserSession(Row):
    __tablename__ = "user_sessions"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime]
    reauth_at: Mapped[datetime | None]


class LoginFailure(Row):
    __tablename__ = "login_failures"
    key: Mapped[str] = mapped_column(String(200), index=True)


class AssessmentApproval(Row):
    """P3-J signed, two-person written approval record for external assessment scopes."""

    __tablename__ = "assessment_approvals"
    organisation_id: Mapped[str] = org_fk()
    name: Mapped[str] = mapped_column(String(200))
    reference: Mapped[str] = mapped_column(String(200))
    # pending_second_approval | approved | rejected | revoked
    status: Mapped[str] = mapped_column(String(30), default="pending_second_approval", index=True)
    scope_type: Mapped[str] = mapped_column(String(40))
    hosts: Mapped[list[Any]]
    approved_ips: Mapped[list[Any]] = mapped_column(default=list)
    ports: Mapped[list[Any]] = mapped_column(default=list)
    url_prefixes: Mapped[list[Any]] = mapped_column(default=list)
    prohibited_paths: Mapped[list[Any]] = mapped_column(default=list)
    allowed_methods: Mapped[list[Any]] = mapped_column(default=list)
    allowed_categories: Mapped[list[Any]] = mapped_column(default=list)
    max_requests_per_job: Mapped[int] = mapped_column(Integer, default=50)
    max_requests_per_day: Mapped[int] = mapped_column(Integer, default=200)
    min_delay_ms: Mapped[int] = mapped_column(Integer, default=500)
    max_depth: Mapped[int] = mapped_column(Integer, default=1)
    window_start: Mapped[str] = mapped_column(String(5), default="")
    window_end: Mapped[str] = mapped_column(String(5), default="")
    starts_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    source_addresses: Mapped[str] = mapped_column(String(300), default="")
    emergency_contact: Mapped[str] = mapped_column(String(300), default="")
    stop_conditions: Mapped[str] = mapped_column(Text, default="")
    production_exploitation_excluded: Mapped[bool] = mapped_column(Boolean, default=True)
    authenticated_testing_allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    third_parties_included: Mapped[bool] = mapped_column(Boolean, default=False)
    checklist: Mapped[dict[str, Any]] = mapped_column(default=dict)
    document_hash: Mapped[str] = mapped_column(String(64), default="")
    requested_by: Mapped[str] = mapped_column(String(100))
    requested_by_role: Mapped[str] = mapped_column(String(40))
    requested_at: Mapped[datetime] = mapped_column(default=utcnow)
    approved_by: Mapped[str] = mapped_column(String(100), default="")
    approved_by_role: Mapped[str] = mapped_column(String(40), default="")
    approved_at: Mapped[datetime | None]
    decision_reason: Mapped[str] = mapped_column(Text, default="")
    revoked_by: Mapped[str] = mapped_column(String(100), default="")
    revoked_at: Mapped[datetime | None]
    revoke_reason: Mapped[str] = mapped_column(Text, default="")


class Scope(Row):
    __tablename__ = "scopes"
    organisation_id: Mapped[str] = org_fk()
    approval_id: Mapped[str | None] = mapped_column(ForeignKey("assessment_approvals.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    scope_type: Mapped[str] = mapped_column(String(40))
    # [{"host": "127.0.0.1", "include_subdomains": false}]
    hosts: Mapped[list[Any]]
    approved_ips: Mapped[list[Any]] = mapped_column(default=list)
    ports: Mapped[list[Any]] = mapped_column(default=list)
    url_prefixes: Mapped[list[Any]] = mapped_column(default=list)
    prohibited_paths: Mapped[list[Any]] = mapped_column(default=list)
    allowed_methods: Mapped[list[Any]] = mapped_column(default=list)
    allowed_categories: Mapped[list[Any]] = mapped_column(default=list)
    max_requests_per_job: Mapped[int] = mapped_column(Integer, default=100)
    max_requests_per_day: Mapped[int] = mapped_column(Integer, default=1000)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=1)
    min_delay_ms: Mapped[int] = mapped_column(Integer, default=100)
    max_depth: Mapped[int] = mapped_column(Integer, default=2)
    # UTC "HH:MM"; both empty means any time.
    window_start: Mapped[str] = mapped_column(String(5), default="")
    window_end: Mapped[str] = mapped_column(String(5), default="")
    starts_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    authorising_contact: Mapped[str] = mapped_column(String(200), default="")
    authorisation_reference: Mapped[str] = mapped_column(String(200), default="")
    status: Mapped[str] = mapped_column(String(20), default="active")
    kill_switch: Mapped[bool] = mapped_column(Boolean, default=False)


class ControlFlag(Base):
    """Global switches. `emergency_stop` is the only one today."""

    __tablename__ = "control_flags"
    name: Mapped[str] = mapped_column(String(50), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class ScanJob(Row):
    __tablename__ = "scan_jobs"
    __table_args__ = (UniqueConstraint("organisation_id", "idempotency_key"),)
    organisation_id: Mapped[str] = org_fk()
    scope_id: Mapped[str | None] = mapped_column(ForeignKey("scopes.id"), index=True)
    profile: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    control: Mapped[str] = mapped_column(String(10), default="run")
    requested_by: Mapped[str] = mapped_column(String(100))
    retry_of: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id"))
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    # Frozen copy of what the operator approved; the live scope is still re-read per request.
    scope_snapshot: Mapped[dict[str, Any]] = mapped_column(default=dict)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    heartbeat_at: Mapped[datetime | None]
    request_count: Mapped[int] = mapped_column(Integer, default=0)
    error_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_count: Mapped[int] = mapped_column(Integer, default=0)
    status_histogram: Mapped[dict[str, Any]] = mapped_column(default=dict)
    result: Mapped[dict[str, Any]] = mapped_column(default=dict)
    stop_reason: Mapped[str] = mapped_column(Text, default="")
    synthetic_lab: Mapped[bool] = mapped_column(Boolean, default=False)


class ScanEvent(Row):
    __tablename__ = "scan_events"
    scan_job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40))
    message: Mapped[str] = mapped_column(Text)


class ScanSnapshot(Row):
    """State observed by one scan, plus its difference from the previous complete scan."""

    __tablename__ = "scan_snapshots"
    organisation_id: Mapped[str] = org_fk()
    scan_job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), unique=True)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id"), index=True)
    profile: Mapped[str] = mapped_column(String(40))
    partial: Mapped[bool] = mapped_column(Boolean)
    baseline_job_id: Mapped[str | None] = mapped_column(String(32))
    state: Mapped[dict[str, Any]]
    changes: Mapped[list[Any]] = mapped_column(default=list)


class Evidence(Row):
    __tablename__ = "evidence"
    organisation_id: Mapped[str] = org_fk()
    scan_job_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    evidence_type: Mapped[str] = mapped_column(String(50))
    source_name: Mapped[str] = mapped_column(String(200))
    source_reference: Mapped[str] = mapped_column(Text)
    collector: Mapped[str] = mapped_column(String(100))
    # LOCAL_LAB | PUBLIC_SOURCE | SIMULATED | LIVE_AUTHORISED
    source_class: Mapped[str] = mapped_column(String(30))
    collected_at: Mapped[datetime]
    content: Mapped[str] = mapped_column(Text)
    content_hash: Mapped[str] = mapped_column(String(64))
    redactions: Mapped[int] = mapped_column(Integer, default=0)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    # Retention removes the content but keeps the record and its original hash.
    expired_at: Mapped[datetime | None]


class Asset(Row):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("organisation_id", "asset_type", "canonical_identifier"),
        Index("ix_assets_org_seen", "organisation_id", "last_seen_at"),
    )
    organisation_id: Mapped[str] = org_fk()
    asset_type: Mapped[str] = mapped_column(String(40))
    canonical_identifier: Mapped[str] = mapped_column(String(500))
    display_name: Mapped[str] = mapped_column(String(500))
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    lifecycle_status: Mapped[str] = mapped_column(String(40), default="newly_discovered")
    missed_scans: Mapped[int] = mapped_column(Integer, default=0)
    environment: Mapped[str] = mapped_column(String(20), default="Unknown")
    environment_basis: Mapped[str] = mapped_column(String(20), default="unknown")
    environment_confidence: Mapped[str] = mapped_column(String(20), default="Unverified")
    environment_signals: Mapped[list[Any]] = mapped_column(default=list)
    ownership_status: Mapped[str] = mapped_column(String(30), default="candidate")
    ownership_confidence: Mapped[str] = mapped_column(String(20), default="Unverified")
    criticality: Mapped[str] = mapped_column(String(20), default="Not set")
    source_class: Mapped[str] = mapped_column(String(30))
    live_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    merged_into_id: Mapped[str | None] = mapped_column(ForeignKey("assets.id"))


class AssetObservation(Row):
    __tablename__ = "asset_observations"
    __table_args__ = (UniqueConstraint("asset_id", "scan_job_id", "source_name", "observation_hash"),)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    scan_job_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    source_name: Mapped[str] = mapped_column(String(200))
    observed_value: Mapped[dict[str, Any]]
    observation_hash: Mapped[str] = mapped_column(String(64))
    observed_at: Mapped[datetime]
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    confidence: Mapped[str] = mapped_column(String(20))


class Endpoint(Row):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("asset_id", "method", "path"),)
    organisation_id: Mapped[str] = org_fk()
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(1000))
    parameter_names: Mapped[list[Any]] = mapped_column(default=list)
    api_type: Mapped[str] = mapped_column(String(20), default="unknown")
    api_version: Mapped[str] = mapped_column(String(30), default="")
    content_type: Mapped[str] = mapped_column(String(100), default="")
    response_status: Mapped[int | None]
    authentication: Mapped[str] = mapped_column(String(20), default="unknown")
    documentation_reference: Mapped[str] = mapped_column(String(1000), default="")
    # observed (a response was seen) | documented (spec) | inferred (string in a script)
    basis: Mapped[str] = mapped_column(String(20))
    discovery_source: Mapped[str] = mapped_column(String(50))
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))


class TechnologyFingerprint(Row):
    __tablename__ = "technologies"
    __table_args__ = (UniqueConstraint("asset_id", "product", "version", "rule_id"),)
    organisation_id: Mapped[str] = org_fk()
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    product_raw: Mapped[str] = mapped_column(String(300))
    product: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(50))
    version: Mapped[str] = mapped_column(String(60), default="")
    version_status: Mapped[str] = mapped_column(String(20))  # exact | range | version_unknown
    rule_id: Mapped[str] = mapped_column(String(80))
    confidence: Mapped[str] = mapped_column(String(20))
    conflict: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))


class Relationship(Row):
    __tablename__ = "relationships"
    __table_args__ = (UniqueConstraint("source_asset_id", "target_asset_id", "relationship_type"),)
    organisation_id: Mapped[str] = org_fk()
    source_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    target_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    relationship_type: Mapped[str] = mapped_column(String(50))
    basis: Mapped[str] = mapped_column(String(20))  # observed | inferred
    confidence: Mapped[str] = mapped_column(String(20))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]


class AnalystNote(Row):
    __tablename__ = "analyst_notes"
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    author: Mapped[str] = mapped_column(String(100))
    body: Mapped[str] = mapped_column(Text)


class AuditEvent(Row):
    __tablename__ = "audit_events"
    organisation_id: Mapped[str | None] = mapped_column(ForeignKey("organisations.id"), index=True)
    actor: Mapped[str] = mapped_column(String(100), index=True)
    actor_type: Mapped[str] = mapped_column(String(20))  # human | worker
    action: Mapped[str] = mapped_column(String(60), index=True)
    object_type: Mapped[str] = mapped_column(String(40))
    object_id: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(20))  # success | denied | failure
    summary: Mapped[str] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(Text, default="")
    correlation_id: Mapped[str] = mapped_column(String(40), index=True)


class ServiceHeartbeat(Base):
    __tablename__ = "service_heartbeats"
    name: Mapped[str] = mapped_column(String(50), primary_key=True)
    at: Mapped[datetime]
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)


# --- security intelligence -------------------------------------------------------------------


class FeedState(Base):
    """Publication time, retrieval time and failures are separate facts and stay separate."""

    __tablename__ = "feed_states"
    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    source: Mapped[str] = mapped_column(Text)
    terms: Mapped[str] = mapped_column(Text, default="")
    published_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    last_attempt_at: Mapped[datetime]
    status: Mapped[str] = mapped_column(String(20))  # ok | failed
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    rejected_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(40), default="")
    disputed: Mapped[bool] = mapped_column(Boolean, default=False)
    published_at: Mapped[datetime | None]
    modified_at: Mapped[datetime | None]
    cvss_version: Mapped[str] = mapped_column(String(10), default="")
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str] = mapped_column(String(200), default="")
    # [[{vendor, product, version, start, start_incl, end, end_incl, vulnerable}]]: OR of AND groups.
    configurations: Mapped[list[Any]] = mapped_column(default=list)
    references: Mapped[list[Any]] = mapped_column(default=list)
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    epss_date: Mapped[str] = mapped_column(String(10), default="")
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_added: Mapped[str] = mapped_column(String(10), default="")
    kev_due: Mapped[str] = mapped_column(String(10), default="")
    kev_action: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class VulnerableProduct(Base):
    """Index from product to CVE so matching never scans every configuration."""

    __tablename__ = "vulnerable_products"
    vendor: Mapped[str] = mapped_column(String(100), primary_key=True)
    product: Mapped[str] = mapped_column(String(150), primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"), primary_key=True)


class DistroFix(Base):
    __tablename__ = "distro_fixes"
    distro: Mapped[str] = mapped_column(String(30), primary_key=True)
    release: Mapped[str] = mapped_column(String(40), primary_key=True)
    package: Mapped[str] = mapped_column(String(120), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    status: Mapped[str] = mapped_column(String(30))
    fixed_version: Mapped[str] = mapped_column(String(100), default="")


class Finding(Row):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("asset_id", "key", "product"),)
    organisation_id: Mapped[str] = org_fk()
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    finding_type: Mapped[str] = mapped_column(String(30))  # vulnerability | configuration
    key: Mapped[str] = mapped_column(String(80), index=True)
    product: Mapped[str] = mapped_column(String(200), default="")
    detected_version: Mapped[str] = mapped_column(String(100), default="")
    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20))
    applicability: Mapped[str] = mapped_column(String(40))
    confidence: Mapped[str] = mapped_column(String(20))
    exploitability: Mapped[str] = mapped_column(String(40), default="not_tested")
    # {judge, skeptic, validator, supporting, contradicting, missing}
    assessment: Mapped[dict[str, Any]] = mapped_column(default=dict)
    assessment_hash: Mapped[str] = mapped_column(String(64), default="")
    current: Mapped[bool] = mapped_column(Boolean, default=True)
    risk_score: Mapped[float | None] = mapped_column(Float)
    risk_band: Mapped[str] = mapped_column(String(20), default="Not scored")
    risk_detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    risk_override: Mapped[str] = mapped_column(String(20), default="")
    validation_priority: Mapped[bool] = mapped_column(Boolean, default=False)
    review_status: Mapped[str] = mapped_column(String(30), default="new")
    false_positive_reason: Mapped[str] = mapped_column(Text, default="")
    assignee: Mapped[str] = mapped_column(String(100), default="")
    due_date: Mapped[str] = mapped_column(String(10), default="")
    ticket: Mapped[str] = mapped_column(String(200), default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))


class FindingEvent(Row):
    __tablename__ = "finding_events"
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), index=True)
    actor: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(40))
    before: Mapped[str] = mapped_column(Text, default="")
    after: Mapped[str] = mapped_column(Text, default="")
    comment: Mapped[str] = mapped_column(Text, default="")


class Remark(Row):
    """A drafted explanation. It is never a decision, and it is unusable until an analyst approves it."""

    __tablename__ = "remarks"
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), index=True)
    source: Mapped[str] = mapped_column(String(20))  # model | template
    model: Mapped[str] = mapped_column(String(100), default="")
    prompt_version: Mapped[str] = mapped_column(String(20), default="")
    fallback_reason: Mapped[str] = mapped_column(Text, default="")
    content: Mapped[dict[str, Any]]
    status: Mapped[str] = mapped_column(String(20), default="draft")  # draft | approved | rejected
    reviewer: Mapped[str] = mapped_column(String(100), default="")


class ThirdParty(Row):
    __tablename__ = "third_parties"
    __table_args__ = (UniqueConstraint("organisation_id", "name"),)
    organisation_id: Mapped[str] = org_fk()
    name: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(50))
    identity: Mapped[str] = mapped_column(String(20), default="inferred")  # inferred | confirmed | rejected
    confidence: Mapped[str] = mapped_column(String(20))
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]


class Dependency(Row):
    __tablename__ = "dependencies"
    __table_args__ = (UniqueConstraint("source_asset_id", "via_asset_id", "kind"),)
    organisation_id: Mapped[str] = org_fk()
    source_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    via_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    third_party_id: Mapped[str] = mapped_column(ForeignKey("third_parties.id"), index=True)
    kind: Mapped[str] = mapped_column(String(50))
    basis: Mapped[str] = mapped_column(String(20))
    confidence: Mapped[str] = mapped_column(String(20))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    last_seen_at: Mapped[datetime]


class ThreatIndicator(Row):
    __tablename__ = "threat_indicators"
    __table_args__ = (UniqueConstraint("organisation_id", "source_name", "indicator_type", "value"),)
    organisation_id: Mapped[str] = org_fk()
    indicator_type: Mapped[str] = mapped_column(String(20))  # domain | ip | url | certificate
    value: Mapped[str] = mapped_column(String(1000))
    category: Mapped[str] = mapped_column(String(40))
    claim_status: Mapped[str] = mapped_column(String(30))
    source_name: Mapped[str] = mapped_column(String(200))
    source_reference: Mapped[str] = mapped_column(Text)
    source_class: Mapped[str] = mapped_column(String(30))
    handling: Mapped[str] = mapped_column(String(20), default="TLP:CLEAR")
    confidence: Mapped[str] = mapped_column(String(20))
    tags: Mapped[list[Any]] = mapped_column(default=list)
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    expires_at: Mapped[datetime]


class IndicatorMatch(Row):
    __tablename__ = "indicator_matches"
    __table_args__ = (UniqueConstraint("indicator_id", "asset_id", "method"),)
    organisation_id: Mapped[str] = org_fk()
    indicator_id: Mapped[str] = mapped_column(ForeignKey("threat_indicators.id"), index=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    method: Mapped[str] = mapped_column(String(40))
    explanation: Mapped[str] = mapped_column(Text)
    confidence: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20), default="new")  # new | confirmed | dismissed
    reviewer: Mapped[str] = mapped_column(String(100), default="")
    reason: Mapped[str] = mapped_column(Text, default="")


# --- decision support ------------------------------------------------------------------------


class BusinessService(Row):
    __tablename__ = "business_services"
    __table_args__ = (UniqueConstraint("organisation_id", "name"),)
    organisation_id: Mapped[str] = org_fk()
    name: Mapped[str] = mapped_column(String(200))
    criticality: Mapped[str] = mapped_column(String(20))
    data_sensitivity: Mapped[str] = mapped_column(String(20))
    availability: Mapped[str] = mapped_column(String(20))
    owner: Mapped[str] = mapped_column(String(200), default="")
    notes: Mapped[str] = mapped_column(Text, default="")


class ServiceMapping(Row):
    __tablename__ = "service_mappings"
    __table_args__ = (UniqueConstraint("service_id", "asset_id"),)
    service_id: Mapped[str] = mapped_column(ForeignKey("business_services.id"), index=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    reason: Mapped[str] = mapped_column(Text)
    mapped_by: Mapped[str] = mapped_column(String(100))


class GraphSnapshot(Row):
    __tablename__ = "graph_snapshots"
    organisation_id: Mapped[str] = org_fk()
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    graph: Mapped[dict[str, Any]]


class Simulation(Row):
    __tablename__ = "simulations"
    organisation_id: Mapped[str] = org_fk()
    name: Mapped[str] = mapped_column(String(200))
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("graph_snapshots.id"))
    model_version: Mapped[str] = mapped_column(String(20))
    actions: Mapped[list[Any]]
    before: Mapped[dict[str, Any]]
    after: Mapped[dict[str, Any]]
    created_by: Mapped[str] = mapped_column(String(100))


class Remediation(Row):
    __tablename__ = "remediations"
    organisation_id: Mapped[str] = org_fk()
    simulation_id: Mapped[str | None] = mapped_column(ForeignKey("simulations.id"))
    title: Mapped[str] = mapped_column(String(300))
    action: Mapped[str] = mapped_column(Text)
    owner: Mapped[str] = mapped_column(String(200), default="")
    finding_ids: Mapped[list[Any]]
    expected: Mapped[dict[str, Any]] = mapped_column(default=dict)
    status: Mapped[str] = mapped_column(String(30), default="proposed")
    history: Mapped[list[Any]] = mapped_column(default=list)
    implemented_at: Mapped[datetime | None]


class Schedule(Row):
    __tablename__ = "schedules"
    __table_args__ = (UniqueConstraint("scope_id", "profile"),)
    organisation_id: Mapped[str] = org_fk()
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id"))
    profile: Mapped[str] = mapped_column(String(40))
    interval_hours: Mapped[int] = mapped_column(Integer, default=48)
    jitter_minutes: Mapped[int] = mapped_column(Integer, default=30)
    quiet_start: Mapped[str] = mapped_column(String(5), default="")
    quiet_end: Mapped[str] = mapped_column(String(5), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime] = mapped_column(index=True)
    last_run_at: Mapped[datetime | None]
    last_job_id: Mapped[str | None] = mapped_column(String(32))
    last_outcome: Mapped[str] = mapped_column(Text, default="")
    failures: Mapped[int] = mapped_column(Integer, default=0)
    hold_reason: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(100))


class Notification(Row):
    __tablename__ = "notifications"
    organisation_id: Mapped[str] = org_fk()
    kind: Mapped[str] = mapped_column(String(40))
    message: Mapped[str] = mapped_column(Text)
    link: Mapped[str] = mapped_column(String(300), default="")
    acknowledged_by: Mapped[str] = mapped_column(String(100), default="")


class SavedView(Row):
    __tablename__ = "saved_views"
    __table_args__ = (UniqueConstraint("user_id", "organisation_id", "resource", "name"),)
    organisation_id: Mapped[str] = org_fk()
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    resource: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(100))
    query: Mapped[str] = mapped_column(Text)
    hidden_columns: Mapped[list[Any]] = mapped_column(default=list)


# --- multi-agent orchestration -----------------------------------------------------------------


class AgentRun(Row):
    """One bounded multi-agent investigation run. Every decision and tool call is recorded below."""

    __tablename__ = "agent_runs"
    organisation_id: Mapped[str] = org_fk()
    scope_id: Mapped[str | None] = mapped_column(ForeignKey("scopes.id"), index=True)
    approval_id: Mapped[str | None] = mapped_column(ForeignKey("assessment_approvals.id"), index=True)
    # LOCAL_LAB | PASSIVE_INTELLIGENCE | AUTHORISED_ASSESSMENT | SIMULATED
    mode: Mapped[str] = mapped_column(String(30), index=True)
    # LAB_DEMO | BANK_PRIVATE
    deployment_mode: Mapped[str] = mapped_column(String(20), default="LAB_DEMO")
    objective: Mapped[str] = mapped_column(Text)
    # queued | running | waiting_approval | completed | failed | blocked | cancelled
    status: Mapped[str] = mapped_column(String(30), default="queued", index=True)
    provider: Mapped[str] = mapped_column(String(40), default="none")
    model: Mapped[str] = mapped_column(String(120), default="")
    prompt_version: Mapped[str] = mapped_column(String(20), default="1.0")
    use_llm: Mapped[bool] = mapped_column(Boolean, default=True)
    max_steps: Mapped[int] = mapped_column(Integer, default=16)
    steps_used: Mapped[int] = mapped_column(Integer, default=0)
    plan: Mapped[list[Any]] = mapped_column(default=list)
    summary: Mapped[dict[str, Any]] = mapped_column(default=dict)
    stop_reason: Mapped[str] = mapped_column(Text, default="")
    requested_by: Mapped[str] = mapped_column(String(100))
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]


class AgentStep(Row):
    __tablename__ = "agent_steps"
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_runs.id"), index=True)
    organisation_id: Mapped[str] = org_fk()
    sequence: Mapped[int] = mapped_column(Integer)
    agent_name: Mapped[str] = mapped_column(String(40), index=True)
    # queued | running | waiting_approval | completed | failed | blocked
    status: Mapped[str] = mapped_column(String(30))
    verdict: Mapped[str] = mapped_column(String(40), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    input_refs: Mapped[list[Any]] = mapped_column(default=list)
    output_data: Mapped[dict[str, Any]] = mapped_column(default=dict)
    evidence_ids: Mapped[list[Any]] = mapped_column(default=list)
    error: Mapped[str] = mapped_column(Text, default="")
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime]


class AgentToolCall(Row):
    __tablename__ = "agent_tool_calls"
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_runs.id"), index=True)
    step_id: Mapped[str] = mapped_column(ForeignKey("agent_steps.id"), index=True)
    organisation_id: Mapped[str] = org_fk()
    agent_name: Mapped[str] = mapped_column(String(40))
    tool_name: Mapped[str] = mapped_column(String(60), index=True)
    arguments: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # allow | deny
    policy_decision: Mapped[str] = mapped_column(String(10))
    policy_code: Mapped[str] = mapped_column(String(60))
    policy_reason: Mapped[str] = mapped_column(Text)
    result_hash: Mapped[str] = mapped_column(String(64), default="")
    result_summary: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list[Any]] = mapped_column(default=list)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
