"""Request and response contracts. Responses list fields explicitly, so new columns are never leaked."""

import ipaddress
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from ..normalise import normalise_host, parse_ip
from ..scope_guard import APPROVAL_CHECKLIST_ITEMS, CATEGORIES, is_lab_address

LAB_SUFFIXES = (".localhost", ".test", ".internal")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


# --- requests --------------------------------------------------------------------------------


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


class PasswordIn(BaseModel):
    password: str = Field(min_length=1, max_length=200)


def clock(value: str) -> str:
    if value and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", value):
        raise ValueError("use 24-hour HH:MM in UTC")
    return value


class ScopeHost(Strict):
    host: str = Field(max_length=253)
    include_subdomains: bool = False

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        if "*" in value:
            raise ValueError("wildcards are not accepted; use include_subdomains")
        return normalise_host(value)


class ScopeIn(Strict):
    """Only LAB scopes can be created in this release; other types need the approval workflow."""

    name: str = Field(min_length=3, max_length=200)
    scope_type: Literal["LAB"] = "LAB"
    hosts: list[ScopeHost] = Field(min_length=1, max_length=10)
    approved_ips: list[str] = Field(min_length=1, max_length=10)
    ports: list[int] = Field(min_length=1, max_length=5)
    url_prefixes: list[str] = Field(default_factory=list, max_length=20)
    prohibited_paths: list[str] = Field(default_factory=list, max_length=50)
    allowed_methods: list[Literal["GET", "HEAD"]] = ["GET"]
    allowed_categories: list[str] = Field(default=list(CATEGORIES), min_length=1)
    max_requests_per_job: int = Field(200, ge=1, le=500)
    max_requests_per_day: int = Field(2000, ge=1, le=5000)
    # The worker sends one request at a time; a larger value would promise something untrue.
    max_concurrency: int = Field(1, ge=1, le=1)
    min_delay_ms: int = Field(50, ge=20, le=60_000)
    max_depth: int = Field(2, ge=0, le=4)
    window_start: str = ""
    window_end: str = ""
    starts_at: AwareDatetime
    expires_at: AwareDatetime
    authorising_contact: str = Field(min_length=3, max_length=200)
    authorisation_reference: str = Field(min_length=3, max_length=200)

    @field_validator("approved_ips")
    @classmethod
    def _lab_ips(cls, values: list[str]) -> list[str]:
        out = []
        for value in values:
            net = ipaddress.ip_network(value, strict=False)
            if net.num_addresses > 256:
                raise ValueError("a lab range may contain at most 256 addresses")
            if not (is_lab_address(net[0]) and is_lab_address(net[-1])) and not net[0].is_loopback:
                raise ValueError("lab addresses must be loopback or private")
            out.append(str(net))
        return out

    @field_validator("ports")
    @classmethod
    def _ports(cls, values: list[int]) -> list[int]:
        if any(not 1 <= p <= 65535 for p in values):
            raise ValueError("ports must be between 1 and 65535")
        return sorted(set(values))

    @field_validator("url_prefixes", "prohibited_paths")
    @classmethod
    def _paths(cls, values: list[str]) -> list[str]:
        if any(not v.startswith("/") or len(v) > 200 for v in values):
            raise ValueError("paths must start with /")
        return values

    @field_validator("allowed_categories")
    @classmethod
    def _categories(cls, values: list[str]) -> list[str]:
        unknown = set(values) - set(CATEGORIES)
        if unknown:
            raise ValueError(f"unknown categories: {', '.join(sorted(unknown))}")
        return values

    _clock = field_validator("window_start", "window_end")(clock)

    @model_validator(mode="after")
    def _consistent(self) -> "ScopeIn":
        for entry in self.hosts:
            ip = parse_ip(entry.host)
            if ip is not None:
                if not is_lab_address(ip):
                    raise ValueError("lab hosts must be loopback or private addresses")
            elif "." in entry.host and not entry.host.endswith(LAB_SUFFIXES):
                raise ValueError(
                    "lab hosts must be an IP address, a single-label name, or end in .localhost, .test or .internal"
                )
        if self.expires_at <= self.starts_at:
            raise ValueError("expiry must be after the start")
        if (self.expires_at - self.starts_at).days > 366:
            raise ValueError("an approval may last at most one year")
        if bool(self.window_start) != bool(self.window_end):
            raise ValueError("set both ends of the window, or neither")
        return self


class ScanIn(Strict):
    scope_id: str = Field(max_length=32)
    profile: str = Field(max_length=40)


class ReasonIn(Strict):
    reason: str = Field(min_length=3, max_length=1000)


class KillSwitchIn(ReasonIn):
    enabled: bool


class ReviewIn(ReasonIn):
    """Exactly one decision per request keeps the audit trail readable."""

    ownership_status: (
        Literal["candidate", "attributed", "disputed", "rejected", "out_of_scope", "third_party_candidate"] | None
    ) = None
    environment: Literal["Production", "UAT", "QA", "Development", "Testing", "Sandbox", "Unknown"] | None = None
    criticality: Literal["Not set", "Low", "Medium", "High", "Critical"] | None = None
    duplicate_of: str | None = Field(None, max_length=32)

    @model_validator(mode="after")
    def _one(self) -> "ReviewIn":
        chosen = [self.ownership_status, self.environment, self.criticality, self.duplicate_of]
        if sum(v is not None for v in chosen) != 1:
            raise ValueError("provide exactly one change")
        return self


class NoteIn(Strict):
    body: str = Field(min_length=1, max_length=4000)


# --- responses -------------------------------------------------------------------------------


class SessionOut(BaseModel):
    username: str
    role: str
    permissions: list[str]
    csrf_token: str
    expires_at: datetime


class OrganisationIn(Strict):
    name: str = Field(min_length=3, max_length=200)
    description: str = Field("", max_length=1000)
    data_mode: Literal["LOCAL_LAB", "PUBLIC_SEED", "AUTHORISED_ASSESSMENT"]


class ApprovalIn(Strict):
    """P3-J approval request. Always enters `pending_second_approval`; never self-approved."""

    name: str = Field(min_length=3, max_length=200)
    reference: str = Field(min_length=3, max_length=200)
    scope_type: Literal["AUTHORISED_LOW_IMPACT", "AUTHORISED_ACTIVE_TEST"] = "AUTHORISED_LOW_IMPACT"
    hosts: list[ScopeHost] = Field(min_length=1, max_length=20)
    approved_ips: list[str] = Field(default_factory=list, max_length=20)
    ports: list[int] = Field(default=[443], min_length=1, max_length=5)
    url_prefixes: list[str] = Field(default_factory=list, max_length=20)
    prohibited_paths: list[str] = Field(default_factory=list, max_length=50)
    allowed_methods: list[Literal["GET", "HEAD"]] = ["GET"]
    allowed_categories: list[str] = Field(default=["http_metadata", "crawl", "js_parse", "api_spec"], min_length=1)
    max_requests_per_job: int = Field(50, ge=1, le=500)
    max_requests_per_day: int = Field(200, ge=1, le=5000)
    min_delay_ms: int = Field(500, ge=100, le=60_000)
    max_depth: int = Field(1, ge=0, le=3)
    window_start: str = ""
    window_end: str = ""
    starts_at: AwareDatetime
    expires_at: AwareDatetime
    source_addresses: str = Field(min_length=3, max_length=300)
    emergency_contact: str = Field(min_length=3, max_length=300)
    stop_conditions: str = Field(min_length=10, max_length=2000)
    production_exploitation_excluded: bool = True
    authenticated_testing_allowed: bool = False
    third_parties_included: bool = False
    checklist: dict[str, str]

    @field_validator("approved_ips")
    @classmethod
    def _external_ips(cls, values: list[str]) -> list[str]:
        out = []
        for value in values:
            net = ipaddress.ip_network(value, strict=False)
            if not net[0].is_global or not net[-1].is_global or net.is_multicast:
                raise ValueError("authorised external assessment ranges must be globally routable public IPs")
            out.append(str(net))
        return out

    @field_validator("ports")
    @classmethod
    def _ports(cls, values: list[int]) -> list[int]:
        if any(not 1 <= p <= 65535 for p in values):
            raise ValueError("ports must be between 1 and 65535")
        return sorted(set(values))

    @field_validator("url_prefixes", "prohibited_paths")
    @classmethod
    def _paths(cls, values: list[str]) -> list[str]:
        if any(not v.startswith("/") or len(v) > 200 for v in values):
            raise ValueError("paths must start with /")
        return values

    @field_validator("allowed_categories")
    @classmethod
    def _categories(cls, values: list[str]) -> list[str]:
        unknown = set(values) - set(CATEGORIES)
        if unknown:
            raise ValueError(f"unknown categories: {', '.join(sorted(unknown))}")
        if "endpoint_verification" in values:
            raise ValueError("endpoint_verification is restricted to the local lab")
        return values

    _clock = field_validator("window_start", "window_end")(clock)

    @model_validator(mode="after")
    def _complete(self) -> "ApprovalIn":
        if not self.production_exploitation_excluded:
            raise ValueError("production exploitation must be explicitly excluded")
        if self.expires_at <= self.starts_at:
            raise ValueError("expiry must be after the start")
        if (self.expires_at - self.starts_at).days > 90:
            raise ValueError("external assessment approvals may last at most 90 days")
        if bool(self.window_start) != bool(self.window_end):
            raise ValueError("set both ends of the window, or neither")
        missing = [item for item in APPROVAL_CHECKLIST_ITEMS if not str(self.checklist.get(item, "")).strip()]
        if missing:
            raise ValueError(f"missing required checklist items: {', '.join(missing[:5])}")
        return self


class ApprovalDecisionIn(ReasonIn):
    decision: Literal["approved", "rejected"]


class OrganisationOut(Out):
    id: str
    name: str
    description: str
    data_mode: str
    operating_mode: str = ""


class ApprovalOut(Out):
    id: str
    organisation_id: str
    name: str
    reference: str
    status: str
    scope_type: str
    hosts: list[Any]
    approved_ips: list[str]
    ports: list[int]
    url_prefixes: list[str]
    prohibited_paths: list[str]
    allowed_methods: list[str]
    allowed_categories: list[str]
    max_requests_per_job: int
    max_requests_per_day: int
    min_delay_ms: int
    max_depth: int
    window_start: str
    window_end: str
    starts_at: datetime
    expires_at: datetime
    source_addresses: str
    emergency_contact: str
    stop_conditions: str
    production_exploitation_excluded: bool
    authenticated_testing_allowed: bool
    third_parties_included: bool
    checklist: dict[str, Any]
    document_hash: str
    requested_by: str
    requested_by_role: str
    requested_at: datetime
    approved_by: str
    approved_by_role: str
    approved_at: datetime | None
    decision_reason: str
    revoked_by: str
    revoked_at: datetime | None
    revoke_reason: str
    valid: bool = False
    validity_code: str = ""
    validity_reason: str = ""


class ScopeOut(Out):
    id: str
    approval_id: str | None = None
    name: str
    scope_type: str
    hosts: list[Any]
    approved_ips: list[str]
    ports: list[int]
    url_prefixes: list[str]
    prohibited_paths: list[str]
    allowed_methods: list[str]
    allowed_categories: list[str]
    max_requests_per_job: int
    max_requests_per_day: int
    max_concurrency: int
    min_delay_ms: int
    max_depth: int
    window_start: str
    window_end: str
    starts_at: datetime
    expires_at: datetime
    authorising_contact: str
    authorisation_reference: str
    status: str
    kill_switch: bool
    created_at: datetime
    # Evaluated now by ScopeGuard, so the UI never works out permission itself.
    permitted: bool = False
    state_code: str = ""
    state_reason: str = ""
    requests_last_day: int = 0


class JobOut(Out):
    id: str
    scope_id: str | None
    profile: str
    status: str
    control: str
    requested_by: str
    retry_of: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    request_count: int
    error_count: int
    blocked_count: int
    status_histogram: dict[str, int]
    result: dict[str, Any]
    stop_reason: str
    synthetic_lab: bool
    retryable: bool = False


class JobEventOut(Out):
    id: str
    kind: str
    message: str
    created_at: datetime


class JobDetailOut(JobOut):
    scope_snapshot: dict[str, Any]
    events: list[JobEventOut]
    changes: list[dict[str, Any]]
    baseline_job_id: str | None


class AssetOut(Out):
    id: str
    asset_type: str
    canonical_identifier: str
    display_name: str
    attributes: dict[str, Any]
    first_seen_at: datetime
    last_seen_at: datetime
    lifecycle_status: str
    environment: str
    environment_basis: str
    environment_confidence: str
    environment_signals: list[Any]
    ownership_status: str
    ownership_confidence: str
    criticality: str
    source_class: str
    live_verified: bool
    merged_into_id: str | None
    technology_summary: list[str] = []
    endpoint_count: int = 0


class ObservationOut(Out):
    id: str
    scan_job_id: str | None
    source_name: str
    observed_value: dict[str, Any]
    observed_at: datetime
    evidence_id: str
    confidence: str


class NoteOut(Out):
    id: str
    author: str
    body: str
    created_at: datetime


class RelationshipOut(BaseModel):
    id: str
    direction: Literal["outgoing", "incoming"]
    relationship_type: str
    basis: str
    confidence: str
    evidence_id: str
    last_seen_at: datetime
    asset_id: str
    asset_name: str
    asset_type: str


class AssetDetailOut(AssetOut):
    observations: list[ObservationOut]
    relationships: list[RelationshipOut]
    notes: list[NoteOut]
    merged_duplicates: list[str]


class EndpointOut(Out):
    id: str
    asset_id: str
    method: str
    path: str
    parameter_names: list[str]
    api_type: str
    api_version: str
    content_type: str
    response_status: int | None
    authentication: str
    documentation_reference: str
    basis: str
    discovery_source: str
    first_seen_at: datetime
    last_seen_at: datetime
    evidence_id: str
    asset_name: str = ""


class TechnologyOut(Out):
    id: str
    asset_id: str
    product: str
    product_raw: str
    category: str
    version: str
    version_status: str
    rule_id: str
    confidence: str
    conflict: bool
    first_seen_at: datetime
    last_seen_at: datetime
    evidence_id: str
    asset_name: str = ""


class EvidenceOut(Out):
    id: str
    evidence_type: str
    source_name: str
    source_reference: str
    collector: str
    source_class: str
    collected_at: datetime
    content_hash: str
    redactions: int
    truncated: bool
    scan_job_id: str | None


class EvidenceDetailOut(EvidenceOut):
    content: str
    expired_at: datetime | None
    hash_verified: bool


class AuditOut(Out):
    id: str
    created_at: datetime
    actor: str
    actor_type: str
    action: str
    object_type: str
    object_id: str
    outcome: str
    summary: str
    reason: str
    correlation_id: str
