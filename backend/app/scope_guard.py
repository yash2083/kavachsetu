"""ScopeGuard: the only component that may say yes to a network request. Default is deny.

Collectors receive a `Decision` carrying the exact IP that was checked and must connect to that IP,
so a second DNS answer (rebinding) cannot move an approved request somewhere else.

External scopes (`AUTHORISED_LOW_IMPACT`, `AUTHORISED_ACTIVE_TEST`) additionally require BOTH:
  1. Server flag `KAV_AUTHORISED_ASSESSMENT_ENABLED=true` (always False in hosted demos).
  2. A valid, unexpired, untampered P3-J two-person `AssessmentApproval` record covering the scope.
"""

import hashlib
import ipaddress
import json
import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .config import get_settings
from .models import AssessmentApproval, Scope
from .normalise import InvalidTarget, IPAddress, ParsedUrl, host_matches, parse_ip, parse_url

SCOPE_TYPES = ("LAB", "PUBLIC_SEED", "PASSIVE_ONLY", "AUTHORISED_LOW_IMPACT", "AUTHORISED_ACTIVE_TEST")
NO_TRAFFIC_SCOPES = {"PUBLIC_SEED", "PASSIVE_ONLY"}
AUTHORISED_SCOPES = {"AUTHORISED_LOW_IMPACT", "AUTHORISED_ACTIVE_TEST"}

# Canonical three operating modes (+ SYNTHETIC for demonstration workspaces).
OPERATING_MODES: dict[str, str] = {
    "LOCAL_LAB": "LOCAL_LAB",
    "PUBLIC_SEED": "PASSIVE_INTELLIGENCE",
    "AUTHORISED_ASSESSMENT": "AUTHORISED_ASSESSMENT",
    "SYNTHETIC": "SIMULATED",
}

LOW_IMPACT = ("http_metadata", "crawl", "js_parse", "api_spec")
# Runs when the scope allows it, a resolver is configured and the host is a name.
OPTIONAL = ("dns_lookup",)
ACTIVE = ("endpoint_verification",)
CATEGORIES = LOW_IMPACT + OPTIONAL + ACTIVE
PROFILES: dict[str, tuple[str, ...]] = {
    "PASSIVE_ONLY": (),
    "LOW_IMPACT_DISCOVERY": LOW_IMPACT,
    "LAB_ACTIVE_TEST": LOW_IMPACT + ACTIVE,
}

# The 15 mandatory attestation items from docs/AU_PILOT_APPROVAL.md (P3-J).
APPROVAL_CHECKLIST_ITEMS: tuple[str, ...] = (
    "written_authorisation",
    "exact_targets",
    "third_party_boundary",
    "permitted_methods",
    "prohibited_paths",
    "rate_limits_and_budget",
    "testing_window",
    "source_addresses",
    "emergency_contact",
    "stop_conditions",
    "data_handling",
    "authenticated_testing_confirmed",
    "mobile_analysis_confirmed",
    "no_production_exploitation",
    "validity_dates",
)

METADATA_IPS = {ipaddress.ip_address(ip) for ip in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254")}
METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}

# Stays False by default; even when flipped or enabled via env, a valid two-person P3-J approval is required.
AUTHORISED_ASSESSMENT_AVAILABLE = False

Resolver = Callable[[str, int], list[str]]


def system_resolver(host: str, port: int) -> list[str]:
    return sorted({str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    reason: str
    target: ParsedUrl | None = None
    pinned_ip: str | None = None


def deny(code: str, reason: str) -> Decision:
    return Decision(False, code, reason)


def _in_window(now: datetime, start: str, end: str) -> bool:
    if not start or not end:
        return True
    clock = now.strftime("%H:%M")
    return start <= clock < end if start <= end else (clock >= start or clock < end)


def approval_digest(approval: AssessmentApproval) -> str:
    """Canonical SHA-256 over the signed parameters of a P3-J approval record."""
    payload: dict[str, Any] = {
        "organisation_id": approval.organisation_id,
        "name": approval.name,
        "reference": approval.reference,
        "scope_type": approval.scope_type,
        "hosts": approval.hosts,
        "approved_ips": approval.approved_ips,
        "ports": approval.ports,
        "url_prefixes": approval.url_prefixes,
        "prohibited_paths": approval.prohibited_paths,
        "allowed_methods": approval.allowed_methods,
        "allowed_categories": approval.allowed_categories,
        "max_requests_per_job": approval.max_requests_per_job,
        "max_requests_per_day": approval.max_requests_per_day,
        "min_delay_ms": approval.min_delay_ms,
        "max_depth": approval.max_depth,
        "window_start": approval.window_start,
        "window_end": approval.window_end,
        "starts_at": approval.starts_at.isoformat(),
        "expires_at": approval.expires_at.isoformat(),
        "source_addresses": approval.source_addresses,
        "emergency_contact": approval.emergency_contact,
        "stop_conditions": approval.stop_conditions,
        "production_exploitation_excluded": approval.production_exploitation_excluded,
        "authenticated_testing_allowed": approval.authenticated_testing_allowed,
        "third_parties_included": approval.third_parties_included,
        "checklist": approval.checklist,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def check_approval_record(approval: AssessmentApproval | None, scope: Scope | None, now: datetime) -> Decision:
    """Verify a P3-J two-person approval record deterministically."""
    if approval is None:
        return deny("APPROVAL_RECORD_MISSING", "No signed P3-J approval record is attached to this scope")
    if scope is not None and approval.organisation_id != scope.organisation_id:
        return deny("APPROVAL_ORG_MISMATCH", "Approval record belongs to a different workspace")
    if approval.status != "approved":
        return deny("APPROVAL_NOT_APPROVED", f"Approval record status is {approval.status}, not approved")
    if not approval.requested_by or not approval.approved_by:
        return deny("APPROVAL_INCOMPLETE", "Both requester and second approver identities are required")
    if approval.requested_by == approval.approved_by:
        return deny("SELF_APPROVAL_FORBIDDEN", "Requester and approver must be two different people")
    if not approval.production_exploitation_excluded:
        return deny("EXPLOITATION_NOT_EXCLUDED", "Approval must explicitly exclude production exploitation")
    missing = [item for item in APPROVAL_CHECKLIST_ITEMS if not str((approval.checklist or {}).get(item, "")).strip()]
    if missing:
        return deny("APPROVAL_CHECKLIST_INCOMPLETE", f"Approval checklist missing: {', '.join(missing[:4])}")
    if approval.document_hash != approval_digest(approval):
        return deny("APPROVAL_HASH_MISMATCH", "Approval record no longer matches its signed hash")
    if now < approval.starts_at:
        return deny("APPROVAL_NOT_STARTED", "The approval period has not started")
    if now >= approval.expires_at:
        return deny("APPROVAL_EXPIRED", "The signed approval has expired")
    if scope is not None:
        if approval.scope_type != scope.scope_type:
            return deny("APPROVAL_SCOPE_MISMATCH", "Scope type exceeds the signed approval")
        for entry in scope.hosts:
            covered = any(
                host_matches(entry["host"], a["host"], bool(a.get("include_subdomains", False)))
                and (not entry.get("include_subdomains") or bool(a.get("include_subdomains", False)))
                for a in approval.hosts
            )
            if not covered:
                return deny("APPROVAL_SCOPE_MISMATCH", f"Host {entry['host']} is not covered by the approval")
        if not set(scope.ports) <= set(approval.ports):
            return deny("APPROVAL_SCOPE_MISMATCH", "Scope ports exceed the signed approval")
        if not set(scope.allowed_methods) <= set(approval.allowed_methods):
            return deny("APPROVAL_SCOPE_MISMATCH", "Scope methods exceed the signed approval")
        if not set(scope.allowed_categories) <= set(approval.allowed_categories):
            return deny("APPROVAL_SCOPE_MISMATCH", "Scope check categories exceed the signed approval")
        if scope.max_requests_per_job > approval.max_requests_per_job:
            return deny("APPROVAL_SCOPE_MISMATCH", "Scope job request budget exceeds the signed approval")
        if scope.max_requests_per_day > approval.max_requests_per_day:
            return deny("APPROVAL_SCOPE_MISMATCH", "Scope daily request budget exceeds the signed approval")
        if scope.min_delay_ms < approval.min_delay_ms:
            return deny("APPROVAL_SCOPE_MISMATCH", "Scope delay is faster than the signed approval allows")
    return Decision(True, "OK", "Signed P3-J two-person approval is valid")


def check_scope_state(
    scope: Scope,
    now: datetime,
    emergency_stop: bool,
    approval: AssessmentApproval | None = None,
) -> Decision:
    """Is this scope allowed to produce any traffic at all right now?"""
    settings = get_settings()
    if settings.hosted:
        return deny("HOSTED_ENVIRONMENT", "Scanning is only available on the local machine")
    if emergency_stop:
        return deny("EMERGENCY_STOP", "The global emergency stop is engaged")
    if scope.kill_switch:
        return deny("SCOPE_KILL_SWITCH", "The kill switch for this scope is engaged")
    if scope.status != "active":
        return deny("SCOPE_NOT_ACTIVE", f"The scope is {scope.status}")
    if scope.scope_type in NO_TRAFFIC_SCOPES:
        return deny("PASSIVE_SCOPE", "This scope holds public or passive records and never permits traffic")
    if scope.scope_type not in SCOPE_TYPES:
        return deny("SCOPE_NOT_ACTIVE", "Unknown scope type")
    if scope.scope_type in AUTHORISED_SCOPES:
        if not (AUTHORISED_ASSESSMENT_AVAILABLE or settings.authorised_assessment_enabled):
            return deny("ASSESSMENT_DISABLED", "Assessment outside the local lab is disabled in this release")
        verdict = check_approval_record(approval, scope, now)
        if not verdict.allowed:
            return verdict
    if not scope.authorisation_reference:
        return deny("APPROVAL_MISSING", "The scope has no authorisation reference")
    if now < scope.starts_at:
        return deny("APPROVAL_NOT_STARTED", "The approval period has not started")
    if now >= scope.expires_at:
        return deny("APPROVAL_EXPIRED", "The approval has expired")
    if not _in_window(now, scope.window_start, scope.window_end):
        return deny("OUTSIDE_WINDOW", "The current time is outside the approved window")
    return Decision(True, "OK", "Scope is active")


def check_profile(scope: Scope, profile: str) -> Decision:
    if profile not in PROFILES:
        return deny("UNKNOWN_PROFILE", "The scan profile does not exist")
    if profile == "PASSIVE_ONLY":
        return deny("PASSIVE_PROFILE", "Passive records are added through Seed import, which sends no traffic")
    if profile == "LAB_ACTIVE_TEST" and scope.scope_type != "LAB":
        return deny("LAB_ONLY_PROFILE", "Active testing is restricted to the local lab")
    missing = [c for c in PROFILES[profile] if c not in scope.allowed_categories]
    if missing:
        return deny("CATEGORY_NOT_APPROVED", "Scope does not approve: " + ", ".join(missing))
    return Decision(True, "OK", "Profile is permitted")


def is_lab_address(ip: IPAddress) -> bool:
    """Loopback or RFC1918/ULA only, and never a metadata or link-local address."""
    return (
        (ip.is_loopback or ip.is_private)
        and ip not in METADATA_IPS
        and not (ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    )


def check_address(scope: Scope, ip: IPAddress) -> Decision:
    if ip in METADATA_IPS:
        return deny("METADATA_ADDRESS", "Cloud metadata addresses are always blocked")
    approved = any(ip in ipaddress.ip_network(net, strict=False) for net in scope.approved_ips)
    if scope.scope_type == "LAB":
        if not is_lab_address(ip):
            return deny("NOT_A_LAB_ADDRESS", "Lab scopes may only reach loopback or private addresses")
        if not approved:
            return deny("IP_NOT_APPROVED", "The resolved address is not an approved lab address")
    else:
        if not ip.is_global or ip.is_multicast:
            return deny("SPECIAL_ADDRESS", "Private, loopback and reserved addresses are blocked")
        if scope.approved_ips and not approved:
            return deny("IP_NOT_APPROVED", "The resolved address is not in the approved ranges")
    return Decision(True, "OK", "Address is permitted")


def _path_under(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def check_request(
    scope: Scope,
    url: str,
    *,
    method: str,
    category: str,
    now: datetime,
    emergency_stop: bool = False,
    resolver: Resolver = system_resolver,
    approval: AssessmentApproval | None = None,
) -> Decision:
    """Full check, run immediately before every request and for every redirect hop."""
    state = check_scope_state(scope, now, emergency_stop, approval=approval)
    if not state.allowed:
        return state
    if category not in CATEGORIES or category not in scope.allowed_categories:
        return deny("CATEGORY_NOT_APPROVED", f"Check category {category!r} is not approved")
    if category in ACTIVE and scope.scope_type != "LAB":
        return deny("LAB_ONLY_CATEGORY", "Active checks are restricted to the local lab")
    if method.upper() not in scope.allowed_methods:
        return deny("METHOD_NOT_APPROVED", f"Method {method.upper()} is not approved")
    try:
        target = parse_url(url)
    except InvalidTarget as exc:
        return deny("INVALID_URL", str(exc))
    if target.host in METADATA_HOSTS:
        return deny("METADATA_ADDRESS", "Cloud metadata hosts are always blocked")
    if not any(host_matches(target.host, h["host"], h.get("include_subdomains", False)) for h in scope.hosts):
        return deny("HOST_NOT_IN_SCOPE", "The host is not in the approved scope")
    if target.port not in scope.ports:
        return deny("PORT_NOT_APPROVED", f"Port {target.port} is not approved")
    if scope.url_prefixes and not any(_path_under(target.path, p) for p in scope.url_prefixes):
        return deny("PATH_NOT_APPROVED", "The path is outside the approved URL prefixes")
    if any(_path_under(target.path, p) for p in scope.prohibited_paths):
        return deny("PATH_PROHIBITED", "The path is explicitly prohibited")

    literal = parse_ip(target.host)
    try:
        addresses = [str(literal)] if literal else resolver(target.host, target.port)
    except OSError:
        return deny("DNS_FAILURE", "The host could not be resolved")
    if not addresses:
        return deny("DNS_FAILURE", "The host has no addresses")
    for address in addresses:
        ip = parse_ip(address)
        if ip is None:
            return deny("DNS_FAILURE", "The resolver returned an invalid address")
        verdict = check_address(scope, ip)
        if not verdict.allowed:
            return verdict
    return Decision(True, "OK", "Request is within the approved scope", target, addresses[0])
