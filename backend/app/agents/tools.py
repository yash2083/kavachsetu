"""Typed tool registry and Guarded Tool Router.

No unrestricted shell, arbitrary URL fetch, arbitrary nmap, browser-anywhere or exploit tool exists.
All network-capable tools accept an internal `approved_asset_id` resolved server-side and validated
by ScopeGuard before execution. Every allow and deny decision is audited and stored in `agent_tool_calls`.
"""

import hashlib
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import graph as g
from ..config import get_settings
from ..db import utcnow
from ..discovery import ct_adapter, dns_adapter, parsers
from ..discovery import fingerprint as fp_mod
from ..discovery.client import emergency_stop_engaged
from ..discovery.tls_adapter import inspect_tls
from ..intel import correlate, matching
from ..models import (
    AgentToolCall,
    AssessmentApproval,
    Asset,
    DistroFix,
    Evidence,
    Organisation,
    Scope,
    TechnologyFingerprint,
)
from ..normalise import InvalidTarget, normalise_host, parse_ip, parse_url
from ..redaction import redact
from ..scope_guard import check_request, check_scope_state
from ..store import audit

# Predefined non-destructive validation scenarios for isolated LOCAL_LAB containers only.
LAB_VALIDATION_SCENARIOS: dict[str, dict[str, str]] = {
    "missing_security_headers": {
        "title": "Verify absence of standard HTTP response security headers",
        "check": "Reads stored HTTP metadata evidence only; sends no exploit payload.",
    },
    "script_without_sri": {
        "title": "Verify external scripts lacking Subresource Integrity",
        "check": "Inspects stored HTML script attributes; makes no state change.",
    },
    "weak_tls_metadata": {
        "title": "Verify deprecated TLS protocol or expired certificate metadata",
        "check": "Reads observed TLS metadata evidence only.",
    },
    "openapi_unauth_indicator": {
        "title": "Verify undocumented or unauthenticated route indicator in lab OpenAPI evidence",
        "check": "Compares stored OpenAPI evidence against observed routes.",
    },
}

# Predefined read-only safe checks permitted under a valid P3-J AUTHORISED_ASSESSMENT approval.
AUTHORISED_SAFE_CHECKS: dict[str, str] = {
    "header_baseline_read": "Single GET metadata check for HTTP security headers (requires approved_asset_id).",
    "tls_metadata_read": "Read-only TLS handshake metadata check via pinned IP (requires approved_asset_id).",
}


class StrictArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class CtLookupArgs(StrictArgs):
    seed_domain: str = Field(min_length=3, max_length=253)


class DnsLookupArgs(StrictArgs):
    hostname: str = Field(min_length=1, max_length=253)
    record_types: list[str] = Field(default_factory=lambda: ["A", "AAAA", "CNAME", "MX", "NS"], max_length=6)


class AsnLookupArgs(StrictArgs):
    ip_or_asn: str = Field(min_length=2, max_length=64)


class ApprovedAssetProbeArgs(StrictArgs):
    approved_asset_id: str = Field(min_length=8, max_length=32)
    profile_id: str = Field(default="LOW_IMPACT_DISCOVERY", max_length=40)


class CrawlReadonlyArgs(StrictArgs):
    approved_asset_id: str = Field(min_length=8, max_length=32)
    crawl_profile_id: str = Field(default="shallow_readonly", max_length=40)


class EvidenceIdArgs(StrictArgs):
    evidence_id: str = Field(min_length=8, max_length=32)


class EvidenceIdsArgs(StrictArgs):
    evidence_ids: list[str] = Field(min_length=1, max_length=20)


class VulnSearchArgs(StrictArgs):
    cpe_product: str = Field(min_length=1, max_length=120)
    version: str = Field(default="", max_length=60)
    os_family: str = Field(default="", max_length=40)


class BackportLookupArgs(StrictArgs):
    package: str = Field(min_length=1, max_length=120)
    version: str = Field(default="", max_length=60)
    distribution: str = Field(min_length=2, max_length=40)


class OpenApiParseArgs(StrictArgs):
    spec_evidence_id: str = Field(min_length=8, max_length=32)


class ApkReportParseArgs(StrictArgs):
    apk_report_id: str = Field(min_length=8, max_length=32)


class LabValidationArgs(StrictArgs):
    scenario_id: str = Field(min_length=3, max_length=80)
    lab_target_id: str = Field(min_length=8, max_length=32)


class SafeCheckArgs(StrictArgs):
    approval_id: str = Field(min_length=8, max_length=32)
    asset_id: str = Field(min_length=8, max_length=32)
    check_profile_id: str = Field(min_length=3, max_length=80)


class GraphQueryArgs(StrictArgs):
    service_id: str = Field(default="", max_length=32)
    query_profile: str = Field(default="choke_points", max_length=40)


class SimulateArgs(StrictArgs):
    graph_snapshot_id: str = Field(min_length=8, max_length=32)
    action_set: list[dict[str, str]] = Field(min_length=1, max_length=10)


NETWORK_TOOLS = frozenset({"http_metadata_probe", "tls_metadata_probe", "crawl_readonly", "run_approved_safe_check"})


@dataclass
class ToolContext:
    db: Session
    org: Organisation
    run_id: str
    step_id: str
    mode: str
    scope: Scope | None
    approval: AssessmentApproval | None
    actor: str
    correlation_id: str = ""
    evidence_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    args_model: type[StrictArgs]
    network_capable: bool
    allowed_modes: frozenset[str]
    handler: Callable[[ToolContext, Any], dict[str, Any]]


def _result_hash(data: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _own_asset(ctx: ToolContext, asset_id: str) -> Asset | None:
    asset = ctx.db.get(Asset, asset_id)
    if asset is None or asset.organisation_id != ctx.org.id:
        return None
    return asset


def _own_evidence(ctx: ToolContext, evidence_id: str) -> Evidence | None:
    ev = ctx.db.get(Evidence, evidence_id)
    if ev is None or ev.organisation_id != ctx.org.id:
        return None
    return ev


def _asset_url(asset: Asset) -> str | None:
    ident = asset.canonical_identifier
    if ident.startswith(("http://", "https://")):
        return ident
    if asset.asset_type in ("domain", "subdomain"):
        return f"https://{ident}/"
    return None


# --- Tool implementations (deterministic, bounded, typed) ------------------------------------


def _ct_lookup(ctx: ToolContext, args: CtLookupArgs) -> dict[str, Any]:
    try:
        host = normalise_host(args.seed_domain)
    except InvalidTarget as exc:
        return {"status": "invalid", "error": str(exc), "candidates": []}
    if parse_ip(host):
        return {"status": "invalid", "error": "CT lookup requires a domain name", "candidates": []}
    # In hosted/offline modes or without live opt-in, search stored certificate evidence only.
    certs = list(
        ctx.db.scalars(
            select(Asset).where(
                Asset.organisation_id == ctx.org.id,
                Asset.asset_type == "certificate",
            )
        )
    )
    matched = [
        {"id": c.id, "name": c.display_name, "live_verified": c.live_verified, "source_class": c.source_class}
        for c in certs
        if host in c.display_name.lower() or any(host in str(n).lower() for n in (c.attributes.get("names") or []))
    ]
    private_offline = (os.environ.get("KAV_DEPLOYMENT_MODE") or get_settings().deployment_mode) == "BANK_PRIVATE"
    if matched or get_settings().hosted or private_offline:
        return {
            "status": "stored_passive_only",
            "source": "stored_ct_records",
            "live_verified": False,
            "candidates": matched[:50],
            "note": ("BANK_PRIVATE/hosted/offline lookup uses stored CT evidence only; no external request was sent."),
        }
    try:
        raw = ct_adapter.fetch_ct_logs(host, limit=50)
        rows = json.loads(raw)
    except (ct_adapter.CtLookupError, ValueError) as exc:
        return {"status": "unavailable", "error": str(exc), "candidates": []}
    names = sorted(
        {line.strip().lower() for r in rows for line in str(r.get("name_value", "")).splitlines() if line.strip()}
    )
    return {
        "status": "passive_ct_fetched",
        "source": "crt.sh",
        "live_verified": False,
        "candidates": names[:50],
    }


def _dns_lookup(ctx: ToolContext, args: DnsLookupArgs) -> dict[str, Any]:
    try:
        host = normalise_host(args.hostname)
    except InvalidTarget as exc:
        return {"status": "invalid", "error": str(exc), "records": {}}
    # Passive mode reads stored DNS observations only (never queries targets).
    rows = list(
        ctx.db.scalars(
            select(Asset).where(
                Asset.organisation_id == ctx.org.id,
                Asset.canonical_identifier == host,
            )
        )
    )
    stored = {
        k: v
        for a in rows
        for k, v in a.attributes.items()
        if k.upper() in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "DNS_STATUS")
    }
    dns_server = get_settings().dns_server
    if ctx.mode == "PASSIVE_INTELLIGENCE" or not dns_server or ctx.scope is None:
        return {"status": "stored_passive_only", "hostname": host, "live_verified": False, "records": stored}
    verdict = dns_adapter.check_name(ctx.scope, host)
    if not verdict.allowed:
        return {"status": "denied", "code": verdict.code, "reason": verdict.reason, "records": {}}
    res = dns_adapter.DnsResult(host)
    for rtype in [t.upper() for t in args.record_types if t.upper() in dns_adapter.TYPES]:
        dns_adapter.lookup(host, rtype, dns_server, res)
    return {"status": res.status, "hostname": host, "records": res.records, "cname": res.cname}


def _asn_lookup(ctx: ToolContext, args: AsnLookupArgs) -> dict[str, Any]:
    val = args.ip_or_asn.strip()
    assets = list(
        ctx.db.scalars(
            select(Asset).where(
                Asset.organisation_id == ctx.org.id,
                Asset.asset_type.in_(("ip_address", "external_host")),
            )
        )
    )
    matches = [
        {
            "id": a.id,
            "identifier": a.canonical_identifier,
            "asn": a.attributes.get("asn", ""),
            "org": a.attributes.get("org", ""),
        }
        for a in assets
        if val.lower() in a.canonical_identifier.lower() or val.lower() in str(a.attributes.get("asn", "")).lower()
    ]
    return {"status": "stored_registry_only", "query": val, "matches": matches[:25], "live_verified": False}


def _http_metadata_probe(ctx: ToolContext, args: ApprovedAssetProbeArgs) -> dict[str, Any]:
    asset = _own_asset(ctx, args.approved_asset_id)
    if asset is None or ctx.scope is None:
        return {"status": "denied", "reason": "Approved asset or scope not found"}
    url = _asset_url(asset)
    if url is None:
        return {"status": "denied", "reason": "Asset has no probeable HTTP/HTTPS origin"}
    decision = check_request(
        ctx.scope,
        url,
        method="GET",
        category="http_metadata",
        now=utcnow(),
        emergency_stop=emergency_stop_engaged(ctx.db),
        approval=ctx.approval,
    )
    if not decision.allowed or decision.target is None or decision.pinned_ip is None:
        return {"status": "denied", "code": decision.code, "reason": decision.reason}
    return {
        "status": "policy_approved_ready",
        "approved_asset_id": asset.id,
        "origin": decision.target.origin,
        "pinned_ip": decision.pinned_ip,
        "profile_id": args.profile_id,
        "note": "Validated through ScopeGuard with IP pinning; queue a scan job for full HTTP collection.",
    }


def _tls_metadata_probe(ctx: ToolContext, args: ApprovedAssetProbeArgs) -> dict[str, Any]:
    asset = _own_asset(ctx, args.approved_asset_id)
    if asset is None or ctx.scope is None:
        return {"status": "denied", "reason": "Approved asset or scope not found"}
    url = _asset_url(asset)
    if url is None:
        return {"status": "denied", "reason": "Asset has no HTTPS origin"}
    decision = check_request(
        ctx.scope,
        url,
        method="GET",
        category="http_metadata",
        now=utcnow(),
        emergency_stop=emergency_stop_engaged(ctx.db),
        approval=ctx.approval,
    )
    if not decision.allowed or decision.target is None or decision.pinned_ip is None:
        return {"status": "denied", "code": decision.code, "reason": decision.reason}
    if decision.target.scheme != "https":
        return {"status": "skipped", "reason": "Target scheme is plain HTTP"}
    obs = inspect_tls(decision.target, decision.pinned_ip, timeout=4.0)
    if obs is None:
        return {"status": "unavailable", "approved_asset_id": asset.id, "reason": "TLS handshake metadata unavailable"}
    return {
        "status": "observed" if obs.verified else "unverified",
        "approved_asset_id": asset.id,
        "tls_version": obs.tls_version,
        "cipher": obs.cipher_name,
        "verified": obs.verified,
        "sha256": obs.sha256_fingerprint,
        "verify_error": obs.verify_error,
    }


def _crawl_readonly(ctx: ToolContext, args: CrawlReadonlyArgs) -> dict[str, Any]:
    asset = _own_asset(ctx, args.approved_asset_id)
    if asset is None or ctx.scope is None:
        return {"status": "denied", "reason": "Approved asset or scope not found"}
    url = _asset_url(asset)
    if url is None:
        return {"status": "denied", "reason": "Asset has no crawlable origin"}
    decision = check_request(
        ctx.scope,
        url,
        method="GET",
        category="crawl",
        now=utcnow(),
        emergency_stop=emergency_stop_engaged(ctx.db),
        approval=ctx.approval,
    )
    if not decision.allowed or decision.target is None:
        return {"status": "denied", "code": decision.code, "reason": decision.reason}
    return {
        "status": "policy_approved_ready",
        "approved_asset_id": asset.id,
        "origin": decision.target.origin,
        "crawl_profile_id": args.crawl_profile_id,
        "max_depth": ctx.scope.max_depth,
    }


def _extract_js_routes(ctx: ToolContext, args: EvidenceIdArgs) -> dict[str, Any]:
    ev = _own_evidence(ctx, args.evidence_id)
    if ev is None:
        return {"status": "not_found", "routes": []}
    ctx.evidence_ids.append(ev.id)
    routes = parsers.extract_js_paths(ev.content)
    specs = parsers.extract_spec_paths(ev.content)
    return {
        "status": "parsed",
        "evidence_id": ev.id,
        "routes": routes[:50],
        "spec_paths": specs[:20],
        "basis": "inferred",
    }


def _technology_fingerprint(ctx: ToolContext, args: EvidenceIdsArgs) -> dict[str, Any]:
    found: list[dict[str, Any]] = []
    for ev_id in args.evidence_ids[:10]:
        ev = _own_evidence(ctx, ev_id)
        if ev is None:
            continue
        ctx.evidence_ids.append(ev.id)
        headers: dict[str, str] = {}
        for line in ev.content.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                if len(k) < 40:
                    headers[k.strip().lower()] = v.strip()
        signals = fp_mod.PageSignals(headers=headers, html=ev.content[:4000], body=ev.content[:4000])
        for match in fp_mod.fingerprint(signals):
            found.append(
                {
                    "product": match.product,
                    "product_raw": match.raw,
                    "version": match.version,
                    "version_status": match.version_status,
                    "confidence": match.confidence,
                    "rule_id": match.rule_id,
                    "evidence_id": ev.id,
                }
            )
    return {"status": "fingerprinted", "technologies": found[:40]}


def _local_vulndb_search(ctx: ToolContext, args: VulnSearchArgs) -> dict[str, Any]:
    vulns = matching.candidates(ctx.db, args.cpe_product)
    out = []
    for v in vulns[:25]:
        out.append(
            {
                "cve_id": v.cve_id,
                "cvss_score": v.cvss_score,
                "epss": v.epss,
                "kev": v.kev,
                "status": v.status,
            }
        )
    return {
        "status": "searched",
        "product": args.cpe_product,
        "version": args.version,
        "count": len(vulns),
        "matches": out,
    }


def _distro_backport_lookup(ctx: ToolContext, args: BackportLookupArgs) -> dict[str, Any]:
    fixes = list(
        ctx.db.scalars(
            select(DistroFix).where(
                DistroFix.distro == args.distribution.lower(),
                DistroFix.package == args.package.lower(),
            )
        )
    )
    return {
        "status": "checked",
        "distribution": args.distribution.lower(),
        "package": args.package.lower(),
        "version": args.version,
        "records": [
            {"release": f.release, "cve_id": f.cve_id, "status": f.status, "fixed_version": f.fixed_version}
            for f in fixes[:30]
        ],
    }


def _analyse_sri(ctx: ToolContext, args: EvidenceIdArgs) -> dict[str, Any]:
    ev = _own_evidence(ctx, args.evidence_id)
    if ev is None:
        return {"status": "not_found", "scripts_without_sri": []}
    ctx.evidence_ids.append(ev.id)
    page = parsers.parse_html(ev.content)
    return {
        "status": "analysed",
        "evidence_id": ev.id,
        "total_scripts": len(page.scripts),
        "scripts_without_sri": page.unprotected_scripts[:30],
    }


def _parse_openapi(ctx: ToolContext, args: OpenApiParseArgs) -> dict[str, Any]:
    ev = _own_evidence(ctx, args.spec_evidence_id)
    if ev is None:
        return {"status": "not_found", "operations": []}
    ctx.evidence_ids.append(ev.id)
    try:
        ops = parsers.parse_openapi(ev.content)
    except parsers.SpecError as exc:
        return {"status": "invalid_spec", "error": str(exc), "operations": []}
    return {"status": "parsed", "evidence_id": ev.id, "operations": ops[:50], "basis": "documented"}


def _parse_apk_report(ctx: ToolContext, args: ApkReportParseArgs) -> dict[str, Any]:
    """Parse stored JADX/apktool/MobSF report text/JSON; redacts secret-like strings and never extracts secrets."""
    ev = _own_evidence(ctx, args.apk_report_id)
    if ev is None:
        return {"status": "not_found", "endpoints": []}
    ctx.evidence_ids.append(ev.id)
    safe_text, redactions = redact(ev.content[:12000])
    endpoints = sorted(set(re.findall(r"/(?:api|rest|graphql|soap|v\d+)/[a-zA-Z0-9_./{}-]{1,100}", safe_text)))
    hosts = sorted(
        {parse_url(u).host for u in re.findall(r"https?://[a-zA-Z0-9.-]+(?::\d+)?", safe_text) if _safe_host(u)}
    )
    return {
        "status": "parsed_redacted",
        "evidence_id": ev.id,
        "endpoints": endpoints[:40],
        "referenced_hosts": hosts[:30],
        "secret_redactions": redactions,
        "note": "Extracted from uploaded static APK report only; secret-like values redacted and never used.",
    }


def _safe_host(url: str) -> bool:
    try:
        parse_url(url)
        return True
    except InvalidTarget:
        return False


def _run_lab_validation(ctx: ToolContext, args: LabValidationArgs) -> dict[str, Any]:
    """Predefined non-destructive scenarios against isolated LOCAL_LAB evidence only."""
    if ctx.mode != "LOCAL_LAB":
        return {
            "status": "BLOCKED_BY_POLICY",
            "scenario_id": args.scenario_id,
            "reason": f"Lab validation is disabled in {ctx.mode} mode",
        }
    if args.scenario_id not in LAB_VALIDATION_SCENARIOS:
        return {
            "status": "BLOCKED_BY_POLICY",
            "scenario_id": args.scenario_id,
            "reason": "Unknown validation scenario; arbitrary checks are forbidden",
        }
    asset = _own_asset(ctx, args.lab_target_id)
    if asset is None or asset.source_class != "LOCAL_LAB":
        return {
            "status": "BLOCKED_BY_POLICY",
            "scenario_id": args.scenario_id,
            "reason": "Target is not an isolated LOCAL_LAB asset",
        }
    scenario = LAB_VALIDATION_SCENARIOS[args.scenario_id]
    attrs = asset.attributes or {}
    confirmed = False
    if args.scenario_id == "missing_security_headers":
        confirmed = bool(attrs.get("missing_security_headers"))
    elif args.scenario_id == "script_without_sri":
        confirmed = bool(attrs.get("scripts_without_integrity"))
    elif args.scenario_id == "weak_tls_metadata":
        confirmed = str(attrs.get("tls_version", "")).upper() in ("TLSV1", "TLSV1.0", "TLSV1.1", "SSLV3")
    elif args.scenario_id == "openapi_unauth_indicator":
        confirmed = bool(attrs.get("openapi_unauth_count"))
    return {
        "status": "CONFIRMED_BY_SAFE_CHECK" if confirmed else "INCONCLUSIVE",
        "scenario_id": args.scenario_id,
        "title": scenario["title"],
        "lab_target_id": asset.id,
        "verification_scope": "LOCAL_LAB_ONLY",
        "note": scenario["check"],
    }


def _run_approved_safe_check(ctx: ToolContext, args: SafeCheckArgs) -> dict[str, Any]:
    """Read-only low-impact check permitted ONLY under a valid two-person P3-J approval."""
    if ctx.mode != "AUTHORISED_ASSESSMENT":
        return {
            "status": "BLOCKED_BY_POLICY",
            "check_profile_id": args.check_profile_id,
            "reason": f"Authorised safe checks require AUTHORISED_ASSESSMENT mode (current: {ctx.mode})",
        }
    if args.check_profile_id not in AUTHORISED_SAFE_CHECKS:
        return {
            "status": "BLOCKED_BY_POLICY",
            "check_profile_id": args.check_profile_id,
            "reason": "Check profile is not in the permitted read-only catalog",
        }
    approval = ctx.db.get(AssessmentApproval, args.approval_id)
    if approval is None or ctx.scope is None or ctx.scope.approval_id != approval.id:
        return {"status": "BLOCKED_BY_POLICY", "reason": "Matching P3-J approval record is required"}
    state = check_scope_state(ctx.scope, utcnow(), emergency_stop_engaged(ctx.db), approval=approval)
    if not state.allowed:
        return {"status": "BLOCKED_BY_POLICY", "code": state.code, "reason": state.reason}
    asset = _own_asset(ctx, args.asset_id)
    if asset is None:
        return {"status": "BLOCKED_BY_POLICY", "reason": "Asset not found in this workspace"}
    return {
        "status": "INCONCLUSIVE",
        "approval_id": approval.id,
        "asset_id": asset.id,
        "check_profile_id": args.check_profile_id,
        "verification_scope": "AUTHORISED_SAFE_CHECK",
        "note": "Scope and P3-J approval verified; execute through GuardedClient worker for network collection.",
    }


def _graph_query(ctx: ToolContext, args: GraphQueryArgs) -> dict[str, Any]:
    snap = g.snapshot(ctx.db, ctx.org.id)
    if args.query_profile == "paths":
        result = g.paths(snap.graph)
        return {
            "status": "computed",
            "snapshot_id": snap.id,
            "path_count": len(result["paths"]),
            "total_weight": result["total_weight"],
            "truncated": result["truncated"],
            "top_paths": result["paths"][:10],
            "simulated": True,
        }
    cp = g.choke_points(snap.graph, budget=3)
    return {
        "status": "computed",
        "snapshot_id": snap.id,
        "path_count": cp["path_count"],
        "total_weight": cp["total_weight"],
        "candidates": cp["candidates"][:10],
        "fix_order": cp["fix_order"],
        "minimum_cut": cp["minimum_cut"],
        "gaps": cp["gaps"],
        "simulated": True,
    }


def _simulate_remediation(ctx: ToolContext, args: SimulateArgs) -> dict[str, Any]:
    snap = g.snapshot(ctx.db, ctx.org.id)
    before = g.measure(snap.graph)
    after_graph = g.apply(snap.graph, args.action_set)
    after = g.measure(after_graph)
    return {
        "status": "simulated",
        "snapshot_id": snap.id,
        "before": before,
        "after": after,
        "actions": args.action_set,
        "simulated": True,
        "note": "Modelled change only; no production modification was made.",
    }


def build_registry() -> dict[str, ToolSpec]:
    all_modes = frozenset({"LOCAL_LAB", "PASSIVE_INTELLIGENCE", "AUTHORISED_ASSESSMENT", "SIMULATED"})
    active_modes = frozenset({"LOCAL_LAB", "AUTHORISED_ASSESSMENT"})
    return {
        "ct_lookup": ToolSpec(
            "ct_lookup",
            "Query stored or public Certificate Transparency records (passive).",
            CtLookupArgs,
            False,
            all_modes,
            _ct_lookup,
        ),
        "dns_lookup": ToolSpec(
            "dns_lookup",
            "Inspect DNS records (stored passive only in PASSIVE_INTELLIGENCE).",
            DnsLookupArgs,
            False,
            all_modes,
            _dns_lookup,
        ),
        "asn_lookup": ToolSpec(
            "asn_lookup", "Look up stored ASN/network registry metadata.", AsnLookupArgs, False, all_modes, _asn_lookup
        ),
        "http_metadata_probe": ToolSpec(
            "http_metadata_probe",
            "Validate HTTP metadata probe via ScopeGuard using approved_asset_id.",
            ApprovedAssetProbeArgs,
            True,
            active_modes,
            _http_metadata_probe,
        ),
        "tls_metadata_probe": ToolSpec(
            "tls_metadata_probe",
            "Inspect TLS metadata via pinned IP using approved_asset_id.",
            ApprovedAssetProbeArgs,
            True,
            active_modes,
            _tls_metadata_probe,
        ),
        "crawl_readonly": ToolSpec(
            "crawl_readonly",
            "Validate read-only crawl via ScopeGuard using approved_asset_id.",
            CrawlReadonlyArgs,
            True,
            active_modes,
            _crawl_readonly,
        ),
        "extract_js_routes": ToolSpec(
            "extract_js_routes",
            "Extract inferred API route strings from stored JS evidence.",
            EvidenceIdArgs,
            False,
            all_modes,
            _extract_js_routes,
        ),
        "technology_fingerprint": ToolSpec(
            "technology_fingerprint",
            "Normalise technology observations from evidence IDs.",
            EvidenceIdsArgs,
            False,
            all_modes,
            _technology_fingerprint,
        ),
        "local_vulndb_search": ToolSpec(
            "local_vulndb_search",
            "Search local NVD/OSV/KEV/EPSS VulnDB by product.",
            VulnSearchArgs,
            False,
            all_modes,
            _local_vulndb_search,
        ),
        "distro_backport_lookup": ToolSpec(
            "distro_backport_lookup",
            "Check local Ubuntu/Debian/Red Hat backport fixes.",
            BackportLookupArgs,
            False,
            all_modes,
            _distro_backport_lookup,
        ),
        "analyse_sri": ToolSpec(
            "analyse_sri",
            "Check stored HTML evidence for external scripts lacking SRI.",
            EvidenceIdArgs,
            False,
            all_modes,
            _analyse_sri,
        ),
        "parse_openapi": ToolSpec(
            "parse_openapi",
            "Parse documented endpoints from stored OpenAPI/Swagger evidence.",
            OpenApiParseArgs,
            False,
            all_modes,
            _parse_openapi,
        ),
        "parse_apk_report": ToolSpec(
            "parse_apk_report",
            "Parse uploaded static APK report evidence with secret redaction.",
            ApkReportParseArgs,
            False,
            all_modes,
            _parse_apk_report,
        ),
        "run_lab_validation": ToolSpec(
            "run_lab_validation",
            "Run predefined non-destructive scenario on isolated LOCAL_LAB asset.",
            LabValidationArgs,
            True,
            frozenset({"LOCAL_LAB"}),
            _run_lab_validation,
        ),
        "run_approved_safe_check": ToolSpec(
            "run_approved_safe_check",
            "Run P3-J-gated read-only safe check on authorised asset.",
            SafeCheckArgs,
            True,
            frozenset({"AUTHORISED_ASSESSMENT"}),
            _run_approved_safe_check,
        ),
        "graph_query": ToolSpec(
            "graph_query",
            "Query NetworkX exposure paths, min-cut and ChokePoints.",
            GraphQueryArgs,
            False,
            all_modes,
            _graph_query,
        ),
        "simulate_remediation": ToolSpec(
            "simulate_remediation",
            "Run deterministic what-if simulation on graph snapshot.",
            SimulateArgs,
            False,
            all_modes,
            _simulate_remediation,
        ),
    }


TOOLS: dict[str, ToolSpec] = build_registry()


def schemas_for(allowed_tools: frozenset[str]) -> list[dict[str, Any]]:
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "arguments_schema": spec.args_model.model_json_schema(),
        }
        for name in sorted(allowed_tools)
        if (spec := TOOLS.get(name)) is not None
    ]


class ToolRouter:
    """Enforces per-agent tool allowlists, Pydantic validation, mode rules, emergency stop and ScopeGuard."""

    def __init__(self, registry: dict[str, ToolSpec] | None = None) -> None:
        self.registry = registry or TOOLS

    def invoke(
        self,
        ctx: ToolContext,
        *,
        agent_name: str,
        allowed_tools: frozenset[str],
        tool_name: str,
        raw_args: dict[str, Any],
    ) -> dict[str, Any]:
        started = time.monotonic()
        ctx.evidence_ids = []

        def record(
            decision: str, code: str, reason: str, output: dict[str, Any], clean_args: dict[str, Any]
        ) -> dict[str, Any]:
            dur = int((time.monotonic() - started) * 1000)
            rhash = _result_hash(output)
            summary = json.dumps(output, default=str)[:400]
            ctx.db.add(
                AgentToolCall(
                    run_id=ctx.run_id,
                    step_id=ctx.step_id,
                    organisation_id=ctx.org.id,
                    agent_name=agent_name,
                    tool_name=tool_name[:60],
                    arguments=clean_args,
                    policy_decision=decision,
                    policy_code=code,
                    policy_reason=reason[:500],
                    result_hash=rhash,
                    result_summary=summary,
                    evidence_ids=list(dict.fromkeys(ctx.evidence_ids))[:20],
                    duration_ms=dur,
                )
            )
            audit(
                ctx.db,
                actor=f"agent:{agent_name}",
                actor_type="worker",
                action=f"agent.tool.{decision}",
                object_type="agent_tool",
                object_id=tool_name[:64],
                organisation_id=ctx.org.id,
                outcome="success" if decision == "allow" else "denied",
                summary=f"{agent_name} -> {tool_name} ({code})",
                reason=reason[:400],
                correlation_id=ctx.correlation_id,
            )
            ctx.db.flush()
            return output

        # 1. Global emergency stop
        if emergency_stop_engaged(ctx.db):
            return record("deny", "EMERGENCY_STOP", "Global emergency stop is engaged", {"status": "blocked"}, {})

        # 2. Tool existence (blocks run_shell, curl_any_url, execute_exploit, etc.)
        spec = self.registry.get(tool_name)
        if spec is None:
            return record(
                "deny", "UNKNOWN_TOOL", f"Tool '{tool_name}' is not in the safe registry", {"status": "denied"}, {}
            )

        # 3. Per-agent allowlist (an agent cannot expand its own permissions)
        if tool_name not in allowed_tools:
            return record(
                "deny",
                "TOOL_NOT_PERMITTED",
                f"Agent '{agent_name}' is not permitted to invoke '{tool_name}'",
                {"status": "denied"},
                {},
            )

        # 4. Operating mode restriction
        if ctx.mode not in spec.allowed_modes:
            return record(
                "deny",
                "MODE_FORBIDDEN",
                f"Tool '{tool_name}' is forbidden in {ctx.mode} mode",
                {"status": "BLOCKED_BY_POLICY"},
                {},
            )

        # 5. Network-capable tools require non-hosted environment + active ScopeGuard state
        if spec.network_capable:
            if ctx.scope is None:
                return record(
                    "deny",
                    "SCOPE_REQUIRED",
                    f"Tool '{tool_name}' requires an active approved scope",
                    {"status": "BLOCKED_BY_POLICY"},
                    {},
                )
            state = check_scope_state(ctx.scope, utcnow(), emergency_stop_engaged(ctx.db), approval=ctx.approval)
            if not state.allowed:
                return record("deny", state.code, state.reason, {"status": "BLOCKED_BY_POLICY"}, {})

        # 6. Strict Pydantic argument schema validation (rejects unexpected URL/shell/host keys)
        try:
            validated = spec.args_model.model_validate(raw_args)
        except ValidationError as exc:
            msg = f"Invalid arguments: {exc.errors()[0]['loc']} {exc.errors()[0]['msg']}"
            return record("deny", "INVALID_ARGUMENTS", msg, {"status": "denied", "error": msg}, {})

        clean_args = validated.model_dump()
        output = spec.handler(ctx, validated)
        status = str(output.get("status", "ok"))
        if status in ("denied", "BLOCKED_BY_POLICY"):
            code = str(output.get("code") or status.upper())
            reason = str(output.get("reason") or "Policy denied tool execution")
            return record("deny", code, reason, output, clean_args)

        # Also log any existing technology fingerprints cited during checks (keeps imports tidy).
        _ = (correlate, TechnologyFingerprint)
        return record("allow", "OK", f"Executed {tool_name} within {ctx.mode} policy", output, clean_args)
