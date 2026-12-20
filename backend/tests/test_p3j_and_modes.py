"""Tests for P3-J two-person approvals, three operating modes, TLS fingerprinting, and passive DNS import."""

from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from test_api import code, org

from app import graph as g
from app import manage
from app import scope_guard as sg
from app.config import Settings, get_settings
from app.db import utcnow
from app.discovery.tls_adapter import TlsObservation, inspect_tls
from app.intel import correlate
from app.intel.refresh import refresh
from app.models import AssessmentApproval, Asset, AuditEvent, Finding, Relationship, Scope
from app.normalise import parse_url


def _checklist() -> dict[str, str]:
    return {item: f"Verified in signed notice ({item})" for item in sg.APPROVAL_CHECKLIST_ITEMS}


def _approval_body(**overrides):
    now = utcnow()
    base = {
        "name": "Approved External Pilot",
        "reference": "SIGNED-AUTH-2026-01",
        "scope_type": "AUTHORISED_LOW_IMPACT",
        "hosts": [{"host": "pilot.approved.example", "include_subdomains": False}],
        "approved_ips": ["93.184.216.34/32"],
        "ports": [443],
        "prohibited_paths": ["/logout"],
        "allowed_methods": ["GET"],
        "allowed_categories": ["http_metadata", "crawl", "js_parse", "api_spec"],
        "max_requests_per_job": 50,
        "max_requests_per_day": 150,
        "min_delay_ms": 500,
        "max_depth": 1,
        "starts_at": (now - timedelta(minutes=5)).isoformat(),
        "expires_at": (now + timedelta(days=14)).isoformat(),
        "source_addresses": "203.0.113.10/32",
        "emergency_contact": "soc@approved.example",
        "stop_conditions": "Stop on first 403, 429, 5 consecutive 5xx, or abnormal latency.",
        "production_exploitation_excluded": True,
        "authenticated_testing_allowed": False,
        "third_parties_included": False,
        "checklist": _checklist(),
    }
    return base | overrides


def test_operating_modes_and_custom_workspaces(world, login):
    admin = login("admin")
    orgs = {o["name"]: o for o in admin.get("/organisations").json()}
    assert orgs[manage.LAB_NAME]["operating_mode"] == "LOCAL_LAB"
    assert orgs[manage.SEED_NAME]["operating_mode"] == "PASSIVE_INTELLIGENCE"

    # Supports additional labs and authorised assessment workspaces (not hardcoded to Juice Shop).
    extra_lab = admin.post(
        "/organisations",
        {"name": "Internal Staging Lab", "description": "Second owned lab", "data_mode": "LOCAL_LAB"},
    )
    assert extra_lab.status_code == 201 and extra_lab.json()["operating_mode"] == "LOCAL_LAB"

    auth_ws = admin.post(
        "/organisations",
        {"name": "External Pilot", "description": "P3-J gated workspace", "data_mode": "AUTHORISED_ASSESSMENT"},
    )
    assert auth_ws.status_code == 201 and auth_ws.json()["operating_mode"] == "AUTHORISED_ASSESSMENT"


def test_hosted_mode_forbids_authorised_assessment_flag(monkeypatch):
    monkeypatch.setenv("KAV_ENVIRONMENT", "free-demo")
    monkeypatch.setenv("KAV_COOKIE_SECURE", "true")
    monkeypatch.setenv("KAV_DATABASE_URL", "postgresql+psycopg://u:p@db/app")
    monkeypatch.setenv("KAV_AUTHORISED_ASSESSMENT_ENABLED", "true")
    with pytest.raises(ValidationError):
        Settings()


def test_p3j_two_person_approval_lifecycle(world, login, db, monkeypatch):
    admin = login("admin")
    analyst = login("analyst")

    # Wrong workspace mode refused (AU Public Seed and Local Lab cannot hold external approvals).
    assert code(analyst.post(org(world, "/approvals", seed=True), _approval_body())) == "WRONG_WORKSPACE_MODE"
    assert code(analyst.post(org(world, "/approvals"), _approval_body())) == "WRONG_WORKSPACE_MODE"

    # Create a dedicated AUTHORISED_ASSESSMENT workspace.
    ws_id = admin.post(
        "/organisations",
        {"name": "Signed Pilot", "description": "Gated pilot", "data_mode": "AUTHORISED_ASSESSMENT"},
    ).json()["id"]
    base = f"/organisations/{ws_id}"

    # Incomplete checklist, non-excluded exploitation, active category, and private IP are rejected.
    bad_checklist = _checklist()
    bad_checklist.pop("written_authorisation")
    assert analyst.post(f"{base}/approvals", _approval_body(checklist=bad_checklist)).status_code == 422
    assert analyst.post(f"{base}/approvals", _approval_body(production_exploitation_excluded=False)).status_code == 422
    assert (
        analyst.post(f"{base}/approvals", _approval_body(allowed_categories=["endpoint_verification"])).status_code
        == 422
    )
    assert analyst.post(f"{base}/approvals", _approval_body(approved_ips=["127.0.0.1/32"])).status_code == 422

    # Valid request starts pending_second_approval.
    created = analyst.post(f"{base}/approvals", _approval_body())
    assert created.status_code == 201, created.text
    approval_id = created.json()["id"]
    assert created.json()["status"] == "pending_second_approval" and created.json()["valid"] is False

    # Cannot create a scope before second-person approval.
    assert code(admin.post(f"{base}/approvals/{approval_id}/create-scope")) == "APPROVAL_NOT_APPROVED"

    # Self-approval is forbidden and audited.
    admin2_req = admin.post(f"{base}/approvals", _approval_body(name="Self Check"))
    self_id = admin2_req.json()["id"]
    denied = admin.post(f"{base}/approvals/{self_id}/decide", {"decision": "approved", "reason": "Trying self"})
    assert denied.status_code == 403 and code(denied) == "SELF_APPROVAL_FORBIDDEN"
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "approval.self_approval_denied"))

    # Distinct second approver (admin) approves analyst's request.
    approved = admin.post(
        f"{base}/approvals/{approval_id}/decide",
        {"decision": "approved", "reason": "Verified signed authorisation doc"},
    )
    assert approved.status_code == 200 and approved.json()["valid"] is True

    # Create scope strictly bounded to the approval.
    scope_res = admin.post(f"{base}/approvals/{approval_id}/create-scope")
    assert scope_res.status_code == 201, scope_res.text
    scope_data = scope_res.json()
    # By default, KAV_AUTHORISED_ASSESSMENT_ENABLED=false keeps external scanning disabled.
    assert scope_data["permitted"] is False and scope_data["state_code"] == "ASSESSMENT_DISABLED"

    # Even with server flag ON, every ScopeGuard rule and hash check stays enforced.
    scope = db.get(Scope, scope_data["id"])
    approval = db.get(AssessmentApproval, approval_id)
    monkeypatch.setattr(get_settings(), "authorised_assessment_enabled", True)
    ok = sg.check_request(
        scope,
        "https://pilot.approved.example/home",
        method="GET",
        category="http_metadata",
        now=utcnow(),
        resolver=lambda h, p: ["93.184.216.34"],
        approval=approval,
    )
    assert ok.allowed and ok.pinned_ip == "93.184.216.34"

    # Out-of-scope, private IP, wrong budget, and tampered hash are denied.
    assert (
        sg.check_request(
            scope,
            "https://au.bank.in/",
            method="GET",
            category="http_metadata",
            now=utcnow(),
            resolver=lambda h, p: ["93.184.216.34"],
            approval=approval,
        ).code
        == "HOST_NOT_IN_SCOPE"
    )
    assert (
        sg.check_request(
            scope,
            "https://pilot.approved.example/",
            method="GET",
            category="http_metadata",
            now=utcnow(),
            resolver=lambda h, p: ["10.0.0.5"],
            approval=approval,
        ).code
        == "SPECIAL_ADDRESS"
    )
    approval.max_requests_per_job = 10  # tamper after hash
    assert (
        sg.check_request(
            scope,
            "https://pilot.approved.example/",
            method="GET",
            category="http_metadata",
            now=utcnow(),
            resolver=lambda h, p: ["93.184.216.34"],
            approval=approval,
        ).code
        == "APPROVAL_HASH_MISMATCH"
    )
    db.refresh(approval)

    # Revoking the approval immediately kill-switches and revokes every linked scope.
    revoked = analyst.post(f"{base}/approvals/{approval_id}/revoke", {"reason": "Window closed early"})
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
    db.refresh(scope)
    assert scope.kill_switch is True and scope.status == "revoked"


def test_passive_dns_import_correlates_without_contacting_targets(world, login, db):
    admin = login("admin")
    payload = [
        {
            "name": "portal.bank.example",
            "record_type": "CNAME",
            "value": "old-app.edgecdn.example.",
            "cname_resolves": False,
            "source_name": "Passive DNS export",
            "source_url": "https://dns-archive.example/record/1",
            "collected_on": "2026-12-15",
            "confidence": "Medium",
        },
        {
            "name": "bank.example",
            "record_type": "A",
            "value": "93.184.216.34",
            "source_name": "Passive DNS export",
            "source_url": "https://dns-archive.example/record/2",
            "collected_on": "2026-12-15",
            "confidence": "Medium",
        },
    ]
    res = admin.post(org(world, "/imports/dns", seed=True), json=payload)
    assert res.status_code == 201, res.text
    assert res.json()["imported"] == 2 and res.json()["rejected"] == []

    # Every passive asset remains explicitly not live verified.
    assets = list(db.scalars(select(Asset).where(Asset.organisation_id == world.seed.id)))
    assert assets and all(not a.live_verified and a.source_class == "PUBLIC_SOURCE" for a in assets)

    # Feeds into the same findings engine (dangling CNAME) and graph (with source_class/live_verified).
    refresh(db, world.seed.id)
    assert db.scalar(select(Finding).where(Finding.organisation_id == world.seed.id, Finding.key == "dangling-cname"))
    built = g.build(db, world.seed.id)
    asset_nodes = [n for n in built["nodes"] if n["type"] in ("domain", "subdomain", "ip_address")]
    assert asset_nodes and all(
        n["source_class"] == "PUBLIC_SOURCE" and n["live_verified"] is False for n in asset_nodes
    )

    # Bad DNS payload refused.
    bad = admin.post(
        org(world, "/imports/dns", seed=True),
        json=[
            {
                "name": "127.0.0.1",
                "record_type": "A",
                "value": "127.0.0.1",
                "source_name": "bad",
                "source_url": "https://x.test/1",
                "collected_on": "2026-12-15",
            }
        ],
    )
    assert bad.status_code == 422


def test_tls_adapter_and_weak_tls_finding(world, db, site, target, monkeypatch):
    # Plain http:// returns None without opening any TLS socket.
    assert inspect_tls(parse_url("http://127.0.0.1:3000/"), "127.0.0.1") is None

    # Weak TLS versions produce deterministic findings; TLS 1.2/1.3 do not.
    now = utcnow()
    weak = correlate.configuration_findings(
        "web_application", "https://legacy.example", {"tls_version": "TLSv1.1"}, now
    )
    assert [f.key for f in weak] == ["weak-tls-version"]
    strong = correlate.configuration_findings("web_application", "https://ok.example", {"tls_version": "TLSv1.3"}, now)
    assert strong == []

    # Scanner records TLS metadata evidence, certificate asset, and serves_certificate relationship.
    from app.discovery.client import GuardedClient
    from app.discovery.scanner import Scanner
    from app.models import ScanJob

    job = ScanJob(
        organisation_id=world.lab.id, scope_id=target.id, profile="LOW_IMPACT_DISCOVERY", requested_by="admin"
    )
    db.add(job)
    db.commit()
    client = GuardedClient(db, job, target)
    scanner = Scanner(db, job, target, client)
    obs = TlsObservation(
        host="lab.test",
        port=443,
        tls_version="TLSv1.2",
        cipher_name="ECDHE-RSA-AES128-GCM-SHA256",
        cipher_bits=128,
        verified=True,
        sha256_fingerprint="ab" * 32,
        serial_number="0123abcd",
        subject_cn="lab.test",
        issuer_cn="Test CA",
        not_before=(now - timedelta(days=1)).isoformat(),
        not_after=(now + timedelta(days=30)).isoformat(),
        san_names=["lab.test"],
    )
    monkeypatch.setattr(client, "probe_tls", lambda url: obs)
    from app.store import save_evidence

    ev = save_evidence(
        db,
        organisation_id=world.lab.id,
        scan_job_id=job.id,
        evidence_type="http_response",
        source_name="scan:http_response",
        source_reference="https://lab.test/",
        collector="test",
        source_class="LOCAL_LAB",
        content="GET https://lab.test/",
        at=now,
    )
    web = scanner._asset("web_application", "https://lab.test", ev, {})
    scanner._tls(web, "https://lab.test/")
    cert = db.scalar(select(Asset).where(Asset.organisation_id == world.lab.id, Asset.asset_type == "certificate"))
    assert cert is not None and cert.canonical_identifier == "serial:0123abcd"
    rel = db.scalar(select(Relationship).where(Relationship.relationship_type == "serves_certificate"))
    assert rel is not None and web.attributes["tls_version"] == "TLSv1.2"
    client.close()
