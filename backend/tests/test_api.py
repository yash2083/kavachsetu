import json
import socket
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app import worker
from app.db import utcnow
from app.main import app
from app.models import Asset, AuditEvent, Scope, UserSession

PASSWORD = "correct-horse-battery"


def org(world, path="", seed=False):
    return f"/organisations/{(world.seed if seed else world.lab).id}{path}"


def scope_body(**kw):
    now = utcnow()
    return {
        "name": "Second lab",
        "hosts": [{"host": "127.0.0.1"}],
        "approved_ips": ["127.0.0.1"],
        "ports": [3001],
        "starts_at": now.isoformat(),
        "expires_at": (now + timedelta(days=5)).isoformat(),
        "authorising_contact": "Lab owner",
        "authorisation_reference": "LAB-2",
    } | kw


def code(reply):
    return reply.json()["error"]["code"]


@pytest.fixture
def scanned(login, world, target, db):
    admin = login("admin")
    reply = admin.post(org(world, "/scans"), {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"})
    assert reply.status_code == 201, reply.text
    worker.process_one(db)
    return admin


# --- sessions and permissions ---------------------------------------------------------------


def test_every_data_route_requires_a_session(world):
    client = TestClient(app)
    checked = 0
    for path, methods in client.get("/api/openapi.json").json()["paths"].items():
        if path in ("/api/v1/health", "/api/v1/auth/login"):
            continue
        for method in methods:
            url = path.replace("{org_id}", world.lab.id)
            for name in ("asset_id", "scope_id", "job_id", "evidence_id", "approval_id", "kind", "action"):
                url = url.replace("{" + name + "}", "stop")
            reply = client.request(method, url, json={} if method == "post" else None)
            assert (reply.status_code, code(reply)) == (401, "NOT_AUTHENTICATED"), (method, path)
            checked += 1
    assert checked >= 28


def test_login_cookie_and_generic_errors(world, db):
    client = TestClient(app)
    good = client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
    cookie = good.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert client.cookies["kav_session"] not in {s.token_hash for s in db.scalars(select(UserSession))}
    wrong = client.post("/api/v1/auth/login", json={"username": "admin", "password": "x"})
    missing = client.post("/api/v1/auth/login", json={"username": "nobody", "password": "x"})
    assert wrong.status_code == missing.status_code == 401
    assert wrong.json()["error"]["message"] == missing.json()["error"]["message"]


def test_login_throttle_also_blocks_the_right_password(world):
    client = TestClient(app)
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
    reply = client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
    assert (reply.status_code, code(reply)) == (429, "LOGIN_THROTTLED")


def test_expiry_logout_and_csrf(login, db):
    admin = login("admin")
    assert code(admin.client.post("/api/v1/auth/logout")) == "CSRF_REJECTED"
    assert admin.post("/auth/logout").status_code == 204
    assert admin.get("/organisations").status_code == 401
    admin = login("admin")
    for session in db.scalars(select(UserSession)):
        session.expires_at = utcnow()
    db.commit()
    assert admin.get("/organisations").status_code == 401


def test_role_matrix(login, world, db):
    scan = {"scope_id": world.scope.id, "profile": "LOW_IMPACT_DISCOVERY"}
    stop = {"enabled": True, "reason": "test"}
    calls = {
        "scan": lambda u: u.post(org(world, "/scans/preview"), scan),
        "scope": lambda u: u.post(org(world, "/scopes"), scope_body()),
        "import": lambda u: u.post(org(world, "/imports/seed"), {}),
        "audit": lambda u: u.get(org(world, "/audit-events")),
        "export": lambda u: u.get(org(world, "/assets.csv")),
        "evidence": lambda u: u.get(org(world, "/evidence/none")),
        "stop": lambda u: u.post("/controls/emergency-stop", stop),
    }
    allowed = {
        "admin": set(calls),
        "analyst": {"scan", "import", "export", "evidence", "stop"},
        "exec": set(),
        "auditor": {"audit", "export"},
    }
    for name, expected in allowed.items():
        user = login(name)
        assert {k for k, call in calls.items() if call(user).status_code != 403} == expected, name
    denied = db.scalars(select(AuditEvent).where(AuditEvent.action == "access.denied")).all()
    assert {e.actor for e in denied} == {"analyst", "exec", "auditor"}


def test_analyst_can_engage_but_not_release_emergency_stop(login, world):
    analyst = login("analyst")
    engage, release = ({"enabled": on, "reason": "odd"} for on in (True, False))
    assert analyst.post("/controls/emergency-stop", engage).json() == {"enabled": True}
    assert code(analyst.post("/controls/emergency-stop", release)) == "FORBIDDEN"
    body = {"scope_id": world.scope.id, "profile": "LAB_ACTIVE_TEST"}
    assert code(analyst.post(org(world, "/scans"), body)) == "EMERGENCY_STOP"
    assert login("admin").post("/controls/emergency-stop", release).json() == {"enabled": False}


def test_workspaces_are_isolated(scanned, outsider, world, db):
    asset = db.scalar(select(Asset))
    for path in ("/assets", "/scopes", "/overview", f"/assets/{asset.id}", "/endpoints", "/search?q=ab"):
        assert outsider.get(org(world, path)).status_code == 404
    # An identifier from another workspace is not reachable through a workspace the user belongs to.
    assert outsider.get(org(world, f"/assets/{asset.id}", seed=True)).status_code == 404
    body = {"scope_id": world.scope.id, "profile": "LAB_ACTIVE_TEST"}
    assert outsider.post(org(world, "/scans", seed=True), body).status_code == 404


# --- scopes ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"hosts": [{"host": "au.bank.in"}]},
        {"hosts": [{"host": "*.lab.test"}]},
        {"hosts": [{"host": "8.8.8.8"}]},
        {"hosts": [{"host": "169.254.169.254"}]},
        {"approved_ips": ["8.8.8.8"]},
        {"approved_ips": ["0.0.0.0/0"]},
        {"approved_ips": ["169.254.169.254"]},
        {"approved_ips": ["10.0.0.0/8"]},
        {"scope_type": "AUTHORISED_ACTIVE_TEST"},
        {"max_concurrency": 4},
        {"max_requests_per_job": 100_000},
        {"min_delay_ms": 0},
        {"allowed_methods": ["POST"]},
        {"allowed_categories": ["exploit"]},
        {"expires_at": "2020-01-01T00:00:00Z"},
        {"window_start": "25:00", "window_end": "26:00"},
        {"authorisation_reference": ""},
        {"kill_switch": False},
        {"ports": [70000]},
    ],
)
def test_unsafe_scopes_are_rejected(login, world, change):
    reply = login("admin").post(org(world, "/scopes"), scope_body(**change))
    assert (reply.status_code, code(reply)) == (422, "VALIDATION_FAILED")


def test_scope_creation_needs_recent_password_and_lab_workspace(login, world, db):
    admin = login("admin")
    assert admin.post(org(world, "/scopes"), scope_body()).status_code == 201
    assert code(admin.post(org(world, "/scopes", seed=True), scope_body())) == "WORKSPACE_IS_PASSIVE"
    for session in db.scalars(select(UserSession)):
        session.reauth_at = utcnow() - timedelta(hours=1)
    db.commit()
    assert code(admin.post(org(world, "/scopes"), scope_body())) == "REAUTH_REQUIRED"
    assert code(admin.post("/auth/reauthenticate", {"password": "wrong"})) == "REAUTH_FAILED"
    assert admin.post("/auth/reauthenticate", {"password": PASSWORD}).status_code == 204
    assert admin.post(org(world, "/scopes"), scope_body()).status_code == 201


# --- scans ----------------------------------------------------------------------------------


def test_preview_shows_exact_targets_and_sends_nothing(login, world, target, site):
    body = {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"}
    plan = login("analyst").post(org(world, "/scans/preview"), body).json()
    assert plan["allowed"] and [t["url"] for t in plan["targets"]] == [site.origin + "/"]
    assert plan["limits"]["max_concurrency"] == 1 and site.hits == []


def test_request_body_cannot_widen_a_scan(login, world, target):
    admin = login("admin")
    for extra in ({"target": "http://au.bank.in"}, {"max_requests": 9999}, {"hosts": ["x"]}):
        body = {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"} | extra
        assert admin.post(org(world, "/scans"), body).status_code == 422
    for profile in ("FULL_SCAN", "UNRESTRICTED", "PASSIVE_ONLY"):
        reply = admin.post(org(world, "/scans"), {"scope_id": target.id, "profile": profile})
        assert reply.status_code == 403


def test_idempotency_and_single_active_job(login, world, target):
    admin = login("admin")
    body = {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"}
    first = admin.post(org(world, "/scans"), body, headers={"Idempotency-Key": "k1"})
    again = admin.post(org(world, "/scans"), body, headers={"Idempotency-Key": "k1"})
    assert (first.status_code, again.status_code) == (201, 200)
    assert first.json()["id"] == again.json()["id"]
    assert code(admin.post(org(world, "/scans"), body)) == "JOB_ALREADY_ACTIVE"
    job = first.json()["id"]
    assert code(admin.post(org(world, f"/scans/{job}/pause"))) == "INVALID_TRANSITION"
    stopped = admin.post(org(world, f"/scans/{job}/stop")).json()
    assert stopped["status"] == "cancelled" and stopped["retryable"]
    retry = admin.post(org(world, f"/scans/{job}/retry")).json()
    assert retry["retry_of"] == job and retry["id"] != job


def test_blocked_job_offers_no_retry(login, world, target, site, db):
    site.routes["/"] = (429, {}, "slow down")
    admin = login("admin")
    job = admin.post(org(world, "/scans"), {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"}).json()
    worker.process_one(db)
    detail = admin.get(org(world, f"/scans/{job['id']}")).json()
    assert detail["status"] == "stopped" and detail["stop_reason"].startswith("BLOCKED_429")
    assert detail["retryable"] is False
    assert code(admin.post(org(world, f"/scans/{job['id']}/retry"))) == "NOT_RETRYABLE"


def test_kill_switch_expiry_and_revocation_block_new_jobs(login, world, target, db):
    admin = login("admin")
    body = {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"}
    path = org(world, f"/scopes/{target.id}")
    admin.post(path + "/kill-switch", {"enabled": True, "reason": "check"})
    assert code(admin.post(org(world, "/scans"), body)) == "SCOPE_KILL_SWITCH"
    admin.post(path + "/kill-switch", {"enabled": False, "reason": "check"})
    scope = db.get(Scope, target.id, populate_existing=True)
    scope.expires_at = utcnow()
    db.commit()
    assert code(admin.post(org(world, "/scans"), body)) == "APPROVAL_EXPIRED"
    admin.post(path + "/revoke", {"reason": "finished"})
    assert code(admin.post(org(world, "/scans"), body)) == "SCOPE_NOT_ACTIVE"


# --- inventory ------------------------------------------------------------------------------


def test_overview_reconciles_with_lists(scanned, world):
    body = scanned.get(org(world, "/overview")).json()
    filters = {
        "assets": "/assets",
        "new_assets": "/assets?lifecycle_status=newly_discovered",
        "needs_review": "/assets?needs_review=true",
        "endpoints": "/endpoints",
        "unknown_environment": "/assets?environment=Unknown",
    }
    assert set(filters) == set(body["metrics"])
    for name, path in filters.items():
        assert scanned.get(org(world, path)).json()["total"] == body["metrics"][name], name
    for name in ("fresh", "stale", "not_assessed"):
        total = scanned.get(org(world, f"/assets?freshness={name}")).json()["total"]
        assert total == body["coverage"][name]
    assert sum(t["count"] for t in body["assets_by_type"]) == body["metrics"]["assets"]
    assert sum(body["endpoints_by_basis"].values()) == body["metrics"]["endpoints"]


def test_paging_is_complete_and_stable(scanned, world):
    total = scanned.get(org(world, "/endpoints")).json()["total"]
    seen = []
    for page in range(1, total + 1):
        path = org(world, f"/endpoints?sort=method&page_size=1&page={page}")
        seen += scanned.get(path).json()["items"]
    assert len({e["id"] for e in seen}) == total
    assert scanned.get(org(world, f"/endpoints?page={total + 5}")).json()["items"] == []
    for bad in ("page=0", "page_size=1000", "sort=password_hash", "page=x"):
        assert scanned.get(org(world, f"/endpoints?{bad}")).status_code == 422


def test_search_treats_input_as_text(scanned, world):
    for hostile in ("' OR 1=1 --", "%", '"; DROP TABLE assets; --', "<script>"):
        reply = scanned.get(org(world, "/assets"), params={"q": hostile})
        assert reply.json()["total"] == 0, hostile
    found = scanned.get(org(world, "/search"), params={"q": "jquery"}).json()
    assert found["technologies"] == [{"product": "jQuery", "count": 1}]


def test_review_merge_and_notes(scanned, world, db):
    items = scanned.get(org(world, "/assets?asset_type=external_host&sort=display_name")).json()["items"]
    first, second = items[0], items[1]
    path = org(world, f"/assets/{first['id']}")
    assert scanned.post(path + "/review", {"environment": "UAT"}).status_code == 422
    two = {"environment": "UAT", "criticality": "High", "reason": "both"}
    assert scanned.post(path + "/review", two).status_code == 422
    changed = scanned.post(path + "/review", {"environment": "UAT", "reason": "Owner said so"}).json()
    assert (changed["environment"], changed["environment_basis"]) == ("UAT", "analyst")
    note = scanned.post(path + "/notes", {"body": "ask owner, password=hunter2222"}).json()
    assert "hunter2222" not in note["body"]

    merged = scanned.post(path + "/review", {"duplicate_of": second["id"], "reason": "Same host"})
    assert merged.json()["merged_into_id"] == second["id"]
    target = scanned.get(org(world, f"/assets/{second['id']}")).json()
    assert target["merged_duplicates"] == [first["canonical_identifier"]]
    late = {"criticality": "Low", "reason": "late"}
    assert code(scanned.post(path + "/review", late)) == "ASSET_MERGED"
    event = db.scalar(select(AuditEvent).where(AuditEvent.summary.like("%merged into%")))
    assert (event.actor, event.reason) == ("admin", "Same host")


def test_merge_survives_a_rescan(scanned, world, target, db):
    items = scanned.get(org(world, "/assets?asset_type=external_host&sort=display_name")).json()["items"]
    body = {"duplicate_of": items[1]["id"], "reason": "Same host"}
    scanned.post(org(world, f"/assets/{items[0]['id']}/review"), body)
    scanned.post(org(world, "/scans"), {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"})
    assert worker.process_one(db).status == "completed"
    assert scanned.get(org(world, "/assets?asset_type=external_host")).json()["total"] == 1


def test_evidence_access(scanned, login, world, db):
    item = scanned.get(org(world, "/evidence")).json()["items"][0]
    assert "content" not in item
    detail = scanned.get(org(world, f"/evidence/{item['id']}")).json()
    assert detail["hash_verified"] is True and detail["content"]
    db.execute(text("UPDATE evidence SET content = 'tampered' WHERE id = :id"), {"id": item["id"]})
    db.commit()
    assert scanned.get(org(world, f"/evidence/{item['id']}")).json()["hash_verified"] is False
    assert login("auditor").get(org(world, f"/evidence/{item['id']}")).status_code == 403


def test_exports_follow_filters_and_are_audited(scanned, world, db):
    reply = scanned.get(org(world, "/assets.csv?asset_type=external_host"))
    lines = reply.text.strip().splitlines()
    assert len(lines) == 3 and all(line.startswith("LOCAL_LAB,") for line in lines[1:])
    assert "local_lab" in reply.headers["content-disposition"]
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "export.assets"))


def test_audit_is_append_only(scanned, db):
    for statement in ("UPDATE audit_events SET actor='x'", "DELETE FROM audit_events"):
        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(text(statement))
        db.rollback()


# --- passive imports ------------------------------------------------------------------------


def record(**kw):
    return {
        "type": "domain",
        "value": "Bank.Example",
        "source_name": "Public filing",
        "confidence": "High",
        "source_url": "https://filings.example/1",
        "collected_on": "2026-01-02",
    } | kw


def seed_doc(*records, source_class="PUBLIC_SOURCE"):
    return {"dataset": "Example seed", "source_class": source_class, "records": list(records)}


def test_seed_import_is_passive_idempotent_and_sourced(login, world, monkeypatch):
    analyst = login("analyst")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("an import resolved a name"))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("an import connected"))
    doc = seed_doc(
        record(),
        record(type="web_application", value="https://www.bank.example/", related_to="bank.example"),
        record(value="http://not a domain"),
        record(confidence="92%"),
        record(source_url="javascript:alert(1)"),
        record(collected_on="2999-01-01"),
        record(type="third_party", value="Example CRM"),
    )
    for _ in range(2):
        reply = analyst.post(org(world, "/imports/seed", seed=True), doc)
        assert reply.status_code == 201, reply.text
        assert reply.json()["imported"] == 3
        assert [r["index"] for r in reply.json()["rejected"]] == [2, 3, 4, 5]
    assets = analyst.get(org(world, "/assets", seed=True)).json()["items"]
    assert len(assets) == 3
    assert all(not a["live_verified"] and a["source_class"] == "PUBLIC_SOURCE" for a in assets)
    domain = next(a for a in assets if a["asset_type"] == "domain")
    assert (domain["canonical_identifier"], domain["ownership_status"]) == ("bank.example", "candidate")
    assert domain["last_seen_at"].startswith("2026-01-02")
    job = analyst.get(org(world, "/scans", seed=True)).json()["items"][0]
    assert (job["profile"], job["request_count"]) == ("PASSIVE_IMPORT", 0)
    assert analyst.get(org(world, "/scopes", seed=True)).json() == []


def test_bad_imports_write_nothing(login, world):
    analyst = login("analyst")
    live = {"dataset": "abc", "source_class": "LIVE_AUTHORISED", "records": [record()]}
    for body in ([], {}, seed_doc(), seed_doc(record(value="")), live):
        assert code(analyst.post(org(world, "/imports/seed", seed=True), body)) == "IMPORT_REJECTED"
    assert code(analyst.post(org(world, "/imports/seed"), seed_doc(record()))) == "IMPORT_REJECTED"
    assert analyst.get(org(world, "/assets", seed=True)).json()["total"] == 0
    big = analyst.post(org(world, "/imports/seed", seed=True), {"x": "a" * 2_100_000})
    assert (big.status_code, code(big)) == (413, "BODY_TOO_LARGE")


def test_certificate_import(login, world):
    analyst = login("analyst")
    rows = [
        {
            "id": 1,
            "issuer_name": "CN=Example CA",
            "common_name": "bank.example",
            "serial_number": "0a",
            "name_value": "bank.example\n*.bank.example\nuat.bank.example\nperson@bank.example",
            "not_before": "2026-01-01T00:00:00",
            "not_after": "2026-04-01T00:00:00",
        },
        {"id": 2},
    ]
    for _ in range(2):
        reply = analyst.post(org(world, "/imports/certificates", seed=True), rows).json()
        assert (reply["imported"], len(reply["rejected"])) == (1, 1)
    items = analyst.get(org(world, "/assets", seed=True)).json()["items"]
    names = {a["canonical_identifier"]: a for a in items}
    assert set(names) == {"serial:0a", "bank.example", "uat.bank.example"}
    assert names["uat.bank.example"]["ownership_status"] == "candidate"
    detail = analyst.get(org(world, f"/assets/{names['serial:0a']['id']}", seed=True)).json()
    assert detail["attributes"]["not_after"].startswith("2026-04-01")
    assert len(detail["relationships"]) == 2


def test_openapi_upload(scanned, world):
    web = scanned.get(org(world, "/assets?asset_type=web_application")).json()["items"][0]
    spec = {"openapi": "3.0.0", "info": {"version": "9"}, "paths": {"/api/docs-only": {"delete": {}}}}
    reply = scanned.post(org(world, f"/imports/openapi?asset_id={web['id']}"), spec)
    assert reply.json()["imported"] == 1
    row = scanned.get(org(world, "/endpoints?basis=documented")).json()["items"][0]
    assert (row["method"], row["path"], row["response_status"]) == ("DELETE", "/api/docs-only", None)
    address = scanned.get(org(world, "/assets?asset_type=ip_address")).json()["items"][0]
    reply = scanned.post(org(world, f"/imports/openapi?asset_id={address['id']}"), spec)
    assert code(reply) == "WRONG_ASSET_TYPE"


# --- platform -------------------------------------------------------------------------------


def test_errors_headers_and_health(login, db):
    admin = login("admin")
    reply = admin.client.get("/api/v1/health")
    assert reply.json() == {"status": "healthy"}
    assert "frame-ancestors 'none'" in reply.headers["content-security-policy"]
    assert "access-control-allow-origin" not in reply.headers
    missing = admin.client.get("/api/v1/nothing")
    assert missing.status_code == 404
    assert missing.json()["error"]["correlation_id"] == missing.headers["x-correlation-id"]
    leaked = admin.client.post("/api/v1/auth/login", json={"username": ["s3cret"], "password": 1})
    assert leaked.status_code == 422 and "s3cret" not in leaked.text
    for path in ("/..%2f..%2fbackend/pyproject.toml", "/%2e%2e/%2e%2e/.env.example"):
        page = admin.client.get(path).text
        assert "KAV_" not in page and "fastapi==" not in page

    states = {s["name"]: s["state"] for s in admin.get("/system-health").json()["services"]}
    assert states["Scan worker"] == "unavailable" and states["Local AI model"] == "disabled"
    worker.beat(db, "idle")
    states = {s["name"]: s["state"] for s in admin.get("/system-health").json()["services"]}
    assert states["Scan worker"] == "healthy"


def test_correlation_links_response_to_audit(login, world):
    admin = login("admin")
    reply = admin.post("/controls/emergency-stop", {"enabled": True, "reason": "drill"})
    query = {"q": reply.headers["x-correlation-id"]}
    found = admin.get(org(world, "/audit-events"), params=query).json()
    assert found["total"] == 1 and found["items"][0]["reason"] == "drill"
    assert "correct-horse" not in json.dumps(found)
