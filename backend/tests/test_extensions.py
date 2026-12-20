"""Tests for extended feeds (OSV/Ubuntu/Red Hat), URLhaus import, llama.cpp adapter, and portability adapters."""

import json

import httpx
import pytest
import yaml
from sqlalchemy import select
from test_api import org
from test_intel import GOOD, RECORD

from app.config import ROOT, Settings
from app.db import utcnow
from app.importers import ImportRejected, import_indicators
from app.intel import feeds, matching, remarks
from app.models import DistroFix, FeedState, ThreatIndicator, Vulnerability
from app.scheduler import EventBridgeSchedulerSpec, WorkerPollScheduler
from app.storage import DatabaseEvidenceStore, LocalFileEvidenceStore, S3EvidenceStore

FEEDS = ROOT / "data" / "fixtures" / "feeds"


def _feed(name: str) -> str:
    return (FEEDS / name).read_text(encoding="utf-8")


def test_models_yaml_is_valid_and_safe():
    data = yaml.safe_load((ROOT / "config" / "models.yaml").read_text(encoding="utf-8"))
    assert data["default_provider"] == "none"
    assert data["loopback_only"] is True
    assert data["fallback"] == "deterministic_template"
    assert data["embeddings"]["enabled"] is False
    assert data["candidates"]["primary_m1_8gb"]["model_tag"] == "qwen2.5:1.5b"


def test_osv_feed_ingests_and_preserves_nvd_scores(db):
    feeds.ingest(db, "nvd", _feed("nvd.json"), "nvd.json")
    nvd_score = db.get(Vulnerability, "CVE-2020-11023").cvss_score
    state = feeds.ingest(db, "osv", _feed("osv.json"), "osv.json")
    assert state.status == "ok" and state.record_count == 2
    assert db.get(Vulnerability, "CVE-2020-11023").cvss_score == nvd_score
    express_cve = db.get(Vulnerability, "CVE-2024-29041")
    assert express_cve is not None and express_cve.status == "Analyzed" and express_cve.configurations
    osv_only = {
        "id": "GHSA-test-0001",
        "aliases": ["CVE-2099-0001"],
        "summary": "Synthetic OSV-only advisory for parser test.",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "express"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.19.2"}]}],
            }
        ],
    }
    assert feeds.ingest(db, "osv", json.dumps(osv_only), "osv-single").record_count == 1
    added = db.get(Vulnerability, "CVE-2099-0001")
    assert added is not None and added.status == "OSV" and added.configurations
    with pytest.raises(feeds.FeedError):
        feeds.ingest(db, "osv", '{"bad": true}', "bad")


def test_ubuntu_and_redhat_feeds_enable_backport_checks(db):
    feeds.ingest(db, "nvd", _feed("nvd.json"), "nvd.json")
    u_state = feeds.ingest(db, "ubuntu", _feed("ubuntu.json"), "ubuntu.json")
    r_state = feeds.ingest(db, "redhat", _feed("redhat.json"), "redhat.json")
    assert u_state.status == "ok" and u_state.record_count == 3
    assert r_state.status == "ok" and r_state.record_count == 2

    vuln = db.get(Vulnerability, "CVE-2021-23017")
    ubuntu_fp = matching.Fingerprint(
        product="nginx",
        version="1.18.0",
        version_status="exact",
        confidence="Medium",
        evidence_ids=("e1",),
        observed_at=utcnow(),
        operating_systems=frozenset({"Ubuntu"}),
        package_version="1.18.0-0ubuntu1.2",
    )
    res_u = matching.assess(db, ubuntu_fp, vuln, now=utcnow(), feed_stale=False, known_evidence={"e1"})
    assert (res_u.state, res_u.confidence) == ("not_applicable", "High")

    rhel_fp = matching.Fingerprint(
        product="nginx",
        version="1.18.0",
        version_status="exact",
        confidence="Medium",
        evidence_ids=("e1",),
        observed_at=utcnow(),
        operating_systems=frozenset({"Red Hat Enterprise Linux"}),
        package_version="1.18.0-1.el8",
    )
    res_r = matching.assess(db, rhel_fp, vuln, now=utcnow(), feed_stale=False, known_evidence={"e1"})
    assert (res_r.state, res_r.confidence) == ("not_applicable", "High")


def test_ubuntu_and_redhat_api_formats_and_errors(db):
    feeds.ingest(db, "nvd", _feed("nvd.json"), "nvd.json")
    ubuntu_api = {
        "cves": [
            {
                "id": "CVE-2021-23017",
                "packages": [
                    {
                        "name": "nginx",
                        "statuses": [
                            {"release_codename": "focal", "status": "released", "description": "1.18.0-0ubuntu1.2"},
                            {"release_codename": "jammy", "status": "not-affected", "description": ""},
                        ],
                    }
                ],
            }
        ]
    }
    state_u = feeds.ingest(db, "ubuntu", json.dumps(ubuntu_api), "ubuntu-api")
    assert state_u.record_count == 2
    assert db.get(DistroFix, ("ubuntu", "jammy", "nginx", "CVE-2021-23017")).fixed_version == "0"

    rh_api = [
        {
            "CVE": "CVE-2021-23017",
            "affected_release": [{"product_name": "RHEL 8", "package": "nginx-1.18.0-1.el8"}],
        }
    ]
    state_r = feeds.ingest(db, "redhat", json.dumps(rh_api), "rh-api")
    assert state_r.record_count == 1
    assert db.get(DistroFix, ("rhel", "RHEL 8", "nginx", "CVE-2021-23017")).fixed_version == "1.18.0-1.el8"

    with pytest.raises(feeds.FeedError):
        feeds.ingest(db, "ubuntu", "[]", "bad")
    assert db.get(FeedState, "ubuntu", populate_existing=True).status == "failed"


def test_urlhaus_json_and_csv_indicator_import(world, db):
    payload = {
        "urls": [
            {
                "url": "hxxp://phish[.]example/login?token=secret123",
                "date_added": "2026-12-01 10:00:00 UTC",
                "last_online": "2026-12-05",
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
                "tags": ["phish", "demo"],
            }
        ]
    }
    res_json = import_indicators(db, world.seed, json.dumps(payload), "admin")
    assert res_json["dataset"] == "URLhaus" and res_json["imported"] == 1
    row = db.scalar(select(ThreatIndicator).where(ThreatIndicator.source_name == "URLhaus"))
    assert row is not None and row.indicator_type == "url" and "secret123" not in row.value

    csv_text = (
        "# URLhaus Database Dump\n"
        '"id","dateadded","url","url_status","last_online","threat","tags","urlhaus_link","reporter"\n'
        '"2","2026-12-02 12:00:00","http://drop.example/bin","offline","2026-12-03","malware_download","elf",'
        '"https://urlhaus.abuse.ch/url/2/","anon"\n'
    )
    res_csv = import_indicators(db, world.seed, csv_text, "admin")
    assert res_csv["imported"] == 1

    with pytest.raises(ImportRejected):
        import_indicators(db, world.seed, json.dumps({"urls": [{"url": "not-a-url"}]}), "admin")


def test_llamacpp_provider_health_generate_and_guard_fallback(monkeypatch):
    monkeypatch.setenv("KAV_MODEL_PROVIDER", "llamacpp")
    monkeypatch.setenv("KAV_MODEL_BASE_URL", "http://127.0.0.1:8080")
    assert Settings().model_provider == "llamacpp"

    p = remarks.LlamaCppProvider("http://127.0.0.1:8080", "qwen2.5-1.5b.gguf", 5)

    def fake_get(url, timeout, trust_env):
        assert url == "http://127.0.0.1:8080/health" and trust_env is False
        return httpx.Response(200, json={"status": "ok"})

    def fake_post(url, json, timeout, trust_env):
        assert url == "http://127.0.0.1:8080/v1/chat/completions" and trust_env is False
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "choices": [{"message": {"content": __import__("json").dumps(GOOD)}}],
                "usage": {"completion_tokens": 30},
                "timings": {"predicted_per_second": 15.0},
            },
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", fake_post)
    assert p.health() == (True, "qwen2.5-1.5b.gguf")
    result = remarks.draft(RECORD, p)
    assert result["source"] == "model" and p.last_usage["tokens_per_second"] == 15.0

    def fail_post(url, json, timeout, trust_env):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(httpx, "post", fail_post)
    fallback = remarks.draft(RECORD, p)
    assert fallback["source"] == "template" and "did not answer" in fallback["fallback_reason"]


def test_storage_adapters_local_file_traversal_and_s3_constraints(tmp_path):
    db_store = DatabaseEvidenceStore()
    ref = db_store.put("e1", "safe text")
    assert len(ref) == 64

    store = LocalFileEvidenceStore(tmp_path / "ev")
    saved = store.put("e1", "evidence body")
    assert store.get(saved) == "evidence body"
    store.delete(saved)
    assert not (tmp_path / "ev" / saved[:2] / saved).exists()
    with pytest.raises(ValueError):
        store.get("../../etc/passwd")
    with pytest.raises(ValueError):
        store.get("a" * 63 + "Z")

    with pytest.raises(ValueError):
        S3EvidenceStore("bucket", region="us-east-1")
    s3 = S3EvidenceStore("demo-bucket", region="ap-south-1")
    with pytest.raises(NotImplementedError):
        s3.put("e1", "text")


def test_scheduler_adapters_and_eventbridge_validation(db):
    assert WorkerPollScheduler().run_due(db) == []
    spec = EventBridgeSchedulerSpec(rule_name="kav-demo-48h")
    spec.validate()
    with pytest.raises(ValueError):
        EventBridgeSchedulerSpec(rule_name="bad", region="us-east-1").validate()
    with pytest.raises(ValueError):
        EventBridgeSchedulerSpec(rule_name="bad", schedule_expression="every 2 days").validate()


def test_comma_separated_asset_type_filter(world, login, db):
    from app.models import Asset, new_id

    for kind, ident in (("domain", "a.example"), ("certificate", "serial:1"), ("web_application", "https://a.example")):
        db.add(
            Asset(
                id=new_id(),
                organisation_id=world.seed.id,
                asset_type=kind,
                canonical_identifier=ident,
                display_name=ident,
                first_seen_at=utcnow(),
                last_seen_at=utcnow(),
                source_class="PUBLIC_SOURCE",
            )
        )
    db.commit()
    admin = login("admin")
    both = admin.get(org(world, "/assets?asset_type=domain,certificate", seed=True))
    assert both.status_code == 200
    assert sorted(i["asset_type"] for i in both.json()["items"]) == ["certificate", "domain"]


def test_local_file_evidence_store_wired_end_to_end(world, login, db, monkeypatch, tmp_path):
    from app.config import get_settings
    from app.models import Evidence
    from app.store import expire_evidence, save_evidence

    settings = get_settings()
    monkeypatch.setattr(settings, "evidence_storage", "local_file")
    monkeypatch.setattr(settings, "evidence_dir", str(tmp_path / "ev"))

    ev = save_evidence(
        db,
        organisation_id=world.seed.id,
        scan_job_id=None,
        evidence_type="public_seed_record",
        source_name="fixture",
        source_reference="fixture:1",
        collector="test/1",
        source_class="PUBLIC_SOURCE",
        content="au.bank.in official notice token=secret999",
        at=utcnow(),
    )
    db.commit()
    assert ev.content == "" and len(ev.content_hash) == 64 and ev.redactions >= 1

    admin = login("admin")
    reply = admin.get(org(world, f"/evidence/{ev.id}", seed=True))
    assert reply.status_code == 200
    data = reply.json()
    assert data["hash_verified"] is True and "au.bank.in" in data["content"] and "secret999" not in data["content"]

    ev_row = db.get(Evidence, ev.id)
    ev_row.created_at = utcnow() - __import__("datetime").timedelta(days=400)
    db.commit()
    assert expire_evidence(db, 180) == 1
    db.commit()
    blob = tmp_path / "ev" / ev.content_hash[:2] / ev.content_hash
    assert not blob.exists()


def test_ct_adapter_and_fetch_endpoint(world, login, monkeypatch):
    from app.discovery import ct_adapter

    sample = json.dumps(
        [
            {
                "id": 1001,
                "common_name": "portal.example.test",
                "name_value": "portal.example.test\n*.dev.example.test",
                "issuer_name": "CN=Test CA",
                "not_before": "2026-01-01T00:00:00",
                "not_after": "2027-01-01T00:00:00",
            }
        ]
    )

    class _FakeClient:
        def __init__(self, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def get(self, url, params):
            assert url == ct_adapter.CRT_SH_URL and params == {"q": "%.example.test", "output": "json"}
            return httpx.Response(200, request=httpx.Request("GET", url), text=sample)

    monkeypatch.setattr(ct_adapter.httpx, "Client", _FakeClient)
    admin = login("admin")
    reply = admin.post(org(world, "/imports/certificates/fetch", seed=True), {"domain": "example.test"})
    assert reply.status_code == 201, reply.text
    assert reply.json()["imported"] == 1
    with pytest.raises(ct_adapter.CtLookupError):
        ct_adapter.fetch_ct_logs("127.0.0.1")


def test_ranked_evidence_search_and_embedding_adapter(world, login, db, monkeypatch):
    from app.intel import retrieval
    from app.store import save_evidence

    save_evidence(
        db,
        organisation_id=world.seed.id,
        scan_job_id=None,
        evidence_type="public_seed_record",
        source_name="NSE notice",
        source_reference="https://example.test/notice",
        collector="test/1",
        source_class="PUBLIC_SOURCE",
        content="Migration notice for example bank portal",
        at=utcnow(),
    )
    db.commit()
    admin = login("admin")
    reply = admin.get(org(world, "/search?q=migration", seed=True))
    assert reply.status_code == 200
    assert len(reply.json()["evidence"]) == 1 and reply.json()["evidence"][0]["source_name"] == "NSE notice"

    assert retrieval.cosine([1.0, 0.0], [1.0, 0.0]) == 1.0
    assert retrieval.cosine([1.0, 0.0], [0.0, 1.0]) == 0.0
    monkeypatch.setattr(
        httpx,
        "post",
        lambda url, json, timeout, trust_env: httpx.Response(
            200, request=httpx.Request("POST", url), json={"embedding": [0.5, 0.5]}
        ),
    )
    emb = retrieval.OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text")
    assert emb.embed("test") == [0.5, 0.5]


def test_redhat_deduplicates_colliding_entries(db):
    feeds.ingest(db, "nvd", _feed("nvd.json"), "nvd.json")
    detail = {
        "name": "CVE-2021-23017",
        "affected_release": [
            {
                "product_name": "Red Hat Software Collections for Red Hat Enterprise Linux 7",
                "package": "rh-nginx118-nginx-1:1.18.0-3.el7",
            },
            {
                "product_name": "Red Hat Software Collections for Red Hat Enterprise Linux 7.7",
                "package": "rh-nginx118-nginx-1:1.18.0-3.el7",
            },
        ],
    }
    state = feeds.ingest(db, "redhat", json.dumps(detail), "rh-detail")
    assert state.status == "ok" and state.record_count == 1


def test_hf_space_settings_and_guard(monkeypatch):
    from pydantic import ValidationError

    # Missing URL or short token rejected.
    monkeypatch.setenv("KAV_MODEL_PROVIDER", "hf_space")
    with pytest.raises(ValidationError):
        Settings()
    monkeypatch.setenv("KAV_REMOTE_MODEL_URL", "http://my-space.hf.space")
    monkeypatch.setenv("KAV_REMOTE_MODEL_TOKEN", "a" * 24)
    with pytest.raises(ValidationError):
        Settings()
    monkeypatch.setenv("KAV_REMOTE_MODEL_URL", "https://evil.example")
    with pytest.raises(ValidationError):
        Settings()

    # Valid HTTPS *.hf.space + 16+ char token accepted even in free-demo hosted mode.
    monkeypatch.setenv("KAV_ENVIRONMENT", "free-demo")
    monkeypatch.setenv("KAV_COOKIE_SECURE", "true")
    monkeypatch.setenv("KAV_DATABASE_URL", "postgresql+psycopg://u:p@db/app")
    monkeypatch.setenv("KAV_REMOTE_MODEL_URL", "https://yash2083-kavachsetu.hf.space")
    monkeypatch.setenv("KAV_REMOTE_MODEL_TOKEN", "s" * 24)
    s = Settings()
    assert s.model_provider == "hf_space" and s.hosted is True

    # Provider sends Bearer header, strips fenced JSON, validates through guard, and falls back when sleeping.
    p = remarks.HfSpaceProvider("https://yash2083-kavachsetu.hf.space", "Qwen/Qwen2.5-1.5B-Instruct", "s" * 24, 10)

    def fake_get(url, headers, timeout, trust_env):
        assert url == "https://yash2083-kavachsetu.hf.space/health"
        assert headers["Authorization"] == f"Bearer {'s' * 24}" and trust_env is False
        return httpx.Response(200, request=httpx.Request("GET", url), json={"status": "ok"})

    def fake_post(url, json, headers, timeout, trust_env):
        assert url == "https://yash2083-kavachsetu.hf.space/v1/chat/completions"
        assert headers["Authorization"] == f"Bearer {'s' * 24}" and trust_env is False
        fenced = "```json\n" + __import__("json").dumps(GOOD) + "\n```"
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"choices": [{"message": {"content": fenced}}]},
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", fake_post)
    assert p.health() == (True, "Qwen/Qwen2.5-1.5B-Instruct")
    assert remarks.draft(RECORD, p)["source"] == "model"

    def sleeping(url, json, headers, timeout, trust_env):
        raise httpx.ReadTimeout("sleeping")

    monkeypatch.setattr(httpx, "post", sleeping)
    fb = remarks.draft(RECORD, p)
    assert fb["source"] == "template" and "did not answer" in fb["fallback_reason"]


def test_hf_space_refuses_non_synthetic_workspace(world, login, db, monkeypatch):
    from app.config import get_settings
    from app.models import Finding
    from app.store import save_evidence

    ev = save_evidence(
        db,
        organisation_id=world.seed.id,
        scan_job_id=None,
        evidence_type="public_seed_record",
        source_name="notice",
        source_reference="https://example.test/n",
        collector="test",
        source_class="PUBLIC_SOURCE",
        content="public record",
        at=utcnow(),
    )
    from app.models import Asset, new_id

    asset = Asset(
        id=new_id(),
        organisation_id=world.seed.id,
        asset_type="domain",
        canonical_identifier="au.bank.in",
        display_name="au.bank.in",
        first_seen_at=utcnow(),
        last_seen_at=utcnow(),
        source_class="PUBLIC_SOURCE",
    )
    db.add(asset)
    db.flush()
    finding = Finding(
        id=new_id(),
        organisation_id=world.seed.id,
        asset_id=asset.id,
        finding_type="configuration",
        key="missing-security-headers",
        product="",
        title="Missing headers",
        severity="Low",
        applicability="likely_applicable",
        confidence="Medium",
        assessment={"supporting": ["x"], "contradicting": [], "missing": ["m"], "steps": []},
        assessment_hash="h",
        recommendation="Fix headers.",
        evidence_id=ev.id,
        first_seen_at=utcnow(),
        last_seen_at=utcnow(),
    )
    db.add(finding)
    db.commit()

    settings = get_settings()
    monkeypatch.setattr(settings, "model_provider", "hf_space")
    monkeypatch.setattr(settings, "remote_model_url", "https://yash2083-kavachsetu.hf.space")
    monkeypatch.setattr(settings, "remote_model_token", "t" * 24)
    called = []
    monkeypatch.setattr(httpx, "post", lambda *a, **kw: called.append(a))

    admin = login("admin")
    reply = admin.post(org(world, f"/findings/{finding.id}/remarks", seed=True))
    assert reply.status_code == 201, reply.text
    data = reply.json()
    assert called == [], "public-seed finding must never be sent to remote HF Space"
    assert data["source"] == "template" and "SYNTHETIC data only" in data["fallback_reason"]


def test_cloudflare_ai_settings_and_guard(monkeypatch):
    from pydantic import ValidationError

    valid_url = "https://api.cloudflare.com/client/v4/accounts/" + ("a1b2c3d4" * 4) + "/ai/v1"

    monkeypatch.setenv("KAV_MODEL_PROVIDER", "cloudflare_ai")
    with pytest.raises(ValidationError):
        Settings()

    # Cross-provider URL mismatch rejected (HF Space URL cannot be used with cloudflare_ai).
    monkeypatch.setenv("KAV_REMOTE_MODEL_URL", "https://yash2083-kavachsetu.hf.space")
    monkeypatch.setenv("KAV_REMOTE_MODEL_TOKEN", "c" * 24)
    monkeypatch.setenv("KAV_REMOTE_MODEL_NAME", "@cf/qwen/qwen3.8-27b")
    with pytest.raises(ValidationError):
        Settings()

    # Non-@cf/ model ID rejected.
    monkeypatch.setenv("KAV_REMOTE_MODEL_URL", valid_url)
    monkeypatch.setenv("KAV_REMOTE_MODEL_NAME", "Qwen/Qwen2.5-1.5B-Instruct")
    with pytest.raises(ValidationError):
        Settings()

    # Trailing slash or non-hex account ID rejected.
    monkeypatch.setenv("KAV_REMOTE_MODEL_URL", valid_url + "/")
    monkeypatch.setenv("KAV_REMOTE_MODEL_NAME", "@cf/qwen/qwen3.8-27b")
    with pytest.raises(ValidationError):
        Settings()

    # Valid hosted free-demo configuration accepted.
    monkeypatch.setenv("KAV_ENVIRONMENT", "free-demo")
    monkeypatch.setenv("KAV_COOKIE_SECURE", "true")
    monkeypatch.setenv("KAV_DATABASE_URL", "postgresql+psycopg://u:p@db/app")
    monkeypatch.setenv("KAV_REMOTE_MODEL_URL", valid_url)
    monkeypatch.setenv("KAV_REMOTE_MODEL_TOKEN", "c" * 24)
    monkeypatch.setenv("KAV_REMOTE_MODEL_NAME", "@cf/qwen/qwen3.8-27b")
    s = Settings()
    assert s.model_provider == "cloudflare_ai" and s.hosted is True

    p = remarks.CloudflareAiProvider(valid_url, "@cf/qwen/qwen3.8-27b", "c" * 24, 15)

    def fake_get(url, params, headers, timeout, trust_env):
        assert url == valid_url.removesuffix("/v1") + "/models/search"
        assert params == {"per_page": 1}
        assert headers["Authorization"] == f"Bearer {'c' * 24}" and trust_env is False
        return httpx.Response(200, request=httpx.Request("GET", url), json={"success": True, "result": []})

    def fake_post(url, json, headers, timeout, trust_env):
        assert url == valid_url + "/chat/completions"
        assert json["model"] == "@cf/qwen/qwen3.8-27b"
        assert json["chat_template_kwargs"] == {"enable_thinking": False}
        assert json["response_format"]["type"] == "json_schema"
        assert headers["Authorization"] == f"Bearer {'c' * 24}" and trust_env is False
        wrapped = "<think>checking facts</think>\n```json\n" + __import__("json").dumps(GOOD) + "\n```"
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "choices": [{"message": {"content": wrapped}}],
                "usage": {"completion_tokens": 42},
            },
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", fake_post)
    assert p.health() == (True, "@cf/qwen/qwen3.8-27b")
    assert remarks.draft(RECORD, p)["source"] == "model"
    assert p.last_usage["tokens"] == 42.0

    # Empty content or quota exhaustion (429) falls back to template cleanly.
    def empty_post(url, json, headers, timeout, trust_env):
        return httpx.Response(
            200, request=httpx.Request("POST", url), json={"choices": [{"message": {"content": None}}]}
        )

    monkeypatch.setattr(httpx, "post", empty_post)
    fb_empty = remarks.draft(RECORD, p)
    assert fb_empty["source"] == "template" and "EmptyContent" in fb_empty["fallback_reason"]

    def quota_post(url, json, headers, timeout, trust_env):
        return httpx.Response(429, request=httpx.Request("POST", url), json={"errors": [{"message": "quota"}]})

    monkeypatch.setattr(httpx, "post", quota_post)
    fb_quota = remarks.draft(RECORD, p)
    assert fb_quota["source"] == "template" and "did not answer" in fb_quota["fallback_reason"]


def test_cloudflare_ai_refuses_non_synthetic_workspace(world, login, db, monkeypatch):
    from app.config import get_settings
    from app.models import Asset, Finding, new_id
    from app.store import save_evidence

    ev = save_evidence(
        db,
        organisation_id=world.seed.id,
        scan_job_id=None,
        evidence_type="public_seed_record",
        source_name="notice",
        source_reference="https://example.test/n",
        collector="test",
        source_class="PUBLIC_SOURCE",
        content="public record",
        at=utcnow(),
    )
    asset = Asset(
        id=new_id(),
        organisation_id=world.seed.id,
        asset_type="domain",
        canonical_identifier="au.bank.in",
        display_name="au.bank.in",
        first_seen_at=utcnow(),
        last_seen_at=utcnow(),
        source_class="PUBLIC_SOURCE",
    )
    db.add(asset)
    db.flush()
    finding = Finding(
        id=new_id(),
        organisation_id=world.seed.id,
        asset_id=asset.id,
        finding_type="configuration",
        key="missing-security-headers",
        product="",
        title="Missing headers",
        severity="Low",
        applicability="likely_applicable",
        confidence="Medium",
        assessment={"supporting": ["x"], "contradicting": [], "missing": ["m"], "steps": []},
        assessment_hash="h",
        recommendation="Fix headers.",
        evidence_id=ev.id,
        first_seen_at=utcnow(),
        last_seen_at=utcnow(),
    )
    db.add(finding)
    db.commit()

    valid_url = "https://api.cloudflare.com/client/v4/accounts/" + ("a1b2c3d4" * 4) + "/ai/v1"
    settings = get_settings()
    monkeypatch.setattr(settings, "model_provider", "cloudflare_ai")
    monkeypatch.setattr(settings, "remote_model_url", valid_url)
    monkeypatch.setattr(settings, "remote_model_token", "c" * 24)
    monkeypatch.setattr(settings, "remote_model_name", "@cf/qwen/qwen3.8-27b")
    called = []
    monkeypatch.setattr(httpx, "post", lambda *a, **kw: called.append(a))

    admin = login("admin")
    reply = admin.post(org(world, f"/findings/{finding.id}/remarks", seed=True))
    assert reply.status_code == 201, reply.text
    data = reply.json()
    assert called == [], "public-seed finding must never be sent to Cloudflare Workers AI"
    assert data["source"] == "template" and "SYNTHETIC data only" in data["fallback_reason"]
