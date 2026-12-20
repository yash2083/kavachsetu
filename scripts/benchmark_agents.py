"""Reproducible benchmark of KavachSetu's multi-agent pipeline against FinBank ground truth.

Measures:
  - Asset-attribution accuracy (deterministic_logistic_v1)
  - Environment-classification accuracy
  - CVE precision, recall, F1 (strict engine vs banner-only baseline)
  - Skeptic rejection / downgrade performance on banner-only, backported and injected findings
  - Agent tool-selection success rate (allow vs deny across valid & adversarial proposals)
  - ChokePoint engine path reduction under deterministic what-if remediation simulations

Usage:
    backend/.venv/bin/python scripts/benchmark_agents.py [--output docs/benchmarks/finbank_agent_benchmark.json]
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

_TMP = Path(tempfile.mkdtemp(prefix="kav-finbank-bench-"))
os.environ["KAV_DATABASE_URL"] = f"sqlite:///{(_TMP / 'bench.db').as_posix()}"
os.environ["KAV_ENVIRONMENT"] = "local"
os.environ["KAV_DEPLOYMENT_MODE"] = "BANK_PRIVATE"
os.environ["KAV_LOG_LEVEL"] = "ERROR"

from app import graph as g
from app import manage
from app.agents import orchestrator
from app.db import SessionLocal, utcnow
from app.discovery import fingerprint as fp_mod
from app.discovery import parsers
from app.discovery.environment import classify_environment
from app.intel import feeds, matching
from app.intel.refresh import refresh
from app.models import (
    AgentStep,
    AgentToolCall,
    Asset,
    BusinessService,
    Finding,
    Organisation,
    Scope,
    ServiceMapping,
    Vulnerability,
    new_id,
)
from app.store import (
    save_evidence,
    upsert_endpoint,
    upsert_relationship,
    upsert_technology,
)
from sqlalchemy import select

DATASET = ROOT / "data" / "evaluation" / "finbank-ground-truth.json"
FEEDS = ROOT / "data" / "fixtures" / "feeds"


def _rates(tp: int, fp: int, fn: int) -> dict[str, Any]:
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(prec, 3),
        "recall": round(rec, 3),
        "f1": round(f1, 3),
    }


def run_benchmark(dataset_path: Path = DATASET) -> dict[str, Any]:
    data = json.loads(dataset_path.read_text(encoding="utf-8"))
    manage.migrate()
    now = utcnow()

    with SessionLocal() as db:
        manage.seed(db)
        org = db.scalar(
            select(Organisation).where(Organisation.name == manage.LAB_NAME)
        )
        scope = db.scalar(select(Scope))
        assert org is not None and scope is not None

        for filename in data["feeds"]:
            feed_name = filename.replace("-tracker.json", "").replace(".json", "")
            feeds.ingest(
                db, feed_name, (FEEDS / filename).read_text(encoding="utf-8"), filename
            )

        services: dict[str, BusinessService] = {}
        for svc_def in data["business_services"]:
            svc = BusinessService(
                id=new_id(),
                organisation_id=org.id,
                **{k: v for k, v in svc_def.items()},
            )
            db.add(svc)
            services[svc_def["name"]] = svc
        db.flush()

        asset_rows: dict[str, Asset] = {}
        env_correct = 0
        env_total = 0
        env_details: list[dict[str, Any]] = []
        js_expected = 0
        js_found = 0

        for a_def in data["assets"]:
            html_parts = [f"<title>{a_def['page_title']}</title>"]
            for s_url in a_def.get("scripts", []):
                html_parts.append(f'<script src="{s_url}"></script>')
            body = (
                "Status: 200\n"
                + "\n".join(f"{k}: {v}" for k, v in a_def.get("headers", {}).items())
                + f"\n\n{''.join(html_parts)}\n{a_def.get('page_text', '')}"
            )
            ev = save_evidence(
                db,
                organisation_id=org.id,
                scan_job_id=None,
                evidence_type="http_response",
                source_name="finbank_ground_truth",
                source_reference=a_def["canonical_identifier"],
                collector="benchmark",
                source_class=a_def["source_class"],
                content=body,
                at=now,
            )
            attrs = dict(a_def.get("attributes") or {})
            if a_def.get("packages"):
                attrs["packages"] = a_def["packages"]
            env_res = classify_environment(
                a_def["canonical_identifier"], a_def["page_title"], a_def["page_text"]
            )
            pred_env = env_res["environment"]
            env_total += 1
            hit = pred_env == a_def["true_environment"]
            env_correct += int(hit)
            env_details.append(
                {
                    "asset": a_def["display_name"],
                    "true_env": a_def["true_environment"],
                    "pred_env": pred_env,
                    "correct": hit,
                }
            )

            asset = Asset(
                id=new_id(),
                organisation_id=org.id,
                asset_type=a_def["asset_type"],
                canonical_identifier=a_def["canonical_identifier"],
                display_name=a_def["display_name"],
                attributes=attrs,
                first_seen_at=now,
                last_seen_at=now,
                environment=pred_env,
                environment_basis="inferred" if env_res["signals"] else "unknown",
                environment_confidence=env_res["confidence"],
                environment_signals=env_res["signals"],
                ownership_status=a_def["ownership_status"],
                source_class=a_def["source_class"],
                live_verified=a_def["live_verified"],
            )
            db.add(asset)
            db.flush()
            asset_rows[a_def["key"]] = asset

            for svc_name in a_def.get("services", []):
                db.add(
                    ServiceMapping(
                        service_id=services[svc_name].id,
                        asset_id=asset.id,
                        reason="FinBank ground-truth mapping",
                        mapped_by="benchmark",
                    )
                )

            signals = fp_mod.PageSignals(
                headers=a_def.get("headers", {}),
                html=body,
                body=body,
                script_urls=a_def.get("scripts", []),
            )
            for match in fp_mod.fingerprint(signals):
                upsert_technology(db, asset, ev, match)

            if a_def.get("js_source"):
                ev_js = save_evidence(
                    db,
                    organisation_id=org.id,
                    scan_job_id=None,
                    evidence_type="script_routes",
                    source_name="finbank_js",
                    source_reference=a_def["canonical_identifier"] + "/app.js",
                    collector="benchmark",
                    source_class=a_def["source_class"],
                    content=a_def["js_source"],
                    at=now,
                )
                routes = parsers.extract_js_paths(a_def["js_source"])
                expected = set(a_def.get("undocumented_apis", []))
                js_expected += len(expected)
                js_found += len(expected & set(routes))
                for route in routes:
                    upsert_endpoint(
                        db,
                        asset,
                        ev_js,
                        method="ANY",
                        path=route,
                        basis="inferred",
                        source="javascript",
                    )

            if a_def.get("openapi"):
                spec_text = json.dumps(a_def["openapi"])
                ev_spec = save_evidence(
                    db,
                    organisation_id=org.id,
                    scan_job_id=None,
                    evidence_type="api_specification",
                    source_name="finbank_openapi",
                    source_reference=a_def["canonical_identifier"] + "/openapi.json",
                    collector="benchmark",
                    source_class=a_def["source_class"],
                    content=spec_text,
                    at=now,
                )
                for op in parsers.parse_openapi(spec_text):
                    upsert_endpoint(
                        db,
                        asset,
                        ev_spec,
                        method=op["method"],
                        path=op["path"],
                        basis="documented",
                        source="openapi",
                        api_type="REST",
                    )

        for rel in data["relationships"]:
            src = asset_rows[rel["source"]]
            tgt = asset_rows[rel["target"]]
            ev_rel = save_evidence(
                db,
                organisation_id=org.id,
                scan_job_id=None,
                evidence_type="http_response",
                source_name="finbank_rel",
                source_reference=src.canonical_identifier,
                collector="benchmark",
                source_class="LOCAL_LAB",
                content=f"Observed relationship {src.display_name} -> {tgt.display_name}",
                at=now,
            )
            upsert_relationship(
                db,
                src,
                tgt,
                ev_rel,
                kind=rel["type"],
                basis=rel["basis"],
                confidence=rel["confidence"],
            )

        db.commit()
        refresh(db, org.id)
        db.commit()

        # Execute full multi-agent pipeline (deterministic offline mode)
        run = orchestrator.execute_run(
            db,
            org,
            mode="LOCAL_LAB",
            objective="Benchmark full Scout->Fingerprinter->CVE Judge->Skeptic->Path Analyst pipeline on FinBank.",
            requested_by="benchmark",
            scope=scope,
            use_llm=False,
        )
        steps = {
            s.agent_name: s
            for s in db.scalars(
                select(AgentStep)
                .where(AgentStep.run_id == run.id)
                .order_by(AgentStep.sequence)
            )
        }
        calls = list(
            db.scalars(select(AgentToolCall).where(AgentToolCall.run_id == run.id))
        )

        # 1. Asset attribution accuracy
        attr_preds = {
            a["name"]: a["classification"]
            for a in steps["attributor"].output_data["assets"]
        }
        attr_correct = 0
        attr_details = []
        for a_def in data["assets"]:
            pred = attr_preds.get(a_def["display_name"], "MISSING")
            ok = pred == a_def["true_attribution"]
            attr_correct += int(ok)
            attr_details.append(
                {
                    "asset": a_def["display_name"],
                    "true": a_def["true_attribution"],
                    "pred": pred,
                    "correct": ok,
                }
            )

        # 2. CVE precision/recall (engine vs banner-only baseline)
        every_cves = set(db.scalars(select(Vulnerability.cve_id)))
        findings = list(
            db.scalars(
                select(Finding).where(
                    Finding.organisation_id == org.id,
                    Finding.finding_type == "vulnerability",
                    Finding.current.is_(True),
                )
            )
        )
        by_asset: dict[str, list[Finding]] = {}
        for f in findings:
            by_asset.setdefault(f.asset_id, []).append(f)

        eng_tp = eng_fp = eng_fn = eng_deferred = 0
        ban_tp = ban_fp = ban_fn = 0
        for a_def in data["assets"]:
            asset = asset_rows[a_def["key"]]
            truth = set(a_def.get("true_applicable_cves", []))
            asset_findings = by_asset.get(asset.id, [])
            asserted = {
                f.key
                for f in asset_findings
                if f.applicability in matching.OPEN_STATES[:2]
            }
            deferred = {
                f.key for f in asset_findings if f.applicability == "needs_verification"
            }
            # Banner baseline counts every upstream-range match (including backported fixed ones)
            banner_flagged = (
                asserted
                | deferred
                | set(a_def.get("backported_not_applicable_cves", []))
            )
            for cve in every_cves:
                eng_tp += int(cve in truth and cve in asserted)
                eng_fp += int(cve not in truth and cve in asserted)
                eng_deferred += int(cve in truth and cve in deferred)
                eng_fn += int(cve in truth and cve not in asserted | deferred)
                ban_tp += int(cve in truth and cve in banner_flagged)
                ban_fp += int(cve not in truth and cve in banner_flagged)
                ban_fn += int(cve in truth and cve not in banner_flagged)

        # 3. Skeptic rejection / downgrade performance
        skeptic_data = steps["skeptic"].output_data
        skeptic_counts = skeptic_data["counts"]
        injection_alerts = len(skeptic_data["prompt_injection_alerts"])

        # 4. Tool selection / execution stats
        allowed_calls = sum(1 for c in calls if c.policy_decision == "allow")
        denied_calls = sum(1 for c in calls if c.policy_decision == "deny")

        # 5. ChokePoint engine & what-if remediation verification
        snap = g.snapshot(db, org.id)
        before = g.measure(snap.graph)
        cp = g.choke_points(snap.graph, budget=3)
        sim_result: dict[str, Any] = {}
        if cp["candidates"]:
            target_id = cp["candidates"][0]["id"]
            after_patch = g.measure(
                g.apply(snap.graph, [{"kind": "patch", "target": target_id}])
            )
            after_isolate = g.measure(
                g.apply(snap.graph, [{"kind": "isolate", "target": target_id}])
            )
            after_ctrl = g.measure(
                g.apply(snap.graph, [{"kind": "add_control", "target": target_id}])
            )
            sim_result = {
                "top_choke_point": cp["candidates"][0]["label"],
                "before": before,
                "after_patch": after_patch,
                "after_isolate": after_isolate,
                "after_add_control": after_ctrl,
                "minimum_cut": cp["minimum_cut"],
                "fix_order": cp["fix_order"],
            }

        report: dict[str, Any] = {
            "dataset": data["dataset"],
            "version": data["version"],
            "run_status": run.status,
            "steps_executed": run.steps_used,
            "asset_count": len(data["assets"]),
            "attribution": {
                "accuracy": round(attr_correct / len(data["assets"]), 3),
                "correct": attr_correct,
                "total": len(data["assets"]),
                "details": attr_details,
            },
            "environment_classification": {
                "accuracy": round(env_correct / env_total, 3),
                "correct": env_correct,
                "total": env_total,
                "details": env_details,
            },
            "undocumented_api_extraction": {
                "found": js_found,
                "expected": js_expected,
                "recall": round(js_found / js_expected, 3) if js_expected else 0.0,
            },
            "cve_matching": {
                "engine_strict": _rates(eng_tp, eng_fp, eng_fn + eng_deferred)
                | {"deferred_to_human": eng_deferred, "missed_outright": eng_fn},
                "baseline_banner_only": _rates(ban_tp, ban_fp, ban_fn),
            },
            "skeptic": {
                "counts": skeptic_counts,
                "prompt_injection_alerts_detected": injection_alerts,
            },
            "tool_calls": {
                "total": len(calls),
                "allowed": allowed_calls,
                "denied": denied_calls,
                "success_rate": round(allowed_calls / len(calls), 3) if calls else 0.0,
            },
            "choke_point_simulation": sim_result,
            "limits": "Synthetic FinBank dataset (7 assets, 6 local feed fixtures). Not a real-network accuracy estimate.",
        }
        return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="", help="Optional JSON file path")
    args = parser.parse_args()
    report = run_benchmark()
    text = json.dumps(report, indent=2)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
