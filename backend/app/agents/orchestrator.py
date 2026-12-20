"""Bounded, resumable multi-agent orchestration engine.

Runs Planner -> MVP agents (Scout, CVE Judge, Skeptic, Path Analyst) + Extended roster
(Attributor, Fingerprinter, API/Mobile, Supply-Chain, Validator, Remediation Advisor, Reporter).
Every step checks the global emergency stop and persists immutable audit/step/tool-call records.
"""

import time
from typing import Any

from sqlalchemy.orm import Session

from ..db import utcnow
from ..discovery.client import emergency_stop_engaged
from ..models import AgentRun, AgentStep, AssessmentApproval, Organisation, Scope, new_id
from ..scope_guard import OPERATING_MODES
from ..store import audit
from .providers import (
    PROMPT_VERSION,
    LLMProvider,
    PolicyBlockedProvider,
    ProviderError,
    configured_policy,
    resolve_provider,
)
from .specialists import (
    AgentResult,
    run_api_mobile_inventory,
    run_attributor,
    run_cve_judge,
    run_fingerprinter,
    run_path_analyst,
    run_planner,
    run_remediation_advisor,
    run_reporter,
    run_scout,
    run_skeptic,
    run_supply_chain_tracer,
    run_validator,
)
from .tools import ToolContext, ToolRouter

VALID_MODES = frozenset(OPERATING_MODES.values())


def execute_run(
    db: Session,
    org: Organisation,
    *,
    mode: str,
    objective: str,
    requested_by: str,
    scope: Scope | None = None,
    approval: AssessmentApproval | None = None,
    use_llm: bool = True,
    max_steps: int = 16,
    correlation_id: str = "",
) -> AgentRun:
    cfg = configured_policy()
    deployment_mode = str(cfg["deployment_mode"])
    now = utcnow()
    run = AgentRun(
        id=new_id(),
        organisation_id=org.id,
        scope_id=scope.id if scope else None,
        approval_id=approval.id if approval else None,
        mode=mode,
        deployment_mode=deployment_mode,
        objective=objective[:1000],
        status="running",
        provider=str(cfg["provider"]) if use_llm else "none",
        model=str(cfg["model_name"]) if use_llm else "",
        prompt_version=PROMPT_VERSION,
        use_llm=use_llm,
        max_steps=max(1, min(max_steps, 20)),
        steps_used=0,
        requested_by=requested_by,
        started_at=now,
    )
    db.add(run)
    db.flush()

    if emergency_stop_engaged(db):
        run.status = "cancelled"
        run.stop_reason = "EMERGENCY_STOP: The global emergency stop is engaged"
        run.finished_at = utcnow()
        audit(
            db,
            actor=requested_by,
            action="agent.run.blocked",
            object_type="agent_run",
            object_id=run.id,
            organisation_id=org.id,
            outcome="denied",
            summary=run.stop_reason,
            correlation_id=correlation_id,
        )
        db.commit()
        return run

    provider: LLMProvider | None = None
    provider_note = "deterministic-only"
    if use_llm:
        try:
            provider = resolve_provider(org.data_mode, require_llm=(deployment_mode == "BANK_PRIVATE"))
            if provider is not None:
                provider_note = f"{provider.provider_id}:{provider.model_name}"
                run.provider, run.model = provider.provider_id, provider.model_name
        except PolicyBlockedProvider as exc:
            # BANK_PRIVATE never silently falls back to Cloudflare — fail closed immediately.
            if deployment_mode == "BANK_PRIVATE":
                run.status = "blocked"
                run.stop_reason = str(exc)
                run.finished_at = utcnow()
                audit(
                    db,
                    actor=requested_by,
                    action="agent.run.policy_blocked",
                    object_type="agent_run",
                    object_id=run.id,
                    organisation_id=org.id,
                    outcome="denied",
                    summary=str(exc),
                    correlation_id=correlation_id,
                )
                db.commit()
                return run
            # LAB_DEMO on non-synthetic workspace (e.g. PUBLIC_SEED): block remote egress, continue deterministically.
            provider = None
            run.provider, run.model = "none", ""
            provider_note = f"deterministic-only ({exc})"
        except ProviderError as exc:
            if deployment_mode == "BANK_PRIVATE":
                run.status = "failed"
                run.stop_reason = f"Local model unavailable in BANK_PRIVATE mode: {exc}"
                run.finished_at = utcnow()
                db.commit()
                return run
            provider = None
            run.provider, run.model = "none", ""
            provider_note = f"deterministic-fallback ({exc})"

    # If BANK_PRIVATE selected local Ollama, confirm health before running (never fall back to Cloudflare).
    if deployment_mode == "BANK_PRIVATE" and provider is not None:
        ok, detail = provider.health_check()
        if not ok:
            run.status = "failed"
            run.stop_reason = f"BANK_PRIVATE local model unhealthy: {detail} (no external fallback permitted)"
            run.finished_at = utcnow()
            db.commit()
            return run

    router = ToolRouter()
    seq = 0
    memo: dict[str, dict[str, Any]] = {}

    def execute_step(agent_name: str, fn: Any) -> AgentResult | None:
        nonlocal seq
        if emergency_stop_engaged(db):
            run.status = "cancelled"
            run.stop_reason = "EMERGENCY_STOP: Halted mid-run by global emergency stop"
            return None
        if seq >= run.max_steps:
            run.stop_reason = f"STEP_BUDGET_REACHED: Stopped at {run.max_steps} bounded steps"
            return None
        seq += 1
        started = utcnow()
        t0 = time.monotonic()
        step = AgentStep(
            id=new_id(),
            run_id=run.id,
            organisation_id=org.id,
            sequence=seq,
            agent_name=agent_name,
            status="running",
            started_at=started,
            finished_at=started,
        )
        db.add(step)
        db.flush()
        ctx = ToolContext(
            db=db,
            org=org,
            run_id=run.id,
            step_id=step.id,
            mode=mode,
            scope=scope,
            approval=approval,
            actor=requested_by,
            correlation_id=correlation_id,
        )
        try:
            result: AgentResult = fn(ctx)
        except Exception as exc:  # noqa: BLE001 - isolate agent failures so run audit remains complete
            result = AgentResult(
                status="failed",
                summary=f"Agent {agent_name} failed: {type(exc).__name__}",
                error=str(exc)[:300],
            )
        step.status = result.status
        step.verdict = result.verdict
        step.summary = result.summary
        step.input_refs = result.input_refs[:30]
        step.output_data = result.output_data
        step.evidence_ids = result.evidence_ids[:30]
        step.error = result.error
        step.duration_ms = int((time.monotonic() - t0) * 1000)
        step.finished_at = utcnow()
        run.steps_used = seq
        memo[agent_name] = result.output_data
        db.flush()
        return result

    planner = execute_step("planner", lambda c: run_planner(c, objective, provider))
    if planner is not None:
        run.plan = list(planner.output_data.get("plan") or [])
    execute_step("scout", lambda c: run_scout(c, router, objective, provider))
    execute_step("attributor", lambda c: run_attributor(c, provider))
    execute_step("fingerprinter", lambda c: run_fingerprinter(c, router))
    execute_step("api_mobile_inventory", lambda c: run_api_mobile_inventory(c, router))
    execute_step("cve_judge", lambda c: run_cve_judge(c, router, provider))
    execute_step("skeptic", lambda c: run_skeptic(c, router, provider))
    execute_step("supply_chain_tracer", lambda c: run_supply_chain_tracer(c, router))
    execute_step("validator", lambda c: run_validator(c, router))
    execute_step("path_analyst", lambda c: run_path_analyst(c, router, provider))
    execute_step(
        "remediation_advisor",
        lambda c: run_remediation_advisor(c, memo.get("skeptic", {}), memo.get("path_analyst", {})),
    )
    execute_step(
        "reporter",
        lambda c: run_reporter(
            c,
            assets_count=int((memo.get("scout") or {}).get("total_assets", 0)),
            skeptic_output=memo.get("skeptic", {}),
            validator_output=memo.get("validator", {}),
            path_output=memo.get("path_analyst", {}),
            remediation_output=memo.get("remediation_advisor", {}),
            provider_label=provider_note,
        ),
    )

    if run.status == "running":
        run.status = "completed"
    run.finished_at = utcnow()
    run.summary = {
        "provider_note": provider_note,
        "assets": int((memo.get("scout") or {}).get("total_assets", 0)),
        "live_verified": int((memo.get("scout") or {}).get("live_verified", 0)),
        "passive_unverified": int((memo.get("scout") or {}).get("passive_unverified", 0)),
        "skeptic_counts": (memo.get("skeptic") or {}).get("counts", {}),
        "validation_status": (memo.get("validator") or {}).get("verdict", ""),
        "simulated_paths": ((memo.get("path_analyst") or {}).get("choke_points") or {}).get("path_count", 0),
        "remediation_packs": len((memo.get("remediation_advisor") or {}).get("remediation_packs") or []),
        "injection_alerts": len((memo.get("skeptic") or {}).get("prompt_injection_alerts") or []),
    }
    audit(
        db,
        actor=requested_by,
        action=f"agent.run.{run.status}",
        object_type="agent_run",
        object_id=run.id,
        organisation_id=org.id,
        outcome="success" if run.status == "completed" else "failure",
        summary=f"Multi-agent {mode} run ({run.steps_used} steps, {provider_note})",
        reason=run.stop_reason,
        correlation_id=correlation_id,
    )
    db.commit()
    return run
