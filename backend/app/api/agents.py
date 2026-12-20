"""Multi-agent orchestration endpoints: policy, run launcher, step trace and audited tool calls."""

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import Field
from sqlalchemy import select

from ..agents import orchestrator
from ..agents.providers import PolicyBlockedProvider, configured_policy, resolve_provider
from ..agents.specialists import ROSTER
from ..agents.tools import TOOLS
from ..db import utcnow
from ..models import AgentRun, AgentStep, AgentToolCall, AssessmentApproval, Scope
from ..scope_guard import OPERATING_MODES
from . import schemas as s
from .deps import ApiError, Context, context, member_org, not_found, require

router = APIRouter(prefix="/api/v1")
ORG = "/organisations/{org_id}"


class AgentRunIn(s.Strict):
    mode: Literal["LOCAL_LAB", "PASSIVE_INTELLIGENCE", "AUTHORISED_ASSESSMENT", "SIMULATED"] | None = None
    objective: str = Field(
        default=(
            "Map external assets, correlate CVEs with backport checks, "
            "challenge findings, compute ChokePoints and draft fixes."
        ),
        min_length=5,
        max_length=1000,
    )
    scope_id: str | None = Field(default=None, max_length=32)
    approval_id: str | None = Field(default=None, max_length=32)
    use_llm: bool = True
    max_steps: int = Field(default=16, ge=1, le=20)


def _run_summary(row: AgentRun) -> dict[str, Any]:
    return {
        "id": row.id,
        "scope_id": row.scope_id,
        "approval_id": row.approval_id,
        "mode": row.mode,
        "deployment_mode": row.deployment_mode,
        "objective": row.objective,
        "status": row.status,
        "provider": row.provider,
        "model": row.model,
        "prompt_version": row.prompt_version,
        "use_llm": row.use_llm,
        "max_steps": row.max_steps,
        "steps_used": row.steps_used,
        "summary": row.summary,
        "stop_reason": row.stop_reason,
        "requested_by": row.requested_by,
        "started_at": row.started_at,
        "finished_at": row.finished_at,
        "created_at": row.created_at,
    }


@router.get("/agents/policy")
def agent_policy(ctx: Context = Depends(context)) -> dict[str, Any]:
    cfg = configured_policy()
    healthy = False
    detail = "No model provider configured"
    if cfg["provider"] != "none":
        try:
            prov = resolve_provider("SYNTHETIC")
            if prov is not None:
                healthy, detail = prov.health_check()
        except PolicyBlockedProvider as exc:
            detail = str(exc)
        except Exception as exc:  # noqa: BLE001
            detail = type(exc).__name__
    return {
        "deployment_mode": cfg["deployment_mode"],
        "provider": cfg["provider"],
        "model": cfg["model_name"],
        "is_remote": bool(cfg["is_remote"]),
        "healthy": healthy,
        "health_detail": detail,
        "privacy_note": (
            "BANK_PRIVATE enforces local-only inference (zero external AI calls)."
            if cfg["deployment_mode"] == "BANK_PRIVATE"
            else "LAB_DEMO allows Cloudflare Qwen only for SYNTHETIC / LOCAL_LAB workspaces (not local inference)."
        ),
        "roster": [
            {"name": a.name, "title": a.title, "tier": a.tier, "allowed_tools": sorted(a.allowed_tools)} for a in ROSTER
        ],
        "tools": [
            {"name": t.name, "network_capable": t.network_capable, "allowed_modes": sorted(t.allowed_modes)}
            for t in TOOLS.values()
        ],
    }


@router.get(ORG + "/agents/runs")
def list_runs(
    org_id: str, limit: int = Query(25, ge=1, le=100), ctx: Context = Depends(context)
) -> list[dict[str, Any]]:
    org = member_org(org_id, ctx)
    rows = ctx.db.scalars(
        select(AgentRun).where(AgentRun.organisation_id == org.id).order_by(AgentRun.created_at.desc()).limit(limit)
    )
    return [_run_summary(r) for r in rows]


@router.post(ORG + "/agents/runs", status_code=201)
def start_run(
    org_id: str,
    body: AgentRunIn,
    ctx: Context = Depends(require("finding.review")),
) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    default_mode = OPERATING_MODES.get(org.data_mode, "PASSIVE_INTELLIGENCE")
    mode = body.mode or default_mode

    # Backend enforces operating mode — an agent or caller cannot escalate PUBLIC_SEED to active probing.
    if org.data_mode == "PUBLIC_SEED" and mode in ("LOCAL_LAB", "AUTHORISED_ASSESSMENT"):
        raise ApiError(
            403,
            "MODE_FORBIDDEN",
            "PUBLIC_SEED workspaces allow PASSIVE_INTELLIGENCE only; AU domains are never active targets by default.",
        )

    scope: Scope | None = None
    if body.scope_id:
        scope = ctx.db.get(Scope, body.scope_id)
        if scope is None or scope.organisation_id != org.id:
            raise not_found("Scope")
    approval: AssessmentApproval | None = None
    if body.approval_id:
        approval = ctx.db.get(AssessmentApproval, body.approval_id)
        if approval is None or approval.organisation_id != org.id:
            raise not_found("Approval")
    elif scope is not None and scope.approval_id:
        approval = ctx.db.get(AssessmentApproval, scope.approval_id)

    run = orchestrator.execute_run(
        ctx.db,
        org,
        mode=mode,
        objective=body.objective,
        requested_by=ctx.user.username,
        scope=scope,
        approval=approval,
        use_llm=body.use_llm,
        max_steps=body.max_steps,
        correlation_id=ctx.correlation_id,
    )
    return get_run(org_id, run.id, ctx)


@router.get(ORG + "/agents/runs/{run_id}")
def get_run(org_id: str, run_id: str, ctx: Context = Depends(context)) -> dict[str, Any]:
    org = member_org(org_id, ctx)
    run = ctx.db.get(AgentRun, run_id)
    if run is None or run.organisation_id != org.id:
        raise not_found("Agent run")
    steps = list(ctx.db.scalars(select(AgentStep).where(AgentStep.run_id == run.id).order_by(AgentStep.sequence)))
    calls = list(
        ctx.db.scalars(select(AgentToolCall).where(AgentToolCall.run_id == run.id).order_by(AgentToolCall.created_at))
    )
    return _run_summary(run) | {
        "plan": run.plan,
        "steps": [
            {
                "id": st.id,
                "sequence": st.sequence,
                "agent_name": st.agent_name,
                "status": st.status,
                "verdict": st.verdict,
                "summary": st.summary,
                "input_refs": st.input_refs,
                "output_data": st.output_data,
                "evidence_ids": st.evidence_ids,
                "error": st.error,
                "duration_ms": st.duration_ms,
                "started_at": st.started_at,
                "finished_at": st.finished_at,
            }
            for st in steps
        ],
        "tool_calls": [
            {
                "id": tc.id,
                "step_id": tc.step_id,
                "agent_name": tc.agent_name,
                "tool_name": tc.tool_name,
                "arguments": tc.arguments,
                "policy_decision": tc.policy_decision,
                "policy_code": tc.policy_code,
                "policy_reason": tc.policy_reason,
                "result_hash": tc.result_hash,
                "result_summary": tc.result_summary,
                "evidence_ids": tc.evidence_ids,
                "duration_ms": tc.duration_ms,
                "created_at": tc.created_at,
            }
            for tc in calls
        ],
    }


@router.post(ORG + "/agents/runs/{run_id}/cancel")
def cancel_run(org_id: str, run_id: str, ctx: Context = Depends(require("finding.review"))) -> dict[str, str]:
    org = member_org(org_id, ctx)
    run = ctx.db.get(AgentRun, run_id)
    if run is None or run.organisation_id != org.id:
        raise not_found("Agent run")
    if run.status in ("queued", "running"):
        run.status = "cancelled"
        run.stop_reason = f"Cancelled by {ctx.user.username}"
        run.finished_at = utcnow()
        ctx.audit("agent.run.cancelled", "agent_run", run.id, run.stop_reason, organisation_id=org.id)
        ctx.db.commit()
    return {"status": run.status}
