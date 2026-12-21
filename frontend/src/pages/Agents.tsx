import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { Link } from "react-router";
import { ErrorNotice, Notice, PageHeader, Panel, QueryView, Status, Tag, Time } from "../components/ui";
import { get, post } from "../lib/api";
import { label } from "../lib/format";
import { useWorkspace } from "../lib/session";

type PolicyInfo = {
  deployment_mode: string;
  provider: string;
  model: string;
  is_remote: boolean;
  healthy: boolean;
  health_detail: string;
  privacy_note: string;
  roster: { name: string; title: string; tier: string; allowed_tools: string[] }[];
  tools: { name: string; network_capable: boolean; allowed_modes: string[] }[];
};

type AgentRunSummary = {
  id: string;
  scope_id: string | null;
  approval_id: string | null;
  mode: string;
  deployment_mode: string;
  objective: string;
  status: string;
  provider: string;
  model: string;
  prompt_version: string;
  use_llm: boolean;
  max_steps: number;
  steps_used: number;
  summary: Record<string, unknown>;
  stop_reason: string;
  requested_by: string;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
};

type AgentStep = {
  id: string;
  sequence: number;
  agent_name: string;
  status: string;
  verdict: string;
  summary: string;
  input_refs: string[];
  output_data: Record<string, unknown>;
  evidence_ids: string[];
  error: string;
  duration_ms: number;
  started_at: string;
  finished_at: string;
};

type AgentToolCall = {
  id: string;
  step_id: string;
  agent_name: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  policy_decision: string;
  policy_code: string;
  policy_reason: string;
  result_hash: string;
  result_summary: string;
  evidence_ids: string[];
  duration_ms: number;
  created_at: string;
};

type AgentRunDetail = AgentRunSummary & {
  plan: { agent: string; title: string; tier: string }[];
  steps: AgentStep[];
  tool_calls: AgentToolCall[];
};

const DISTINCTION_LEGEND: [string, string, string][] = [
  ["needs_verification", "Passive observation", "Public/imported record — not live verified."],
  ["inferred", "Inferred relationship", "Uncertain link derived from naming, DNS or scripts."],
  ["CONFIRMED_BY_SAFE_CHECK", "Lab validation", "Verified only in the isolated synthetic lab."],
  ["observed", "Authorised safe check", "Verified within its named P3-J approval scope."],
  ["queued", "Simulated attack path", "Modelled graph path — never evidence of compromise."],
];

export function AgentsPage() {
  const { base, org, can } = useWorkspace();
  const client = useQueryClient();
  const [selectedId, setSelectedId] = useState<string>("");
  const [objective, setObjective] = useState(
    "Map external assets, correlate CVEs with backport checks, challenge findings, compute ChokePoints and draft fixes.",
  );
  const [useLlm, setUseLlm] = useState(true);
  const [mode, setMode] = useState(
    org.data_mode === "LOCAL_LAB"
      ? "LOCAL_LAB"
      : org.data_mode === "AUTHORISED_ASSESSMENT"
        ? "AUTHORISED_ASSESSMENT"
        : org.data_mode === "SYNTHETIC"
          ? "SIMULATED"
          : "PASSIVE_INTELLIGENCE",
  );

  const policy = useQuery({ queryKey: ["agents-policy"], queryFn: ({ signal }) => get<PolicyInfo>("/agents/policy", signal) });
  const runs = useQuery({
    queryKey: [base, "agent-runs"],
    queryFn: ({ signal }) => get<AgentRunSummary[]>(`${base}/agents/runs`, signal),
    refetchInterval: 10_000,
  });

  const activeId = selectedId || runs.data?.[0]?.id || "";
  const detail = useQuery({
    queryKey: [base, "agent-run", activeId],
    queryFn: ({ signal }) => get<AgentRunDetail>(`${base}/agents/runs/${activeId}`, signal),
    enabled: Boolean(activeId),
  });

  const launch = useMutation({
    mutationFn: () => post<AgentRunDetail>(`${base}/agents/runs`, { mode, objective, use_llm: useLlm }),
    onSuccess: (created) => {
      setSelectedId(created.id);
      client.invalidateQueries({ queryKey: [base, "agent-runs"] });
      client.setQueryData([base, "agent-run", created.id], created);
    },
  });

  const cancel = useMutation({
    mutationFn: (id: string) => post(`${base}/agents/runs/${id}/cancel`),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: [base, "agent-runs"] });
      client.invalidateQueries({ queryKey: [base, "agent-run", activeId] });
    },
  });

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    launch.mutate();
  }

  return (
    <div className="page">
      <PageHeader title="Agent activity">
        Multi-agent defensive investigation trace. Agents plan bounded investigations and invoke typed tools behind
        ScopeGuard — they never run shells, arbitrary URLs or exploits.
      </PageHeader>

      <Panel title="Model provider & privacy boundary">
        <QueryView query={policy} what="agent policy">
          {(p) => (
            <div className="stack">
              <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "center" }}>
                <Tag>{p.deployment_mode}</Tag>
                <Status value={p.healthy ? "healthy" : p.provider === "none" ? "disabled" : "unavailable"} text={`${label(p.provider)} ${p.model ? `· ${p.model}` : ""}`.trim()} />
                <Tag>{p.is_remote ? "Remote API (not local)" : "Local / none"}</Tag>
                <span className="small muted">{p.health_detail}</span>
              </div>
              <Notice tone={p.deployment_mode === "BANK_PRIVATE" ? "good" : "info"}>
                {p.privacy_note}
                {org.data_mode === "PUBLIC_SEED" && p.is_remote ? " For this PUBLIC_SEED workspace, remote prompts are blocked and runs execute deterministically." : ""}
              </Notice>
              <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
                {DISTINCTION_LEGEND.map(([tone, title, note]) => (
                  <span key={title} className="small" title={note}>
                    <Status value={tone} text={title} />
                  </span>
                ))}
              </div>
            </div>
          )}
        </QueryView>
      </Panel>

      <Panel title="Launch bounded agent run">
        {can("finding.review") ? (
          <form className="stack" onSubmit={onSubmit}>
            <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "flex-end" }}>
              <label className="stack" style={{ minWidth: 220 }}>
                <span className="small">Operating mode</span>
                <select value={mode} onChange={(e) => setMode(e.target.value)}>
                  <option value="PASSIVE_INTELLIGENCE">PASSIVE_INTELLIGENCE (no probing)</option>
                  {org.data_mode === "SYNTHETIC" && <option value="SIMULATED">SIMULATED (synthetic demo)</option>}
                  {org.data_mode === "LOCAL_LAB" && <option value="LOCAL_LAB">LOCAL_LAB (owned lab only)</option>}
                  {org.data_mode === "AUTHORISED_ASSESSMENT" && <option value="AUTHORISED_ASSESSMENT">AUTHORISED_ASSESSMENT (P3-J gated)</option>}
                </select>
              </label>
              <label className="stack grow" style={{ minWidth: 280 }}>
                <span className="small">Objective</span>
                <input type="text" value={objective} minLength={5} maxLength={1000} onChange={(e) => setObjective(e.target.value)} />
              </label>
              <label className="row" style={{ gap: 6, alignItems: "center", paddingBottom: 8 }}>
                <input type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} />
                <span className="small">Use configured LLM planner</span>
              </label>
              <button type="submit" className="btn btn-primary" disabled={launch.isPending}>
                {launch.isPending ? "Running agents…" : "Run agents"}
              </button>
            </div>
            {launch.error && <ErrorNotice error={launch.error as Error} />}
          </form>
        ) : (
          <p className="small muted">Read-only access: sign in as an analyst or platform administrator to launch an agent run.</p>
        )}
      </Panel>

      <div className="stack">
        <Panel title="Recent runs" flush>
          <QueryView query={runs} what="agent runs">
            {(items) =>
              items.length ? (
                <div className="table-wrap" tabIndex={0} role="region" aria-label="Agent runs table">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">Mode</th>
                        <th scope="col">Status</th>
                        <th scope="col">Steps</th>
                        <th scope="col">Provider</th>
                        <th scope="col">Started</th>
                      </tr>
                    </thead>
                    <tbody>
                      {items.map((r) => (
                        <tr key={r.id} style={r.id === activeId ? { background: "var(--surface-2)" } : undefined}>
                          <td data-label="Mode">
                            <button type="button" className="btn btn-quiet" style={{ padding: 0, minHeight: 0 }} onClick={() => setSelectedId(r.id)}>
                              {label(r.mode)}
                            </button>
                          </td>
                          <td data-label="Status">
                            <Status value={r.status} />
                          </td>
                          <td data-label="Steps" className="mono small">
                            {r.steps_used}/{r.max_steps}
                          </td>
                          <td data-label="Provider" className="small">
                            {r.provider === "none" ? "Deterministic" : `${r.provider}${r.model ? ` (${r.model})` : ""}`}
                          </td>
                          <td data-label="Started">
                            <Time value={r.created_at} age />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="empty">No agent runs recorded yet in this workspace.</p>
              )
            }
          </QueryView>
        </Panel>

        <Panel
          title="Run trace"
          actions={
            detail.data && ["queued", "running"].includes(detail.data.status) && can("finding.review") ? (
              <button type="button" className="btn" onClick={() => cancel.mutate(detail.data!.id)}>
                Cancel run
              </button>
            ) : undefined
          }
        >
          {!activeId ? (
            <p className="empty">Select or launch an agent run to inspect planner steps, tool decisions and Skeptic verdicts.</p>
          ) : (
            <QueryView query={detail} what="run details">
              {(r) => <RunDetailView run={r} />}
            </QueryView>
          )}
        </Panel>
      </div>
    </div>
  );
}

function RunDetailView({ run }: { run: AgentRunDetail }) {
  const skeptic = run.steps.find((s) => s.agent_name === "skeptic");
  const validator = run.steps.find((s) => s.agent_name === "validator");
  const remediation = run.steps.find((s) => s.agent_name === "remediation_advisor");
  const reporter = run.steps.find((s) => s.agent_name === "reporter");
  const verdicts = (skeptic?.output_data?.verdicts as { finding_id: string; key: string; decision: string; reason: string; evidence_id: string; prompt_injection_flagged?: boolean }[]) ?? [];
  const alerts = (skeptic?.output_data?.prompt_injection_alerts as { evidence_id: string; source: string; patterns: string[] }[]) ?? [];
  const checks = (validator?.output_data?.checks as { scenario_id?: string; check_profile_id?: string; status: string; reason?: string; note?: string }[]) ?? [];
  const packs = (remediation?.output_data?.remediation_packs as { priority: number; key: string; severity: string; skeptic_verdict: string; recommended_action: string; owner_role: string; evidence_id: string }[]) ?? [];
  const views = reporter?.output_data?.views as Record<string, Record<string, unknown>> | undefined;
  const limitations = (reporter?.output_data?.limitations as string[]) ?? [];
  const progress = Math.min(100, Math.round((100 * run.steps_used) / Math.max(1, run.max_steps)));

  return (
    <div className="stack">
      <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}>
        <Status value={run.status} />
        <Tag>{run.mode}</Tag>
        <Tag>{run.deployment_mode}</Tag>
        <Tag>{run.provider === "none" ? "deterministic-only" : `${run.provider}: ${run.model}`}</Tag>
        {run.approval_id && <Tag>Approval {run.approval_id.slice(0, 8)}</Tag>}
        {run.scope_id && <Tag>Scope {run.scope_id.slice(0, 8)}</Tag>}
      </div>
      <p className="small">{run.objective}</p>
      {run.stop_reason && <Notice tone="warning">{run.stop_reason}</Notice>}
      <div>
        <div className="row small" style={{ justifyContent: "space-between", marginBottom: 4 }}>
          <span>Bounded planner progress</span>
          <span className="mono">{run.steps_used} / {run.max_steps} steps ({progress}%)</span>
        </div>
        <div style={{ height: 8, background: "rgba(15, 23, 42, 0.08)", borderRadius: 999, overflow: "hidden" }}>
          <div style={{ height: 8, width: `${progress}%`, background: "linear-gradient(90deg, #0f5ea8, #2b7bc4)", borderRadius: 999 }} />
        </div>
      </div>

      {alerts.length > 0 && (
        <Notice tone="critical" role="alert">
          <strong>Prompt-injection alert:</strong> {alerts.length} stored evidence record(s) contained instruction-override text and were quarantined as inert data.
        </Notice>
      )}

      <h3>Agent steps</h3>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="Agent steps table">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">#</th>
              <th scope="col">Agent</th>
              <th scope="col">Status</th>
              <th scope="col">Verdict</th>
              <th scope="col">Summary</th>
              <th scope="col" className="num">ms</th>
            </tr>
          </thead>
          <tbody>
            {run.steps.map((s) => (
              <tr key={s.id}>
                <td data-label="#" className="mono">{s.sequence}</td>
                <td data-label="Agent">{label(s.agent_name)}</td>
                <td data-label="Status"><Status value={s.status} /></td>
                <td data-label="Verdict">{s.verdict ? <Status value={s.verdict} /> : <span className="muted">—</span>}</td>
                <td data-label="Summary" className="small">
                  {s.summary}
                  {s.evidence_ids.length > 0 && (
                    <span className="muted"> · {s.evidence_ids.slice(0, 3).map((id) => <Link key={id} to={`?evidence=${id}`} style={{ marginLeft: 4 }}>ev:{id.slice(0, 6)}</Link>)}</span>
                  )}
                </td>
                <td data-label="ms" className="num mono">{s.duration_ms}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h3>Guarded tool calls ({run.tool_calls.length})</h3>
      {run.tool_calls.length ? (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Tool calls table">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Agent</th>
                <th scope="col">Tool</th>
                <th scope="col">Policy</th>
                <th scope="col">Reason</th>
                <th scope="col" className="num">ms</th>
              </tr>
            </thead>
            <tbody>
              {run.tool_calls.map((tc) => (
                <tr key={tc.id}>
                  <td data-label="Agent" className="small">{label(tc.agent_name)}</td>
                  <td data-label="Tool" className="mono small">{tc.tool_name}</td>
                  <td data-label="Policy"><Status value={tc.policy_decision === "allow" ? "good" : "denied"} text={`${tc.policy_decision.toUpperCase()} · ${tc.policy_code}`} /></td>
                  <td data-label="Reason" className="small">
                    {tc.policy_reason}
                    {tc.evidence_ids.length > 0 && tc.evidence_ids.slice(0, 2).map((id) => <Link key={id} to={`?evidence=${id}`} style={{ marginLeft: 6 }}>ev:{id.slice(0, 6)}</Link>)}
                  </td>
                  <td data-label="ms" className="num mono">{tc.duration_ms}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="small muted">No tool calls executed.</p>
      )}

      {verdicts.length > 0 && (
        <>
          <h3>Skeptic decisions</h3>
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Skeptic verdicts table">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Finding</th>
                  <th scope="col">Decision</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {verdicts.map((v) => (
                  <tr key={v.finding_id}>
                    <td data-label="Finding"><Link to={`/findings/${v.finding_id}`}>{v.key}</Link></td>
                    <td data-label="Decision"><Status value={v.decision} /></td>
                    <td data-label="Reason" className="small">{v.reason}</td>
                    <td data-label="Evidence"><Link to={`?evidence=${v.evidence_id}`}>ev:{v.evidence_id.slice(0, 6)}</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {validator && (
        <>
          <h3>Controlled validation status</h3>
          <Notice tone={validator.verdict === "CONFIRMED_BY_SAFE_CHECK" ? "good" : "warning"}>
            <Status value={validator.verdict || validator.status} /> — {validator.summary}
          </Notice>
          {checks.length > 0 && (
            <ul className="small">
              {checks.map((c, idx) => (
                <li key={idx}>
                  <span className="mono">{c.scenario_id ?? c.check_profile_id}</span>: <Status value={c.status} /> {c.reason ?? c.note ?? ""}
                </li>
              ))}
            </ul>
          )}
        </>
      )}

      {packs.length > 0 && (
        <>
          <h3>Remediation drafts (human approval required)</h3>
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Remediation packs table">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">#</th>
                  <th scope="col">Finding</th>
                  <th scope="col">Skeptic</th>
                  <th scope="col">Owner</th>
                  <th scope="col">Recommended action</th>
                </tr>
              </thead>
              <tbody>
                {packs.map((p) => (
                  <tr key={p.priority}>
                    <td data-label="#" className="mono">{p.priority}</td>
                    <td data-label="Finding">{p.key}</td>
                    <td data-label="Skeptic"><Status value={p.skeptic_verdict} /></td>
                    <td data-label="Owner" className="small">{p.owner_role}</td>
                    <td data-label="Action" className="small">{p.recommended_action}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {views && (
        <>
          <h3>Reporter summaries</h3>
          <div className="cols">
            {Object.entries(views).map(([audience, content]) => (
              <div key={audience} className="notice" style={{ display: "block" }}>
                <strong style={{ display: "block", marginBottom: 4 }}>{label(audience)} view</strong>
                <pre className="small mono" style={{ whiteSpace: "pre-wrap", margin: 0 }}>{JSON.stringify(content, null, 2)}</pre>
              </div>
            ))}
          </div>
          <ul className="small muted">
            {limitations.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
