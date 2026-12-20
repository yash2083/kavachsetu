import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link } from "react-router";
import { DataTable } from "../components/ListPage";
import { Dialog, ErrorNotice, Facts, Field, Notice, PageHeader, Panel, QueryView, ReasonDialog, Status, Time } from "../components/ui";
import { ApiError, type Approval, type ApprovalsResponse, type Asset, get, type Health, type Page, post, type Scope } from "../lib/api";
import { label } from "../lib/format";
import { useWorkspace } from "../lib/session";
import { StartScanDialog } from "./Jobs";

/* --- scopes -------------------------------------------------------------------------------- */

type Action = { kind: "scan" | "kill" | "revoke"; scope: Scope } | { kind: "create" } | null;

export function ScopesPage() {
  const { base, can, org } = useWorkspace();
  const client = useQueryClient();
  const [action, setAction] = useState<Action>(null);
  const scopes = useQuery({ queryKey: [base, "scopes"], queryFn: ({ signal }) => get<Scope[]>(`${base}/scopes`, signal), refetchInterval: 15_000 });
  const passive = org.data_mode === "PUBLIC_SEED";
  const refresh = () => client.invalidateQueries({ queryKey: [base] });
  return (
    <div className="page">
      <PageHeader
        title="Scope and controls"
        actions={!passive && can("scope.manage") && <button type="button" className="btn" onClick={() => setAction({ kind: "create" })}>New lab scope</button>}
      >
        {passive
          ? "This workspace holds public records, so it has no scopes and no scan controls."
          : "A scan can only reach what an approved scope lists. The server checks the scope before every single request."}
      </PageHeader>
      {passive ? (
        <Notice>
          Assessing real systems needs written approval for exact targets and methods. That workflow is not part of this release, so the server refuses any scope outside the local lab.
        </Notice>
      ) : (
        <QueryView query={scopes} what="scopes">
          {(rows) =>
            rows.length ? (
              <>
                {rows.map((scope) => (
                  <Panel
                    key={scope.id}
                    title={scope.name}
                    actions={
                      <div className="row">
                        {can("scope.manage") && scope.status === "active" && (
                          <>
                            <button type="button" className="btn btn-quiet" onClick={() => setAction({ kind: "revoke", scope })}>Revoke</button>
                            <button type="button" className={`btn ${scope.kill_switch ? "" : "btn-danger"}`} onClick={() => setAction({ kind: "kill", scope })}>
                              {scope.kill_switch ? "Release kill switch" : "Kill switch"}
                            </button>
                          </>
                        )}
                        {can("scan.control") && (
                          <button type="button" className="btn btn-primary" disabled={!scope.permitted} title={scope.permitted ? undefined : scope.state_reason} onClick={() => setAction({ kind: "scan", scope })}>
                            Start scan
                          </button>
                        )}
                      </div>
                    }
                  >
                    <div className="stack">
                      {scope.permitted ? <Status value="good" text="Scans are permitted now" /> : <Notice tone="serious">Scans are blocked. {scope.state_reason}.</Notice>}
                      <Facts
                        items={[
                          ["Type", label(scope.scope_type)],
                          ["Hosts", <span className="mono">{scope.hosts.map((h) => h.host + (h.include_subdomains ? " and subdomains" : "")).join(", ")}</span>],
                          ["Approved addresses", <span className="mono">{scope.approved_ips.join(", ")}</span>],
                          ["Ports", scope.ports.join(", ")],
                          ["Methods", scope.allowed_methods.join(", ")],
                          ["Prohibited paths", scope.prohibited_paths.join(", ") || "None"],
                          ["Permitted checks", scope.allowed_categories.map(label).join(", ")],
                          ["Requests in last 24 hours", `${scope.requests_last_day} of ${scope.max_requests_per_day}`],
                          ["Limits", `${scope.max_requests_per_job} per job, ${scope.max_concurrency} at a time, ${scope.min_delay_ms} ms apart`],
                          ["Window (UTC)", scope.window_start ? `${scope.window_start} to ${scope.window_end}` : "Any time"],
                          ["Approval", <><span className="mono">{scope.authorisation_reference}</span><div className="small muted">{scope.authorising_contact}</div></>],
                          ["Valid until", <Time value={scope.expires_at} />],
                        ]}
                      />
                    </div>
                  </Panel>
                ))}
              </>
            ) : (
              <div className="panel"><p className="empty">No assessment scope is configured, so nothing can be scanned.</p></div>
            )
          }
        </QueryView>
      )}
      {action?.kind === "scan" && <StartScanDialog scope={action.scope} onClose={() => setAction(null)} />}
      {action?.kind === "create" && <CreateScopeDialog onClose={() => setAction(null)} />}
      {action?.kind === "kill" && (
        <ReasonDialog
          title={action.scope.kill_switch ? `Release the kill switch for ${action.scope.name}?` : `Engage the kill switch for ${action.scope.name}?`}
          action={action.scope.kill_switch ? "Release" : "Engage kill switch"}
          danger={!action.scope.kill_switch}
          onClose={() => setAction(null)}
          onSubmit={async (reason) => {
            await post(`${base}/scopes/${action.scope.id}/kill-switch`, { enabled: !action.scope.kill_switch, reason });
            await refresh();
          }}
        >
          <p>{action.scope.kill_switch ? "Scans of this scope can start again. Stopped jobs do not restart." : "A running scan of this scope stops before its next request, and no new scan can start."}</p>
        </ReasonDialog>
      )}
      {action?.kind === "revoke" && (
        <ReasonDialog
          title={`Revoke ${action.scope.name}?`}
          action="Revoke scope"
          danger
          onClose={() => setAction(null)}
          onSubmit={async (reason) => {
            await post(`${base}/scopes/${action.scope.id}/revoke`, { reason });
            await refresh();
          }}
        >
          <p>This cannot be undone. To scan the same target later, create a new scope with a new approval.</p>
        </ReasonDialog>
      )}
    </div>
  );
}

function CreateScopeDialog({ onClose }: { onClose: () => void }) {
  const { base } = useWorkspace();
  const client = useQueryClient();
  const [form, setForm] = useState({ name: "", host: "127.0.0.1", ip: "127.0.0.1", port: "3000", prohibited: "", days: "30", contact: "", reference: "", password: "" });
  const [dirty, setDirty] = useState(false);
  const create = useMutation({
    mutationFn: async () => {
      await post("/auth/reauthenticate", { password: form.password });
      const now = new Date();
      await post(`${base}/scopes`, {
        name: form.name,
        hosts: [{ host: form.host }],
        approved_ips: [form.ip],
        ports: [Number(form.port)],
        prohibited_paths: form.prohibited.split(/[\s,]+/).filter(Boolean),
        starts_at: now.toISOString(),
        expires_at: new Date(now.getTime() + Number(form.days) * 86_400_000).toISOString(),
        authorising_contact: form.contact,
        authorisation_reference: form.reference,
      });
    },
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: [base] });
      onClose();
    },
  });
  const input = (name: keyof typeof form, text: string, extra: React.ComponentProps<"input"> = {}, hint?: string) => (
    <Field label={text} hint={hint}>
      {(props) => (
        <input
          {...props}
          required
          {...extra}
          value={form[name]}
          onChange={(event) => {
            setDirty(true);
            setForm({ ...form, [name]: event.target.value });
          }}
        />
      )}
    </Field>
  );
  return (
    <Dialog title="New lab scope" onClose={onClose} dirty={dirty}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!create.isPending) create.mutate();
        }}
      >
        <div className="body stack">
          <p className="small">Only loopback and private addresses are accepted. Limits use the safe defaults: 200 requests per job, one at a time, 50 ms apart.</p>
          {input("name", "Name", { minLength: 3, maxLength: 200 })}
          <div className="form-grid">
            {input("host", "Host", { maxLength: 253 }, "An address, a single-label name, or a .test name")}
            {input("ip", "Approved address or range", {}, "The host must resolve to this")}
            {input("port", "Port", { type: "number", min: 1, max: 65535 })}
            {input("days", "Valid for (days)", { type: "number", min: 1, max: 365 })}
            {input("contact", "Approved by", { minLength: 3, maxLength: 200 })}
            {input("reference", "Approval reference", { minLength: 3, maxLength: 200 })}
          </div>
          {input("prohibited", "Prohibited paths (optional)", { required: false, placeholder: "/admin, /ftp" })}
          {input("password", "Your password", { type: "password", autoComplete: "current-password" }, "Changing scope needs a fresh confirmation")}
          {create.error && <ErrorNotice error={create.error} />}
        </div>
        <footer>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={create.isPending}>{create.isPending ? "Creating…" : "Create scope"}</button>
        </footer>
      </form>
    </Dialog>
  );
}

/* --- passive import ------------------------------------------------------------------------ */

const IMPORTS = {
  seed: ["Seed records", "Domains, applications and third parties, each with a source URL and collection date."],
  certificates: ["Certificate Transparency export", "JSON in crt.sh format that you downloaded yourself. Names become candidates, not confirmed assets."],
  dns: ["Passive DNS records", "JSON list of A, AAAA, CNAME, MX, NS or TXT records with sources. Targets are never queried live."],
  indicators: ["Threat indicators", "This platform's JSON format, one MISP event, or URLhaus JSON/CSV. There is no place for credentials or leaked data."],
  networks: ["Network registry", "ASN facts for addresses that are already stored. It never adds addresses from a range."],
  openapi: ["API specification", "An OpenAPI or Swagger JSON file for one web application. Its operations are stored as documented."],
} as const;
type ImportResult = { job_id: string; dataset: string; imported: number; rejected: { index: number; reason: string }[] };

export function ImportPage() {
  const { base, org, can } = useWorkspace();
  const client = useQueryClient();
  const picker = useRef<HTMLInputElement>(null);
  const [kind, setKind] = useState<keyof typeof IMPORTS>("seed");
  const [file, setFile] = useState<File | null>(null);
  const [assetId, setAssetId] = useState("");
  const [ctDomain, setCtDomain] = useState("");
  const apps = useQuery({
    queryKey: [base, "web-applications"],
    queryFn: () => get<Page<Asset>>(`${base}/assets?asset_type=web_application&sort=display_name&page_size=200`),
    enabled: kind === "openapi",
  });
  const run = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error("Choose a file first.");
      if (file.size > 2_000_000) throw new Error("The file is larger than 2 MB. Split it and import the parts.");
      const suffix = kind === "openapi" ? `?asset_id=${assetId}` : "";
      return post<ImportResult>(`${base}/imports/${kind}${suffix}`, await file.text());
    },
    onSuccess: () => {
      setFile(null);
      if (picker.current) picker.current.value = "";
      return client.invalidateQueries({ queryKey: [base] });
    },
  });
  const ct = useMutation({
    mutationFn: () => post<ImportResult>(`${base}/imports/certificates/fetch`, { domain: ctDomain.trim() }),
    onSuccess: () => {
      setCtDomain("");
      return client.invalidateQueries({ queryKey: [base] });
    },
  });
  if (!can("data.import"))
    return (
      <div className="page">
        <PageHeader title="Import" />
        <Notice tone="warning">Importing needs the data.import permission, which your role does not have.</Notice>
      </div>
    );
  return (
    <div className="page">
      <PageHeader title="Import">Adds records from a file you supply to {org.name}. An import never contacts the assets it names and never starts a scan.</PageHeader>
      <div className="cols">
        <Panel title="Import a file">
          <form
            className="stack"
            onSubmit={(event) => {
              event.preventDefault();
              if (!run.isPending) run.mutate();
            }}
          >
            <Field label="File type" hint={IMPORTS[kind][1]}>
              {(props) => (
                <select
                  {...props}
                  value={kind}
                  onChange={(event) => {
                    setKind(event.target.value as keyof typeof IMPORTS);
                    run.reset();
                  }}
                >
                  {Object.entries(IMPORTS).map(([key, [name]]) => <option key={key} value={key}>{name}</option>)}
                </select>
              )}
            </Field>
            {kind === "openapi" && (
              <Field label="Web application">
                {(props) => (
                  <select {...props} required value={assetId} onChange={(e) => setAssetId(e.target.value)}>
                    <option value="">{apps.isPending ? "Loading…" : apps.data?.total ? "Choose one" : "No web application is stored yet"}</option>
                    {apps.data?.items.map((asset) => <option key={asset.id} value={asset.id}>{asset.display_name}</option>)}
                  </select>
                )}
              </Field>
            )}
            <Field label={kind === "indicators" ? "JSON or URLhaus CSV file, up to 2 MB" : "JSON file, up to 2 MB"}>
              {(props) => <input {...props} ref={picker} type="file" accept={kind === "indicators" ? ".json,.csv,application/json,text/csv" : ".json,application/json"} required onChange={(e) => setFile(e.target.files?.[0] ?? null)} />}
            </Field>
            <div>
              <button type="submit" className="btn btn-primary" disabled={run.isPending}>{run.isPending ? "Importing…" : "Import"}</button>
            </div>
            {run.error && (run.error instanceof ApiError ? <ErrorNotice error={run.error} /> : <Notice tone="critical" role="alert">{run.error.message}</Notice>)}
            {run.data && (
              <Notice tone={run.data.rejected.length ? "warning" : "good"} role="status">
                <p>{run.data.dataset}: {run.data.imported} imported, {run.data.rejected.length} rejected. No traffic was sent.</p>
                {run.data.rejected.slice(0, 10).map((r) => <p key={r.index} className="small">Record {r.index + 1}: {r.reason}</p>)}
                <p><Link to={`/jobs/${run.data.job_id}`}>Open the import record</Link></p>
              </Notice>
            )}
          </form>
        </Panel>
        <div className="stack">
          <Panel title="Passive CT lookup (crt.sh)">
            <form
              className="stack"
              onSubmit={(event) => {
                event.preventDefault();
                if (!ct.isPending && ctDomain.trim()) ct.mutate();
              }}
            >
              <p className="small muted">Queries public Certificate Transparency logs on crt.sh only. It never contacts the named domain and never starts a scan.</p>
              <Field label="Domain name">
                {(props) => <input {...props} placeholder="example.com" maxLength={253} required value={ctDomain} onChange={(e) => setCtDomain(e.target.value)} />}
              </Field>
              <div>
                <button type="submit" className="btn" disabled={ct.isPending}>{ct.isPending ? "Querying crt.sh…" : "Fetch CT records"}</button>
              </div>
              {ct.error && <ErrorNotice error={ct.error} />}
              {ct.data && (
                <Notice tone="good" role="status">
                  <p>{ct.data.dataset}: {ct.data.imported} imported, {ct.data.rejected.length} rejected. Target domain was not contacted.</p>
                  <p><Link to={`/jobs/${ct.data.job_id}`}>Open the import record</Link></p>
                </Notice>
              )}
            </form>
          </Panel>
          <Panel title="Seed file format">
          <div className="stack-s">
            <p>Every record needs a source. Records without one are rejected one by one; the rest are kept.</p>
            <pre className="evidence" tabIndex={0}>{`{
  "dataset": "Example public facts",
  "source_class": "PUBLIC_SOURCE",
  "records": [{
    "type": "domain",
    "value": "bank.example",
    "source_name": "Annual report 2026",
    "source_url": "https://bank.example/report",
    "collected_on": "2026-12-01",
    "confidence": "High"
  }]
}`}</pre>
            <p className="small muted">A prepared AU file is in data/seed-imports/au-public-seed.json. Import it into the AU Public Seed workspace.</p>
          </div>
        </Panel>
        </div>
      </div>
    </div>
  );
}

/* --- health -------------------------------------------------------------------------------- */

export function HealthPage() {
  const health = useQuery({ queryKey: ["health"], queryFn: () => get<Health>("/system-health"), refetchInterval: 10_000 });
  return (
    <div className="page">
      <PageHeader title="System health">Live checks. A disabled part is optional: everything else keeps working without it.</PageHeader>
      <QueryView query={health} what="health checks">
        {(data) => (
          <>
            <div className="panel">
              <DataTable
                caption="Services"
                rows={data.services.map((service) => ({ ...service, id: service.name }))}
                columns={[
                  { key: "name", title: "Service", render: (s) => s.name },
                  { key: "state", title: "State", render: (s) => <Status value={s.state} /> },
                  { key: "detail", title: "Detail", render: (s) => s.detail },
                  { key: "response", title: "Response", numeric: true, render: (s) => (s.response_ms === undefined ? <span className="muted">Not measured</span> : `${s.response_ms} ms`) },
                  { key: "checked", title: "Last checked", render: (s) => <Time value={s.checked_at} /> },
                ]}
              />
            </div>
            <Panel title="Application">
              <Facts items={[["Environment", data.environment], ["Version", data.version], ["API memory", `${data.api_memory_mb} MB`], ["Emergency stop", data.emergency_stop ? "Engaged" : "Not engaged"]]} />
            </Panel>
          </>
        )}
      </QueryView>
    </div>
  );
}

/* --- P3-J two-person assessment approvals -------------------------------------------------- */

type ApprovalAction = { kind: "approve" | "reject" | "revoke"; approval: Approval } | null;

export function ApprovalsPage() {
  const { base, org, can, session } = useWorkspace();
  const client = useQueryClient();
  const [action, setAction] = useState<ApprovalAction>(null);
  const [password, setPassword] = useState("");
  const [error, setError] = useState<Error | null>(null);
  const approvals = useQuery({
    queryKey: [base, "approvals"],
    queryFn: ({ signal }) => get<ApprovalsResponse>(`${base}/approvals`, signal),
  });
  const refresh = () => client.invalidateQueries({ queryKey: [base] });
  const createScope = useMutation({
    mutationFn: (id: string) => post(`${base}/approvals/${id}/create-scope`),
    onSuccess: refresh,
    onError: (err) => setError(err),
  });

  return (
    <div className="page">
      <PageHeader title="Approvals (P3-J)">
        Two-person written-authorisation workflow for external assessments. Public Seed domains (including AU Small Finance Bank) are never automatically treated as authorised targets.
      </PageHeader>
      <QueryView query={approvals} what="approvals">
        {(data) => (
          <div className="stack">
            <Notice tone={data.server_enabled ? "warning" : "neutral"}>
              {data.hosted
                ? "Hosted demonstration mode: external assessment is permanently disabled."
                : data.server_enabled
                  ? "Server flag KAV_AUTHORISED_ASSESSMENT_ENABLED is ON locally. External targets still require a valid, unexpired, two-person approved record covering all 15 checklist items."
                  : "Server flag KAV_AUTHORISED_ASSESSMENT_ENABLED is OFF (default). External assessment remains blocked even if an approval is recorded."}
            </Notice>
            {org.data_mode !== "AUTHORISED_ASSESSMENT" && (
              <Notice>
                This workspace runs in <strong>{label(org.operating_mode ?? org.data_mode)}</strong> mode. P3-J approval records belong in a separate <strong>Authorised assessment</strong> workspace.
              </Notice>
            )}
            {error && <ErrorNotice error={error} />}
            {data.items.length === 0 ? (
              <div className="panel">
                <p className="empty">No signed P3-J approval records exist in this workspace. All non-lab assessment targets stay blocked by default.</p>
              </div>
            ) : (
              data.items.map((row) => (
                <Panel
                  key={row.id}
                  title={row.name}
                  actions={
                    <div className="row">
                      {row.status === "pending_second_approval" && can("approval.approve") && row.requested_by !== session.username && (
                        <>
                          <button type="button" className="btn btn-primary" onClick={() => setAction({ kind: "approve", approval: row })}>Approve</button>
                          <button type="button" className="btn" onClick={() => setAction({ kind: "reject", approval: row })}>Reject</button>
                        </>
                      )}
                      {row.status === "approved" && row.valid && can("scope.manage") && (
                        <button type="button" className="btn" disabled={createScope.isPending} onClick={() => createScope.mutate(row.id)}>Create linked scope</button>
                      )}
                      {row.status !== "revoked" && can("approval.revoke") && (
                        <button type="button" className="btn btn-danger" onClick={() => setAction({ kind: "revoke", approval: row })}>Revoke</button>
                      )}
                    </div>
                  }
                >
                  <div className="stack">
                    <Status value={row.valid ? "good" : row.status === "revoked" || row.status === "rejected" ? "critical" : "warning"} text={row.valid ? "Valid two-person approval" : `${label(row.status)} — ${row.validity_reason}`} />
                    <Facts
                      items={[
                        ["Reference", <span className="mono">{row.reference}</span>],
                        ["Mode", label(row.scope_type)],
                        ["Hosts", <span className="mono">{row.hosts.map((h) => h.host + (h.include_subdomains ? " (+subdomains)" : "")).join(", ")}</span>],
                        ["Ports", row.ports.join(", ")],
                        ["Limits", `${row.max_requests_per_job}/job, ${row.max_requests_per_day}/day, ${row.min_delay_ms} ms delay`],
                        ["Requested by", `${row.requested_by} (${label(row.requested_by_role)})`],
                        ["Second approver", row.approved_by ? `${row.approved_by} (${label(row.approved_by_role)})` : "Pending"],
                        ["Valid until", <Time value={row.expires_at} />],
                        ["Checklist items", `${Object.keys(row.checklist).length} of ${data.checklist_items.length}`],
                        ["Document hash", <span className="mono">{row.document_hash.slice(0, 20)}…</span>],
                        ["Production exploitation", row.production_exploitation_excluded ? "Excluded" : "NOT excluded"],
                      ]}
                    />
                  </div>
                </Panel>
              ))
            )}
            <Panel title="Mandatory 15-item P3-J checklist">
              <ul className="stack-s small">
                {data.checklist_items.map((item) => <li key={item}>{label(item)}</li>)}
              </ul>
            </Panel>
          </div>
        )}
      </QueryView>
      {action && (
        <ReasonDialog
          title={`${label(action.kind)} approval: ${action.approval.name}?`}
          action={label(action.kind)}
          danger={action.kind === "revoke" || action.kind === "reject"}
          onClose={() => {
            setAction(null);
            setPassword("");
          }}
          onSubmit={async (reason) => {
            if (action.kind !== "revoke") {
              await post("/auth/reauthenticate", { password });
              await post(`${base}/approvals/${action.approval.id}/decide`, {
                decision: action.kind === "approve" ? "approved" : "rejected",
                reason,
              });
            } else {
              await post(`${base}/approvals/${action.approval.id}/revoke`, { reason });
            }
            setPassword("");
            await refresh();
          }}
        >
          {action.kind !== "revoke" && (
            <Field label="Confirm your password">
              {(props) => <input {...props} type="password" required autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />}
            </Field>
          )}
          <p className="small muted">
            {action.kind === "revoke"
              ? "Revoking immediately engages the kill switch and revokes every linked scope."
              : "Requester and second approver must be two distinct people. Every decision is audit logged."}
          </p>
        </ReasonDialog>
      )}
    </div>
  );
}
