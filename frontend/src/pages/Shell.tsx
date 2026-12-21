import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate, useSearchParams } from "react-router";
import { Dialog, Facts, Notice, QueryView, ReasonDialog, Shape, Status, Time } from "../components/ui";
import { type EvidenceDetail, get, type Health, post, type SearchResult } from "../lib/api";
import { formatAge, label } from "../lib/format";
import { useWorkspace } from "../lib/session";

const NAVIGATION: { section: string; items: [string, string, string?][] }[] = [
  { section: "Monitor", items: [["/", "Overview"], ["/findings", "Findings"], ["/monitoring", "Monitoring"], ["/jobs", "Discovery jobs"], ["/agents", "Agent activity"]] },
  {
    section: "Inventory",
    items: [
      ["/assets", "Assets"],
      ["/domains", "Domains & certificates"],
      ["/web-apps", "Web applications"],
      ["/infrastructure", "Cloud & infrastructure"],
      ["/endpoints", "Endpoints and APIs"],
      ["/technologies", "Technologies"],
      ["/services", "Business services"],
      ["/evidence", "Evidence"],
    ],
  },
  {
    section: "Intelligence",
    items: [["/third-parties", "Third parties"], ["/threats", "Threat intelligence"], ["/graph", "Attack surface graph"], ["/choke-points", "ChokePoint analysis"], ["/remediations", "Remediation"], ["/reports", "Reports", "data.export"]],
  },
  {
    section: "Control",
    items: [["/import", "Import", "data.import"], ["/feeds", "Intelligence sources"], ["/scopes", "Scope and controls"], ["/approvals", "Approvals (P3-J)"], ["/audit", "Audit trail", "audit.read"], ["/health", "System health"]],
  },
]; // prettier-ignore

const MODES: Record<string, [string, string]> = {
  LOCAL_LAB: ["LOCAL LAB", "Full active discovery against owned, isolated lab infrastructure. Not bank data."],
  SYNTHETIC: ["SIMULATED DATA", "An invented bank for demonstrations. No host, vendor or indicator here is real."],
  PUBLIC_SEED: ["PASSIVE INTELLIGENCE · NOT LIVE VERIFIED", "Public records, CT logs, DNS and ASN exports. Active scanning is disabled and targets are never contacted."],
  AUTHORISED_ASSESSMENT: ["AUTHORISED ASSESSMENT (P3-J GATED)", "External assessment allowed only with a valid two-person signed approval, expiry, kill switch and server opt-in."],
};

export function Shell() {
  const { org, organisations, selectOrg, session, can } = useWorkspace();
  const client = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  const [stopping, setStopping] = useState(false);
  const main = useRef<HTMLElement>(null);
  const health = useQuery({ queryKey: ["health"], queryFn: () => get<Health>("/system-health"), refetchInterval: 10_000 });
  const signOut = useMutation({
    mutationFn: () => post("/auth/logout"),
    onSuccess: () => {
      client.clear();
      client.setQueryData(["session"], null);
      navigate("/");
    },
  });

  useEffect(() => {
    setMenuOpen(false);
    main.current?.scrollTo(0, 0);
  }, [location.pathname]);
  useEffect(() => {
    if (!menuOpen) return;
    const close = (event: KeyboardEvent) => event.key === "Escape" && setMenuOpen(false);
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, [menuOpen]);

  const [mode, meaning] = MODES[org.data_mode] ?? [label(org.data_mode).toUpperCase(), "Unrecognised operating mode."];
  const stopped = health.data?.emergency_stop ?? false;
  const worker = health.data?.services.find((s) => s.name === "Scan worker");

  return (
    <div className="shell">
      <a href="#main" className="skip">
        Skip to content
      </a>
      <header className="header">
        <div className="header-bar">
          <button type="button" className="btn menu-button" aria-expanded={menuOpen} aria-controls="navigation" onClick={() => setMenuOpen(!menuOpen)}>
            Menu
          </button>
          <select
            aria-label="Workspace"
            value={org.id}
            onChange={(event) => {
              selectOrg(event.target.value);
              navigate("/");
            }}
          >
            {organisations.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
          <div className="grow" />
          <Search />
          <span className="header-user nowrap" title={`Signed in as ${label(session.role)}`}>
            {session.username}
          </span>
          <button type="button" className="btn" disabled={signOut.isPending} onClick={() => signOut.mutate()}>
            Sign out
          </button>
        </div>
        {stopped ? (
          <div className="mode mode-stop" role="alert">
            <strong>EMERGENCY STOP ENGAGED</strong>
            <span>No scan can start or continue in any workspace.</span>
            {can("emergency.release") && (
              <button type="button" className="btn" onClick={() => setStopping(true)}>
                Release
              </button>
            )}
          </div>
        ) : null}
        <div className="mode" data-mode={org.data_mode}>
          <strong>{mode}</strong>
          <span>{meaning}</span>
          <span className="status">
            <Shape tone={!worker ? "neutral" : worker.state === "healthy" ? "good" : "critical"} />
            {worker ? `Scan worker ${label(worker.state).toLowerCase()}` : "Checking scan worker"}
          </span>
          {can("emergency.stop") && !stopped && (
            <button type="button" className="btn btn-quiet" style={{ minHeight: 24, padding: "0 6px" }} onClick={() => setStopping(true)}>
              Emergency stop
            </button>
          )}
        </div>
      </header>

      {menuOpen && <button type="button" className="nav-backdrop" aria-label="Close menu" onClick={() => setMenuOpen(false)} />}
      <nav className="nav" id="navigation" aria-label="Main" data-open={menuOpen}>
        <Link to="/" className="brand">
          <span className="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 20 20">
              <path d="M3 3v14M17 3v14M3 10h14M6.5 10V6.5M10 10V5M13.5 10V6.5" fill="none" stroke="#ffffff" strokeWidth="2" strokeLinecap="round" />
            </svg>
          </span>
          KavachSetu
        </Link>
        {NAVIGATION.map(({ section, items }) => (
          <div key={section}>
            <h2>{section}</h2>
            <ul>
              {items
                .filter(([, , permission]) => !permission || can(permission))
                .map(([to, name]) => (
                  <li key={to}>
                    <NavLink to={to} end={to === "/"}>
                      {name}
                    </NavLink>
                  </li>
                ))}
            </ul>
          </div>
        ))}
        <footer>
          {health.data ? `${health.data.environment} · v${health.data.version}` : "Version unavailable"}
        </footer>
      </nav>

      <main className="main" id="main" tabIndex={0} ref={main}>
        {/* Remount per workspace so no page state crosses between data sets. */}
        <Outlet key={org.id} />
      </main>
      <EvidenceDrawer />
      {stopping && (
        <ReasonDialog
          title={stopped ? "Release the emergency stop?" : "Engage the emergency stop?"}
          action={stopped ? "Release stop" : "Stop everything"}
          danger={!stopped}
          onClose={() => setStopping(false)}
          onSubmit={async (reason) => {
            await post("/controls/emergency-stop", { enabled: !stopped, reason });
            await client.invalidateQueries();
          }}
        >
          <p>
            {stopped
              ? "New scans will be allowed again for scopes that are still approved. Stopped jobs do not restart."
              : "Queued jobs are stopped now. A running job stops before its next request. This affects every workspace."}
          </p>
        </ReasonDialog>
      )}
    </div>
  );
}

function Search() {
  const { base } = useWorkspace();
  const location = useLocation();
  const id = useId();
  const box = useRef<HTMLDivElement>(null);
  const [text, setText] = useState("");
  const [term, setTerm] = useState("");
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setTerm(text.trim()), 250);
    return () => clearTimeout(timer);
  }, [text]);
  useEffect(() => setOpen(false), [location]);
  const results = useQuery({
    queryKey: [base, "search", term],
    queryFn: ({ signal }) => get<SearchResult>(`${base}/search?q=${encodeURIComponent(term)}`, signal),
    enabled: term.length >= 2,
  });
  const data = results.data;
  const nothing = data && !data.assets.length && !data.endpoints.length && !data.technologies.length && !(data.evidence?.length ?? 0);
  return (
    <div
      className="search"
      role="search"
      ref={box}
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          setOpen(false);
          box.current?.querySelector("input")?.focus();
        }
      }}
      onBlur={(event) => {
        if (!box.current?.contains(event.relatedTarget)) setOpen(false);
      }}
    >
      <label htmlFor={id} className="visually-hidden">
        Search stored records in this workspace
      </label>
      <input
        id={id}
        type="search"
        placeholder="Search stored records"
        value={text}
        maxLength={200}
        onFocus={() => setOpen(true)}
        onChange={(event) => {
          setText(event.target.value);
          setOpen(true);
        }}
      />
      {open && term.length >= 2 && (
        <div className="search-results">
          {results.error ? (
            <p role="alert">{results.error.message}</p>
          ) : !data ? (
            <p role="status">Searching…</p>
          ) : nothing ? (
            <p role="status">No stored record matches. Check the spelling.</p>
          ) : (
            <>
              {data.assets.length > 0 && <h3>Assets</h3>}
              {data.assets.map((asset) => (
                <Link key={asset.id} to={`/assets/${asset.id}`}>
                  <span className="mono">{asset.name}</span>
                  <span className="small muted nowrap">
                    {label(asset.type)}, {formatAge(asset.seen)}
                  </span>
                </Link>
              ))}
              {data.endpoints.length > 0 && <h3>Endpoints</h3>}
              {data.endpoints.map((endpoint) => (
                <Link key={endpoint.id} to={`/endpoints?q=${encodeURIComponent(endpoint.path)}`}>
                  <span className="mono">
                    {endpoint.method} {endpoint.path}
                  </span>
                  <span className="small muted nowrap">{label(endpoint.basis)}</span>
                </Link>
              ))}
              {data.technologies.length > 0 && <h3>Technologies</h3>}
              {data.technologies.map((item) => (
                <Link key={item.product} to={`/technologies?q=${encodeURIComponent(item.product)}`}>
                  <span>{item.product}</span>
                  <span className="small muted nowrap">
                    {item.count} {item.count === 1 ? "detection" : "detections"}
                  </span>
                </Link>
              ))}
              {(data.evidence?.length ?? 0) > 0 && <h3>Evidence</h3>}
              {data.evidence?.map((item) => (
                <Link key={item.id} to={`?evidence=${encodeURIComponent(item.id)}`}>
                  <span className="mono">{item.source_name}</span>
                  <span className="small muted nowrap">{label(item.type)}</span>
                </Link>
              ))}
            </>
          )}
        </div>
      )}
    </div>
  );
}

function EvidenceDrawer() {
  const { base, can } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const id = params.get("evidence");
  const allowed = can("evidence.read");
  const evidence = useQuery({
    queryKey: [base, "evidence", id],
    queryFn: ({ signal }) => get<EvidenceDetail>(`${base}/evidence/${encodeURIComponent(id ?? "")}`, signal),
    enabled: Boolean(id) && allowed,
    // Each view is audited, so do not refetch in the background.
    staleTime: Infinity,
  });
  if (!id) return null;
  const close = () =>
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        next.delete("evidence");
        return next;
      },
      { preventScrollReset: true },
    );
  return (
    <Dialog key={id} drawer title="Evidence record" onClose={close}>
      <div className="body stack">
        {!allowed ? (
          <Notice tone="warning">Your role can see that evidence exists but cannot open its content. Ask a platform administrator for access.</Notice>
        ) : (
          <QueryView query={evidence} what="evidence">
            {(item) => (
              <>
                <Facts
                  items={[
                    ["Type", label(item.evidence_type)],
                    ["Data label", label(item.source_class)],
                    ["Collected", <Time value={item.collected_at} />],
                    ["Source", item.source_name],
                    ["Collector", item.collector],
                    ["Integrity", <Status value={item.expired_at ? "not_seen" : item.hash_verified ? "good" : "failed"} text={item.expired_at ? "Content removed by the retention rule" : item.hash_verified ? "Hash matches" : "Hash does not match: content was altered"} />],
                  ]}
                />
                <div>
                  <h3>Source reference</h3>
                  <p className="mono">{item.source_reference}</p>
                </div>
                <div className="stack-s">
                  <h3>Stored content</h3>
                  <p className="small muted">
                    Shown as plain text. {item.redactions === 0 ? "No values needed redaction." : `${item.redactions} sensitive ${item.redactions === 1 ? "value was" : "values were"} redacted before storage.`}
                    {item.truncated && " The end was cut at the storage limit."}
                  </p>
                  <pre className="evidence" tabIndex={0}>
                    {item.content}
                  </pre>
                </div>
                <div>
                  <h3>SHA-256 of stored content</h3>
                  <p className="mono">{item.content_hash}</p>
                </div>
                {item.scan_job_id && <Link to={`/jobs/${item.scan_job_id}`}>Open the job that collected this</Link>}
              </>
            )}
          </QueryView>
        )}
      </div>
    </Dialog>
  );
}
