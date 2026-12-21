import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { ErrorNotice, Field } from "../components/ui";
import { post, type Session, setCsrf } from "../lib/api";

const CAPABILITIES: { title: string; body: string; tag: string }[] = [
  {
    tag: "Discovery",
    title: "Asset, API & Shadow Inventory",
    body: "Correlates Certificate Transparency logs, passive DNS, ASN exports, TLS metadata, OpenAPI specs, JavaScript routes, and redacted static APK reports into one canonical inventory.",
  },
  {
    tag: "Precision",
    title: "CVE & Backport Verification",
    body: "Matches observations against local NVD, OSV, KEV, and EPSS records alongside Debian, Ubuntu, and Red Hat backport trackers. A banner match alone never confirms a vulnerability.",
  },
  {
    tag: "Multi-Agent",
    title: "12 Bounded Specialist Agents",
    body: "Planner coordinates Scout, Attributor, Fingerprinter, API/Mobile, CVE Judge, Skeptic, Supply-Chain Tracer, Validator, Path Analyst, Remediation Advisor, and Reporter through typed tools.",
  },
  {
    tag: "Graph",
    title: "ChokePoint & What-If Simulation",
    body: "Deterministic NetworkX min-cut, betweenness centrality, and greedy fix-order analysis model patch, isolate, and control changes — keeping simulated paths distinct from exploit evidence.",
  },
  {
    tag: "Control",
    title: "ScopeGuard & P3-J Two-Person Gate",
    body: "Enforces domain/IP allowlists, DNS rebinding pinning, request budgets, testing windows, signed two-person approvals, expiry, emergency stop, and immutable audit logs outside the LLM.",
  },
  {
    tag: "Privacy",
    title: "Private-by-Default Model Boundary",
    body: "BANK_PRIVATE mode enforces local loopback Ollama with zero external AI calls and fail-closed startup. Hosted LAB_DEMO inference is restricted strictly to synthetic and lab records.",
  },
];

const MODES: { code: string; tone: "lab" | "passive" | "auth"; title: string; body: string; rule: string }[] = [
  {
    code: "LOCAL_LAB",
    tone: "lab",
    title: "Owned, isolated lab testing",
    body: "Full discovery and predefined non-destructive validation scenarios against team-owned Docker containers and loopback test targets.",
    rule: "No route to external bank networks",
  },
  {
    code: "PASSIVE_INTELLIGENCE",
    tone: "passive",
    title: "Zero-touch public correlation",
    body: "Imports public CT records, DNS, ASN, registry metadata, and seed datasets without probing target infrastructure.",
    rule: "Always marked NOT LIVE VERIFIED",
  },
  {
    code: "AUTHORISED_ASSESSMENT",
    tone: "auth",
    title: "Two-person gated assessment",
    body: "Low-impact external discovery and read-only checks unlocked only by a valid, unexpired, SHA-256-sealed P3-J approval record.",
    rule: "Disabled by default in hosted demos",
  },
];

const PIPELINE: [string, string][] = [
  ["01", "Planner"],
  ["02", "Scout"],
  ["03", "Fingerprinter"],
  ["04", "CVE Judge"],
  ["05", "Skeptic"],
  ["06", "Validator"],
  ["07", "Path Analyst"],
  ["08", "Reporter"],
];

const VERIFICATION_STATES: [string, string, string][] = [
  ["passive", "Passive observation", "Public or imported record — never assumed live verified."],
  ["inferred", "Inferred relationship", "Derived from naming, DNS, or script references."],
  ["lab", "Lab validation", "Confirmed by safe scenario only inside the isolated lab."],
  ["auth", "Authorised safe check", "Checked solely inside a named P3-J approval scope."],
  ["sim", "Simulated attack path", "Modelled graph dependency — never evidence of compromise."],
];

const BrandMark = ({ size = 20 }: { size?: number }) => (
  <span className="brand-mark" aria-hidden="true">
    <svg width={size} height={size} viewBox="0 0 20 20">
      <path d="M3 3v14M17 3v14M3 10h14M6.5 10V6.5M10 10V5M13.5 10V6.5" fill="none" stroke="#ffffff" strokeWidth="2" strokeLinecap="round" />
    </svg>
  </span>
);

export function SignIn() {
  const client = useQueryClient();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const login = useMutation({
    mutationFn: () => post<Session>("/auth/login", { username, password }),
    onSuccess: (session) => {
      setCsrf(session.csrf_token);
      client.setQueryData(["session"], session);
    },
    onError: () => setPassword(""),
  });
  useEffect(() => {
    document.title = "KavachSetu · Defensive Banking EASM Platform";
  }, []);

  return (
    <div className="landing">
      <header className="landing-nav">
        <div className="landing-container landing-nav-inner">
          <a href="#top" className="landing-brand">
            <BrandMark size={16} />
            <span>KavachSetu</span>
          </a>
          <nav aria-label="Landing sections" className="landing-links">
            <a href="#capabilities">Capabilities</a>
            <a href="#modes">Operating modes</a>
            <a href="#architecture">Architecture</a>
            <a href="#sign-in" className="btn btn-primary landing-nav-cta">
              Open console
            </a>
          </nav>
        </div>
      </header>

      <main id="top">
        <section className="landing-hero" aria-labelledby="hero-title">
          <div className="landing-container landing-hero-grid">
            <div className="landing-hero-copy">
              <p className="landing-eyebrow">
                <span className="landing-dot" aria-hidden="true" />
                Defensive EASM &amp; Third-Party Risk · Banking Security Operations
              </p>
              <h1 id="hero-title">Map, verify, and defend your external attack surface — with proof.</h1>
              <p className="landing-lead">
                KavachSetu pairs deterministic, ScopeGuard-enforced discovery with a bounded multi-agent analysis pipeline.
                Every asset, CVE assessment, dependency edge, and ChokePoint recommendation traces back to timestamped evidence.
              </p>
              <div className="landing-actions">
                <a href="#architecture" className="btn">
                  Inspect architecture
                </a>
                <a href="#capabilities" className="btn btn-quiet">
                  Explore capabilities
                </a>
              </div>
              <dl className="landing-proof-strip" aria-label="Platform design guarantees">
                <div>
                  <dt>12 specialists</dt>
                  <dd>Typed, allowlisted tool contracts</dd>
                </div>
                <div>
                  <dt>0 shell tools</dt>
                  <dd>ScopeGuard sits outside the LLM</dd>
                </div>
                <div>
                  <dt>3 strict modes</dt>
                  <dd>Passive, lab, or P3-J approved</dd>
                </div>
              </dl>
            </div>

            <div className="landing-auth-wrap" id="sign-in">
              <form
                className="landing-auth-card"
                onSubmit={(event) => {
                  event.preventDefault();
                  login.mutate();
                }}
              >
                <div className="stack-s">
                  <div className="login-brand">
                    <BrandMark size={18} />
                    <div>
                      <h2 className="landing-auth-title">Console sign-in</h2>
                      <p className="small muted">Authenticated workspace access</p>
                    </div>
                  </div>
                </div>
                <Field label="Username">
                  {(props) => (
                    <input
                      {...props}
                      autoComplete="username"
                      required
                      autoFocus
                      placeholder="viewer or admin"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                  )}
                </Field>
                <Field label="Password">
                  {(props) => (
                    <input
                      {...props}
                      type="password"
                      autoComplete="current-password"
                      required
                      placeholder="Enter workspace password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                  )}
                </Field>
                {login.error && <ErrorNotice error={login.error} />}
                <button type="submit" className="btn btn-primary landing-submit" disabled={login.isPending}>
                  {login.isPending ? "Signing in…" : "Sign in"}
                </button>
                <p className="landing-auth-note">
                  Reviewers &amp; judges: use the read-only <span className="mono">viewer</span> account provided in your submission package.
                </p>
              </form>
            </div>
          </div>
        </section>

        <section className="landing-section" id="capabilities" aria-labelledby="capabilities-title">
          <div className="landing-container stack">
            <div className="landing-section-head">
              <p className="landing-kicker">Core platform</p>
              <h2 id="capabilities-title">Built for defensible banking security decisions</h2>
              <p className="muted">
                Every score, applicability verdict, and exposure path is computed by deterministic Python code — language models only
                plan bounded tool calls and explain verified evidence.
              </p>
            </div>
            <div className="landing-grid-3">
              {CAPABILITIES.map((item) => (
                <article key={item.title} className="landing-card">
                  <span className="tag">{item.tag}</span>
                  <h3>{item.title}</h3>
                  <p className="small muted">{item.body}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="landing-section" id="modes" aria-labelledby="modes-title">
          <div className="landing-container stack">
            <div className="landing-section-head">
              <p className="landing-kicker">Authorisation boundary</p>
              <h2 id="modes-title">Three isolated operating modes, enforced in code</h2>
              <p className="muted">
                No agent or seed list can escalate scope. Public bank references stay strictly passive until a signed, two-person
                P3-J approval record is valid and active.
              </p>
            </div>
            <div className="landing-grid-3">
              {MODES.map((m) => (
                <article key={m.code} className="landing-card landing-mode-card" data-tone={m.tone}>
                  <span className="landing-mode-code mono">{m.code}</span>
                  <h3>{m.title}</h3>
                  <p className="small muted">{m.body}</p>
                  <p className="landing-mode-rule small">{m.rule}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="landing-section" id="architecture" aria-labelledby="arch-title">
          <div className="landing-container stack">
            <div className="landing-section-head">
              <p className="landing-kicker">Multi-agent flow</p>
              <h2 id="arch-title">Evidence-first investigation pipeline</h2>
              <p className="muted">
                Untrusted web content is redacted and framed inside inert data delimiters. Prompt-injection attempts are flagged by
                Skeptic and can never widen ScopeGuard permissions.
              </p>
            </div>

            <div className="landing-pipeline-panel">
              <ol className="landing-pipeline" aria-label="Agent execution sequence">
                {PIPELINE.map(([num, name]) => (
                  <li key={name} className="landing-step">
                    <span className="mono">{num}</span>
                    <strong>{name}</strong>
                  </li>
                ))}
              </ol>
              <div className="landing-guard-bar">
                <strong>ScopeGuard &amp; Evidence Store</strong>
                <span className="small">
                  Allowlists · DNS/IP pinning · Per-agent tool permissions · Rate &amp; step budgets · Append-only audit trail · Global emergency stop
                </span>
              </div>
            </div>

            <div className="landing-states-grid" aria-label="Verification status distinctions">
              {VERIFICATION_STATES.map(([kind, title, desc]) => (
                <div key={title} className="landing-state" data-kind={kind}>
                  <strong>{title}</strong>
                  <span className="small muted">{desc}</span>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      <footer className="landing-footer">
        <div className="landing-container landing-footer-inner">
          <div className="row">
            <BrandMark size={14} />
            <strong>KavachSetu</strong>
            <span className="small muted">· AUreka UC4 Defensive EASM Reference Platform</span>
          </div>
          <p className="small muted">
            Synthetic demo workspace contains no real customer or bank data. External active scanning is disabled unless explicitly authorised under P3-J two-person approval.
          </p>
        </div>
      </footer>
    </div>
  );
}
