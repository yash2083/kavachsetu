import { useMutation } from "@tanstack/react-query";
import { type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { ApiError } from "../lib/api";
import { formatAge, formatDate, label } from "../lib/format";

/* --- status: shape + text, so colour is never the only signal ------------------------------ */

type Tone = "good" | "info" | "warning" | "serious" | "critical" | "neutral";
const SHAPES: Record<Tone, ReactNode> = {
  good: <path d="M1.5 5.5 4 8l5-6" fill="none" stroke="var(--good)" strokeWidth="2" />,
  info: <circle cx="5" cy="5" r="3.5" fill="none" stroke="var(--accent)" strokeWidth="2" />,
  warning: <path d="M5 .8 9.6 9.2H.4z" fill="var(--warning)" />,
  serious: <path d="M5 0l5 5-5 5-5-5z" fill="var(--serious)" />,
  critical: <path d="M.8.8h8.4v8.4H.8z" fill="var(--critical)" />,
  neutral: <path d="M1 5h8" stroke="var(--muted)" strokeWidth="2" />,
};
const TONES: Record<string, Tone> = {
  good: "good",
  // job states
  queued: "info", running: "info", paused: "warning", completed: "good", stopped: "serious", failed: "critical",
  interrupted: "serious", cancelled: "neutral",
  // service states
  healthy: "good", unavailable: "critical", disabled: "neutral", idle: "neutral", warning: "warning",
  ok: "good", stale: "warning", never_imported: "neutral",
  // applicability
  applicable_evidence_supported: "critical", likely_applicable: "serious", needs_verification: "warning",
  not_applicable: "good", rejected_false_positive: "neutral",
  // evidence basis
  observed: "good", documented: "info", inferred: "warning",
  // ownership
  attributed: "good", candidate: "warning", disputed: "serious", third_party_candidate: "warning",
  rejected: "neutral", out_of_scope: "neutral",
  // lifecycle and changes
  newly_discovered: "info", active: "good", changed: "warning", not_seen_in_latest_scan: "warning",
  retired_candidate: "neutral", added: "info", modified: "warning", not_seen: "neutral",
  // confidence
  High: "good", Medium: "info", Low: "warning", Unverified: "neutral",
  // audit
  success: "good", denied: "serious", failure: "critical",
  // agents
  waiting_approval: "warning", blocked: "serious", allow: "good", deny: "serious",
  ACCEPT: "good", DOWNGRADE: "warning", REJECT: "neutral", NEEDS_MORE_EVIDENCE: "warning",
  CONFIRMED_BY_SAFE_CHECK: "good", NOT_CONFIRMED: "neutral", INCONCLUSIVE: "warning", BLOCKED_BY_POLICY: "serious",
}; // prettier-ignore

export function Shape({ tone }: { tone: Tone }) {
  return (
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
      {SHAPES[tone]}
    </svg>
  );
}

export function Status({ value, text }: { value: string; text?: string }) {
  return (
    <span className="status">
      <Shape tone={TONES[value] ?? "neutral"} />
      {text ?? label(value)}
    </span>
  );
}

const SEVERITY: Record<string, Tone> = { Critical: "critical", High: "serious", Medium: "warning", Low: "info", Informational: "neutral" };
export const Severity = ({ value }: { value: string }) => (
  <span className="status">
    <Shape tone={SEVERITY[value] ?? "neutral"} />
    {value}
  </span>
);

export const Tag = ({ children }: { children: ReactNode }) => <span className="tag">{children}</span>;

export function Time({ value, age = false }: { value: string | null; age?: boolean }) {
  if (!value) return <span className="muted">{age ? "Never" : "Not recorded"}</span>;
  return (
    <time dateTime={value} title={formatDate(value)} className="nowrap">
      {age ? formatAge(value) : formatDate(value)}
    </time>
  );
}

/* --- messages and query states ------------------------------------------------------------- */

export function Notice({ tone = "info", children, role }: { tone?: Tone; children: ReactNode; role?: "alert" | "status" }) {
  return (
    <div className="notice" role={role}>
      <Shape tone={tone} />
      <div>{children}</div>
    </div>
  );
}

export function ErrorNotice({ error, retry }: { error: Error; retry?: () => void }) {
  const denied = error instanceof ApiError && error.status === 403;
  return (
    <Notice tone={denied ? "warning" : "critical"} role="alert">
      <p>{error.message}</p>
      {error instanceof ApiError && error.correlationId && (
        <p className="small muted">
          Correlation ID <span className="mono">{error.correlationId}</span>
        </p>
      )}
      {retry && !denied && (
        <button type="button" className="btn" style={{ marginTop: 8 }} onClick={retry}>
          Try again
        </button>
      )}
    </Notice>
  );
}

export function Loading({ rows = 6, what = "records" }: { rows?: number; what?: string }) {
  return (
    <div className="stack" role="status" style={{ padding: 16 }}>
      <span className="visually-hidden">Loading {what}</span>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton" style={{ width: `${90 - ((i * 17) % 40)}%` }} />
      ))}
    </div>
  );
}

export function QueryView<T>({
  query,
  children,
  what,
}: {
  query: { data: T | undefined; error: Error | null; isPending: boolean; refetch: () => unknown };
  children: (data: T) => ReactNode;
  what?: string;
}) {
  if (query.data !== undefined)
    return (
      <>
        {query.error && (
          <Notice tone="warning" role="status">
            Showing the last loaded data. Refresh failed: {query.error.message}
          </Notice>
        )}
        {children(query.data)}
      </>
    );
  if (query.error) return <ErrorNotice error={query.error} retry={() => void query.refetch()} />;
  return <Loading what={what} />;
}

export function Panel({ title, actions, children, flush }: { title: string; actions?: ReactNode; children: ReactNode; flush?: boolean }) {
  const id = useId();
  return (
    <section className="panel" aria-labelledby={id}>
      <header>
        <h2 id={id}>{title}</h2>
        {actions}
      </header>
      {flush ? children : <div className="body">{children}</div>}
    </section>
  );
}

export function PageHeader({ title, children, actions, crumbs }: { title: string; children?: ReactNode; actions?: ReactNode; crumbs?: [string, string][] }) {
  useEffect(() => {
    document.title = `${title} · KavachSetu`;
  }, [title]);
  return (
    <div className="stack-s">
      {crumbs && (
        <nav aria-label="Breadcrumb" className="small row">
          {crumbs.map(([name, to]) => (
            <span key={to} className="row">
              <Link to={to}>{name}</Link>
              <span className="muted" aria-hidden="true">
                /
              </span>
            </span>
          ))}
        </nav>
      )}
      <div className="spread">
        <div className="stack-s" style={{ flex: "1 1 320px" }}>
          <h1 className="wrap">{title}</h1>
          {children && <div className="prose" style={{ color: "var(--text-2)", maxWidth: "80ch" }}>{children}</div>}
        </div>
        {actions && <div className="row">{actions}</div>}
      </div>
    </div>
  );
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="facts">
      {items.map(([term, value]) => (
        <div key={term}>
          <dt>{term}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/* --- forms and dialogs --------------------------------------------------------------------- */

export function Field({ label: text, hint, children }: { label: string; hint?: string; children: (props: { id: string; "aria-describedby"?: string }) => ReactNode }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{text}</label>
      {children({ id, "aria-describedby": hint ? `${id}-hint` : undefined })}
      {hint && (
        <span className="hint" id={`${id}-hint`}>
          {hint}
        </span>
      )}
    </div>
  );
}

/** Native modal dialog: the browser provides the focus trap, inert background and focus return. */
export function Dialog({ title, onClose, children, drawer, dirty }: { title: string; onClose: () => void; children: ReactNode; drawer?: boolean; dirty?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  // Layout effect: close() must run before React removes the element, or the browser cannot return focus.
  useLayoutEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);
  const close = () => {
    if (dirty && !window.confirm("Discard what you entered?")) return;
    onClose();
  };
  return (
    <dialog
      ref={ref}
      className={drawer ? "drawer" : undefined}
      aria-labelledby={id}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
    >
      <header>
        <h2 id={id} className="wrap">
          {title}
        </h2>
        <button type="button" className="btn btn-quiet" onClick={close}>
          Close
        </button>
      </header>
      {children}
    </dialog>
  );
}

/** Confirmation that needs a reason. It stays open until the server has accepted the change. */
export function ReasonDialog({
  title,
  children,
  action,
  danger,
  onSubmit,
  onClose,
}: {
  title: string;
  children?: ReactNode;
  action: string;
  danger?: boolean;
  onSubmit: (reason: string) => Promise<unknown>;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const mutation = useMutation({ mutationFn: () => onSubmit(reason), onSuccess: onClose });
  return (
    <Dialog title={title} onClose={onClose} dirty={reason.length > 0}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!mutation.isPending) mutation.mutate();
        }}
      >
        <div className="body stack">
          {children}
          <Field label="Reason" hint="Recorded in the audit trail with your name.">
            {(props) => (
              <textarea {...props} required minLength={3} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
            )}
          </Field>
          {mutation.error && <ErrorNotice error={mutation.error} />}
        </div>
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className={`btn ${danger ? "btn-danger" : "btn-primary"}`} disabled={mutation.isPending}>
            {mutation.isPending ? "Saving…" : action}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}

/** Opens the evidence drawer in the shell; the record is part of the URL, so it can be linked. */
export function EvidenceLink({ id, text = "View evidence" }: { id: string; text?: string }) {
  const [params] = useSearchParams();
  const next = new URLSearchParams(params);
  next.set("evidence", id);
  return (
    <Link to={`?${next}`} preventScrollReset className="nowrap">
      {text}
    </Link>
  );
}
