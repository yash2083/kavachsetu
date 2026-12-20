import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { type Column, DataTable, ListPage } from "../components/ListPage";
import { Dialog, ErrorNotice, EvidenceLink, Facts, Field, Notice, PageHeader, Panel, QueryView, Severity, Status, Tag, Time } from "../components/ui";
import { type Asset, type AssetDetail, type Endpoint, get, type Page, post, type Technology } from "../lib/api";
import { asText, label } from "../lib/format";
import type { Finding } from "../lib/intel";
import { useWorkspace } from "../lib/session";
import { AUTHENTICATION_NOTE, endpointColumns, technologyColumns } from "./Inventory";

const ENVIRONMENTS = ["Production", "UAT", "QA", "Development", "Testing", "Sandbox", "Unknown"];
const OWNERSHIP = ["candidate", "attributed", "disputed", "rejected", "out_of_scope", "third_party_candidate"];
const CRITICALITY = ["Not set", "Low", "Medium", "High", "Critical"];

const ALL_ASSET_TYPES = ["web_application", "ip_address", "external_host", "domain", "subdomain", "certificate", "mobile_application", "third_party"];

export function AssetsPage({
  title = "Assets",
  intro,
  fixedType,
  typeOptions = ALL_ASSET_TYPES,
}: {
  title?: string;
  intro?: string;
  fixedType?: string;
  typeOptions?: string[];
} = {}) {
  const { org } = useWorkspace();
  return (
    <ListPage<Asset>
      title={title}
      intro={
        intro ??
        (org.data_mode === "PUBLIC_SEED"
          ? "Passive intelligence from public records, CT logs and DNS exports. Assets remain explicitly not live verified and are never contacted."
          : org.data_mode === "AUTHORISED_ASSESSMENT"
            ? "Assets from P3-J approved assessment scopes. External hosts found in references are never contacted."
            : "Assets discovered from controlled lab infrastructure you own. External hosts are references found in pages and are never contacted.")
      }
      resource="assets"
      fixedParams={fixedType ? { asset_type: fixedType } : undefined}
      searchLabel="Search name or asset ID"
      defaultSort="-last_seen_at"
      exportable
      columns={[
        {
          key: "name",
          title: "Asset",
          sort: "display_name",
          render: (a) => (
            <>
              <Link to={`/assets/${a.id}`} className="mono">
                {a.display_name}
              </Link>
              {a.display_name !== a.canonical_identifier && <div className="small muted mono">{a.canonical_identifier}</div>}
            </>
          ),
        },
        { key: "type", title: "Type", sort: "asset_type", render: (a) => label(a.asset_type) },
        { key: "ownership", title: "Ownership", sort: "ownership_status", render: (a) => <><Status value={a.ownership_status} /><div className="small muted">{a.ownership_confidence} confidence</div></> },
        { key: "environment", title: "Environment", sort: "environment", render: (a) => <>{a.environment}{a.environment_basis !== "unknown" && <div className="small muted">{a.environment_basis === "analyst" ? "Set by analyst" : "Inferred"}</div>}</> },
        { key: "tech", title: "Technologies", render: (a) => a.technology_summary.join(", ") || <span className="muted">None detected</span> },
        { key: "endpoints", title: "Endpoints", numeric: true, render: (a) => a.endpoint_count },
        { key: "criticality", title: "Criticality", sort: "criticality", render: (a) => a.criticality },
        { key: "lifecycle", title: "State", sort: "lifecycle_status", render: (a) => <Status value={a.lifecycle_status} /> },
        { key: "seen", title: org.data_mode === "PUBLIC_SEED" ? "Collected" : "Last seen", sort: "last_seen_at", render: (a) => <><Time value={a.last_seen_at} age />{!a.live_verified && <div className="small muted">Not contacted</div>}</> },
      ]}
      filters={[
        ...(typeOptions.length > 1 ? [{ name: "asset_type", title: "Type", options: typeOptions }] : []),
        { name: "ownership_status", title: "Ownership", options: OWNERSHIP },
        { name: "environment", title: "Environment", options: ENVIRONMENTS },
        { name: "lifecycle_status", title: "State", options: ["newly_discovered", "active", "changed", "not_seen_in_latest_scan", "retired_candidate"] },
        { name: "freshness", title: "Coverage", options: ["fresh", "stale", "not_assessed"] },
      ]}
      empty={
        org.data_mode === "PUBLIC_SEED" ? (
          <>
            No public records have been imported. <Link to="/import">Import a seed file</Link>
          </>
        ) : (
          <>
            No assets have been discovered. <Link to="/scopes">Start a lab scan</Link>
          </>
        )
      }
    />
  );
}

const TABS = [["", "Overview"], ["endpoints", "Endpoints"], ["technologies", "Technologies"], ["findings", "Findings"], ["relationships", "Relationships"], ["history", "Observations"], ["notes", "Notes"]]; // prettier-ignore

const findingColumns: Column<Finding>[] = [
  { key: "risk", title: "Risk", render: (f) => <Severity value={f.risk_override || f.risk_band} /> },
  { key: "key", title: "Finding", render: (f) => <Link to={`/findings/${f.id}`} className="mono nowrap">{f.key}</Link> },
  { key: "product", title: "Product", render: (f) => `${f.product} ${f.detected_version}`.trim() || "Configuration" },
  { key: "applies", title: "Applies?", render: (f) => <Status value={f.applicability} /> },
  { key: "review", title: "Review", render: (f) => label(f.review_status) },
];

export function AssetPage() {
  const { base, can } = useWorkspace();
  const { id = "" } = useParams();
  const [params] = useSearchParams();
  const [reviewing, setReviewing] = useState(false);
  const tab = TABS.some(([key]) => key === params.get("tab")) ? (params.get("tab") ?? "") : "";
  const asset = useQuery({ queryKey: [base, "asset", id], queryFn: ({ signal }) => get<AssetDetail>(`${base}/assets/${id}`, signal) });
  const data = asset.data;
  const counts: Record<string, number | undefined> = { endpoints: data?.endpoint_count, relationships: data?.relationships.length, history: data?.observations.length, notes: data?.notes.length };
  return (
    <div className="page">
      <PageHeader
        title={data?.display_name ?? "Asset"}
        crumbs={[["Assets", "/assets"]]}
        actions={
          data && can("asset.review") && !data.merged_into_id ? (
            <button type="button" className="btn btn-primary" onClick={() => setReviewing(true)}>
              Review asset
            </button>
          ) : undefined
        }
      >
        {data && (
          <span className="row">
            {label(data.asset_type)} <Tag>{label(data.source_class)}</Tag> {!data.live_verified && <Tag>Not live verified</Tag>}
          </span>
        )}
      </PageHeader>
      <QueryView query={asset} what="the asset">
        {(item) => (
          <>
            {item.merged_into_id && (
              <Notice tone="warning">
                This record was merged as a duplicate. <Link to={`/assets/${item.merged_into_id}`}>Open the canonical asset</Link>
              </Notice>
            )}
            <div className="panel">
              <div className="body">
                <Facts
                  items={[
                    ["Ownership", <><Status value={item.ownership_status} /><div className="small muted">{item.ownership_confidence} confidence</div></>],
                    ["Environment", <>{item.environment}<div className="small muted">{item.environment_basis === "analyst" ? "Set by analyst" : item.environment_basis === "inferred" ? `Inferred, ${item.environment_confidence.toLowerCase()} confidence` : "No usable signal"}</div></>],
                    ["Criticality", item.criticality],
                    ["State", <Status value={item.lifecycle_status} />],
                    ["First seen", <Time value={item.first_seen_at} />],
                    ["Last seen", <Time value={item.last_seen_at} />],
                  ]}
                />
              </div>
            </div>
            <nav className="tabs" aria-label="Asset sections">
              {TABS.map(([key, name]) => (
                <Link key={key} to={key ? `?tab=${key}` : "?"} aria-current={tab === key ? "page" : undefined}>
                  {name}
                  {counts[key!] !== undefined && ` (${counts[key!]})`}
                </Link>
              ))}
            </nav>
            {tab === "" && <AssetOverview asset={item} />}
            {tab === "endpoints" && <Related<Endpoint> resource="endpoints" asset={item} columns={endpointColumns.filter((c) => c.key !== "asset")} sort="path" empty="No endpoints are linked to this asset." note={AUTHENTICATION_NOTE} />}
            {tab === "technologies" && <Related<Technology> resource="technologies" asset={item} columns={technologyColumns.filter((c) => c.key !== "asset")} sort="product" empty="No technologies were detected on this asset." />}
            {tab === "findings" && <Related<Finding> resource="findings" asset={item} columns={findingColumns} sort="-risk_score" empty="No open finding. That means nothing matched the stored evidence, not that the asset is free of flaws." />}
            {tab === "relationships" && <Relationships asset={item} />}
            {tab === "history" && <Observations asset={item} />}
            {tab === "notes" && <Notes asset={item} />}
            {reviewing && <ReviewDialog asset={item} onClose={() => setReviewing(false)} />}
          </>
        )}
      </QueryView>
    </div>
  );
}

function AssetOverview({ asset }: { asset: AssetDetail }) {
  const attributes = Object.entries(asset.attributes);
  return (
    <div className="cols cols-even">
      <Panel title="Latest observed attributes">
        {attributes.length ? <Facts items={attributes.map(([key, value]) => [label(key), asText(value)])} /> : <p className="muted">Only the name of this asset was observed.</p>}
      </Panel>
      <Panel title="Why this environment label">
        {asset.environment_basis === "analyst" && <p>An analyst set this label. The reason is in the audit trail.</p>}
        {asset.environment_signals.length ? (
          <ul className="stack-s">
            {asset.environment_signals.map((signal) => (
              <li key={signal.signal}>
                {signal.signal} suggests {signal.suggests} <span className="muted">({signal.weight} signal)</span>
              </li>
            ))}
          </ul>
        ) : (
          asset.environment_basis !== "analyst" && <p>Nothing in the name, title or page text states an environment, so it stays Unknown.</p>
        )}
        {asset.merged_duplicates.length > 0 && <p className="wrap">Merged duplicates: {asset.merged_duplicates.join(", ")}</p>}
      </Panel>
    </div>
  );
}

function Related<T extends { id: string }>({ resource, asset, columns, sort, empty, note }: { resource: string; asset: Asset; columns: Parameters<typeof DataTable<T>>[0]["columns"]; sort: string; empty: string; note?: string }) {
  const { base } = useWorkspace();
  const list = useQuery({
    queryKey: [base, resource, "asset", asset.id],
    queryFn: ({ signal }) => get<Page<T>>(`${base}/${resource}?asset_id=${asset.id}&sort=${sort}&page_size=50`, signal),
  });
  return (
    <div className="panel">
      <QueryView query={list} what={resource}>
        {(data) =>
          data.total ? (
            <>
              <DataTable caption={`${label(resource)} of this asset`} columns={columns} rows={data.items} />
              <div className="pager">
                <span>
                  Showing {data.items.length} of {data.total}. {note}
                </span>
                <Link to={`/${resource}?asset_id=${asset.id}`}>Open in the full list</Link>
              </div>
            </>
          ) : (
            <p className="empty">{empty}</p>
          )
        }
      </QueryView>
    </div>
  );
}

function Relationships({ asset }: { asset: AssetDetail }) {
  return (
    <div className="panel">
      {asset.relationships.length ? (
        <DataTable
          caption="Relationships of this asset"
          rows={asset.relationships}
          columns={[
            {
              key: "statement",
              title: "Relationship",
              render: (r) => {
                const other = <Link to={`/assets/${r.asset_id}`} className="mono">{r.asset_name}</Link>;
                const verb = label(r.relationship_type).toLowerCase();
                return r.direction === "outgoing" ? <>This asset {verb} {other}</> : <>{other} {verb} this asset</>;
              },
            },
            { key: "type", title: "Other asset", render: (r) => label(r.asset_type) },
            { key: "basis", title: "Basis", render: (r) => <Status value={r.basis} /> },
            { key: "confidence", title: "Confidence", render: (r) => <Status value={r.confidence} /> },
            { key: "seen", title: "Last seen", render: (r) => <Time value={r.last_seen_at} age /> },
            { key: "evidence", title: "Evidence", render: (r) => <EvidenceLink id={r.evidence_id} text="View" /> },
          ]}
        />
      ) : (
        <p className="empty">No relationships are recorded.</p>
      )}
      <div className="pager">A technical reference does not show a contract with, or ownership by, the other party.</div>
    </div>
  );
}

function Observations({ asset }: { asset: AssetDetail }) {
  return (
    <div className="panel">
      <DataTable
        caption="Observations, newest first"
        rows={asset.observations}
        columns={[
          { key: "at", title: "Observed", render: (o) => <Time value={o.observed_at} /> },
          { key: "value", title: "Value", render: (o) => <span className="wrap">{asText(o.observed_value) || "Name only"}</span> },
          { key: "source", title: "Source", render: (o) => <span className="wrap">{o.source_name}</span> },
          { key: "confidence", title: "Confidence", render: (o) => <Status value={o.confidence} /> },
          { key: "job", title: "Job", render: (o) => (o.scan_job_id ? <Link to={`/jobs/${o.scan_job_id}`}>Open</Link> : "None") },
          { key: "evidence", title: "Evidence", render: (o) => <EvidenceLink id={o.evidence_id} text="View" /> },
        ]}
      />
    </div>
  );
}

function Notes({ asset }: { asset: AssetDetail }) {
  const { base, can } = useWorkspace();
  const client = useQueryClient();
  const [body, setBody] = useState("");
  const add = useMutation({
    mutationFn: () => post(`${base}/assets/${asset.id}/notes`, { body }),
    onSuccess: () => {
      setBody("");
      return client.invalidateQueries({ queryKey: [base, "asset", asset.id] });
    },
  });
  return (
    <div className="cols cols-even">
      <Panel title="Analyst notes">
        {asset.notes.length ? (
          <ul className="stack">
            {asset.notes.map((note) => (
              <li key={note.id}>
                <p className="small muted">
                  {note.author}, <Time value={note.created_at} />
                </p>
                <p className="wrap" style={{ whiteSpace: "pre-wrap" }}>{note.body}</p>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">No notes yet. Notes never replace collected evidence.</p>
        )}
      </Panel>
      {can("asset.review") && (
        <Panel title="Add a note">
          <form
            className="stack"
            onSubmit={(event) => {
              event.preventDefault();
              add.mutate();
            }}
          >
            <Field label="Note" hint="Do not paste credentials or customer data. Likely secrets are redacted.">
              {(props) => <textarea {...props} required maxLength={4000} value={body} onChange={(e) => setBody(e.target.value)} />}
            </Field>
            {add.error && <ErrorNotice error={add.error} />}
            <div>
              <button type="submit" className="btn btn-primary" disabled={add.isPending}>
                {add.isPending ? "Saving…" : "Add note"}
              </button>
            </div>
          </form>
        </Panel>
      )}
    </div>
  );
}

function ReviewDialog({ asset, onClose }: { asset: AssetDetail; onClose: () => void }) {
  const { base } = useWorkspace();
  const client = useQueryClient();
  const choices = {
    ownership_status: ["Ownership", OWNERSHIP, asset.ownership_status],
    environment: ["Environment", ENVIRONMENTS, asset.environment],
    criticality: ["Criticality", CRITICALITY, asset.criticality],
    duplicate_of: ["Mark as duplicate", [], ""],
  } as const;
  const [field, setField] = useState<keyof typeof choices>("ownership_status");
  const [value, setValue] = useState<string>(asset.ownership_status);
  const [reason, setReason] = useState("");
  const peers = useQuery({
    queryKey: [base, "peers", asset.asset_type],
    queryFn: () => get<Page<Asset>>(`${base}/assets?asset_type=${asset.asset_type}&sort=display_name&page_size=200`),
    enabled: field === "duplicate_of",
  });
  const save = useMutation({
    mutationFn: () => post(`${base}/assets/${asset.id}/review`, { [field]: value, reason }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: [base] });
      onClose();
    },
  });
  const [, options, current] = choices[field];
  const others = peers.data?.items.filter((peer) => peer.id !== asset.id) ?? [];
  return (
    <Dialog title={`Review ${asset.display_name}`} onClose={onClose} dirty={reason.length > 0}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!save.isPending) save.mutate();
        }}
      >
        <div className="body stack">
          <div className="form-grid">
            <Field label="Change">
              {(props) => (
                <select
                  {...props}
                  value={field}
                  onChange={(event) => {
                    const next = event.target.value as keyof typeof choices;
                    setField(next);
                    setValue(choices[next][2]);
                  }}
                >
                  {Object.entries(choices).map(([key, [name]]) => (
                    <option key={key} value={key}>{name}</option>
                  ))}
                </select>
              )}
            </Field>
            <Field label={field === "duplicate_of" ? "Canonical asset to keep" : "New value"}>
              {(props) => (
                <select {...props} required value={value} onChange={(e) => setValue(e.target.value)}>
                  {field === "duplicate_of" && <option value="">{peers.isPending ? "Loading…" : others.length ? "Choose an asset" : "No other asset of this type"}</option>}
                  {options.map((option) => <option key={option} value={option}>{label(option)}</option>)}
                  {field === "duplicate_of" && others.map((peer) => <option key={peer.id} value={peer.id}>{peer.display_name}</option>)}
                </select>
              )}
            </Field>
          </div>
          {field === "duplicate_of" && <p className="small">Observations move to the canonical asset. This record stays as a redirect, and nothing is deleted.</p>}
          <Field label="Reason" hint="Recorded in the audit trail with your name.">
            {(props) => <textarea {...props} required minLength={3} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />}
          </Field>
          {save.error && <ErrorNotice error={save.error} />}
        </div>
        <footer>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={save.isPending || !value || value === current}>
            {save.isPending ? "Saving…" : "Save review"}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}
