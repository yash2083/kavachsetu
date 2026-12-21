import { useQuery } from "@tanstack/react-query";
import cytoscape from "cytoscape";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { DataTable } from "../components/ListPage";
import { EvidenceLink, Notice, PageHeader, Panel, QueryView, Severity } from "../components/ui";
import { get } from "../lib/api";
import { formatDate, label } from "../lib/format";
import type { GraphEdge, GraphNode, GraphView } from "../lib/intel";
import { useWorkspace } from "../lib/session";

/** Shape carries the type; colour only groups. Both appear in the legend. */
const STYLE: Record<string, [string, string]> = {
  business_service: ["star", "#0f172a"],
  web_application: ["round-rectangle", "#0f5ea8"],
  domain: ["ellipse", "#0f5ea8"],
  subdomain: ["ellipse", "#0f5ea8"],
  internal_service: ["round-rectangle", "#0f5ea8"],
  mobile_application: ["round-rectangle", "#0f5ea8"],
  ip_address: ["rectangle", "#64748b"],
  certificate: ["rectangle", "#64748b"],
  external_host: ["hexagon", "#4f46e5"],
  third_party: ["hexagon", "#4f46e5"],
  technology: ["barrel", "#64748b"],
  finding: ["triangle", "#c2410c"],
  threat_indicator: ["diamond", "#b91c1c"],
};
const LEGEND: [string, string][] = [
  ["web_application", "Application or internal service"], ["domain", "Domain"], ["ip_address", "Address or certificate"], ["external_host", "External host or provider"],
  ["technology", "Technology"], ["finding", "Finding"], ["threat_indicator", "Threat indicator"], ["business_service", "Business service"],
]; // prettier-ignore
// Hidden at first so that the drawing starts readable. Assets with open findings keep an orange ring.
const QUIET = new Set(["technology", "certificate", "ip_address", "finding"]);
const LIMIT = 150;

function Symbol({ type }: { type: string }) {
  const [shape, color] = STYLE[type] ?? ["ellipse", "#64748b"];
  const paths: Record<string, string> = {
    star: "M7 0l2 5h5l-4 3 2 6-5-4-5 4 2-6-4-3h5z", "round-rectangle": "M1 3h12v8H1z", rectangle: "M3 2h8v10H3z", ellipse: "M7 1a6 6 0 100 12A6 6 0 007 1z",
    hexagon: "M4 1h6l3 6-3 6H4L1 7z", barrel: "M2 3c3-2 7-2 10 0v8c-3 2-7 2-10 0z", triangle: "M7 1l6 12H1z", diamond: "M7 0l7 7-7 7-7-7z",
  }; // prettier-ignore
  return <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true"><path d={paths[shape]} fill={color} /></svg>;
}

export function GraphPage() {
  const { base } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const snapshot = params.get("snapshot") ?? "";
  const view = useQuery({ queryKey: [base, "graph", snapshot], queryFn: ({ signal }) => get<GraphView>(`${base}/graph${snapshot ? `?snapshot_id=${snapshot}` : ""}`, signal) });
  return (
    <div className="page">
      <PageHeader title="Attack surface graph">
        How stored assets, providers and findings connect. A highlighted route is a modelled dependency path. Nobody has shown that it can be attacked.
      </PageHeader>
      <QueryView query={view} what="the graph">
        {(data) =>
          data.graph.nodes.length ? (
            <Explorer
              key={data.snapshot_id}
              view={data}
              onSnapshot={(id) => setParams(id ? { snapshot: id } : {})}
              snapshot={snapshot}
            />
          ) : (
            <div className="panel"><p className="empty">There is nothing to draw. The graph is built from stored assets.</p></div>
          )
        }
      </QueryView>
    </div>
  );
}

function Explorer({ view, snapshot, onSnapshot }: { view: GraphView; snapshot: string; onSnapshot: (id: string) => void }) {
  const [hidden, setHidden] = useState<Set<string>>(() => new Set(QUIET));
  const [query, setQuery] = useState("");
  const [minimum, setMinimum] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [path, setPath] = useState("");
  const [focus, setFocus] = useState(false);
  const { nodes, edges } = view.graph;
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const route = view.paths.find((p) => p.id === path);

  const shown = useMemo(() => {
    const levels = ["Unverified", "Low", "Medium", "High"];
    // With technologies hidden, a finding is joined to the asset itself instead of floating free.
    const owner = new Map(edges.filter((e) => e.type === "uses_technology").map((e) => [e.target, e.source]));
    const joined = hidden.has("technology") ? edges.map((e) => (owner.has(e.source) ? { ...e, source: owner.get(e.source)! } : e)) : edges;
    const links = joined.filter((e) => levels.indexOf(e.confidence) >= levels.indexOf(minimum || "Unverified"));
    let keep = new Set(nodes.filter((n) => !hidden.has(n.type)).map((n) => n.id));
    const text = query.trim().toLowerCase();
    if (text) {
      const hits = new Set(nodes.filter((n) => n.label.toLowerCase().includes(text)).map((n) => n.id));
      keep = new Set([...hits, ...links.flatMap((e) => (hits.has(e.source) ? [e.target] : hits.has(e.target) ? [e.source] : [])).filter((id) => keep.has(id))]);
    }
    if (focus && selected) keep = new Set([selected, ...links.flatMap((e) => (e.source === selected ? [e.target] : e.target === selected ? [e.source] : []))]);
    if (route) for (const id of route.nodes) if (byId.has(id)) keep.add(id);
    if (selected && byId.has(selected)) keep.add(selected);
    const all = nodes.filter((n) => keep.has(n.id));
    const kept = all.slice(0, LIMIT);
    const ids = new Set(kept.map((n) => n.id));
    return { nodes: kept, edges: links.filter((e) => ids.has(e.source) && ids.has(e.target)), cut: all.length - kept.length };
  }, [nodes, edges, hidden, query, minimum, focus, selected, route, byId]);

  const flagged = useMemo(() => {
    const owner = new Map(edges.filter((e) => e.type === "uses_technology").map((e) => [e.target, e.source]));
    return new Set(edges.filter((e) => e.type === "potentially_affected_by").map((e) => owner.get(e.source) ?? e.source));
  }, [edges]);
  const types = [...new Set(nodes.map((n) => n.type))].sort();
  const node = selected ? byId.get(selected) : undefined;
  return (
    <>
      <div className="filters" role="group" aria-label="Graph filters">
        <div className="field wide"><label htmlFor="graph-search">Find by name</label><input id="graph-search" type="search" value={query} onChange={(e) => setQuery(e.target.value)} /></div>
        <div className="field wide"><label htmlFor="graph-path">Highlight a path</label>
          <select id="graph-path" value={path} onChange={(e) => setPath(e.target.value)}>
            <option value="">{view.path_count ? `None of ${view.path_count}` : "No path found"}</option>
            {view.paths.slice(0, 40).map((p) => <option key={p.id} value={p.id}>{p.labels.slice(1).join(" → ")}</option>)}
          </select></div>
        <div className="field"><label htmlFor="graph-confidence">Minimum confidence</label><select id="graph-confidence" value={minimum} onChange={(e) => setMinimum(e.target.value)}><option value="">Any</option><option>Low</option><option>Medium</option><option>High</option></select></div>
        <div className="field"><label htmlFor="graph-snapshot">Snapshot</label><select id="graph-snapshot" value={snapshot} onChange={(e) => onSnapshot(e.target.value)}><option value="">Latest</option>{view.snapshots.map((s) => <option key={s.id} value={s.id}>{formatDate(s.created_at)}</option>)}</select></div>
      </div>
      <fieldset className="checks"><legend>Show</legend>
        {types.map((type) => (
          <label key={type}><input type="checkbox" checked={!hidden.has(type)} onChange={() => setHidden((old) => { const next = new Set(old); next.has(type) ? next.delete(type) : next.add(type); return next; })} /> {label(type)}</label>
        ))}
      </fieldset>
      {shown.cut > 0 && <Notice tone="warning">Only the first {LIMIT} items are drawn; {shown.cut} more match. Narrow the filters or use the table.</Notice>}
      <div className="graph-layout">
        <div className="panel graph-panel">
          <Canvas flagged={flagged} nodes={shown.nodes} edges={shown.edges} route={route?.nodes ?? []} routeEdges={route?.edges ?? []} selected={selected} onSelect={setSelected} />
          <div className="legend small" aria-label="Legend">
            {LEGEND.map(([type, text]) => <span key={type} className="status"><Symbol type={type} /> {text}</span>)}
            <span className="status"><svg width="14" height="14" aria-hidden="true"><circle cx="7" cy="7" r="5" fill="none" stroke="#c2410c" strokeWidth="3" /></svg> Has open findings</span>
            <span className="status"><svg width="26" height="8" aria-hidden="true"><path d="M0 4h26" stroke="#64748b" strokeWidth="2" /></svg> Observed</span>
            <span className="status"><svg width="26" height="8" aria-hidden="true"><path d="M0 4h26" stroke="#64748b" strokeWidth="2" strokeDasharray="5 4" /></svg> Inferred relationship</span>
            <span className="status"><svg width="26" height="8" aria-hidden="true"><path d="M0 4h26" stroke="#d97706" strokeWidth="4" /></svg> Simulated attack path</span>
            <span className="status"><svg width="14" height="14" aria-hidden="true"><circle cx="7" cy="7" r="5" fill="#0f5ea8" /></svg> Solid: live verified</span>
            <span className="status"><svg width="14" height="14" aria-hidden="true"><circle cx="7" cy="7" r="5" fill="none" stroke="#0f5ea8" strokeWidth="2" strokeDasharray="3 2" /></svg> Dashed: passive / not live verified</span>
          </div>
        </div>
        <Panel title={node ? "Selected item" : "Details"}>
          {node ? <NodeDetail node={node} edges={edges} byId={byId} onSelect={setSelected} focus={focus} setFocus={setFocus} /> : <p className="muted">Select an item in the drawing or in the table below.</p>}
        </Panel>
      </div>
      <Panel title={`Connections shown (${shown.edges.length})`} flush>
        {shown.edges.length ? (
          <DataTable
            caption="The same connections as a table"
            rows={shown.edges.slice(0, 200)}
            columns={[
              { key: "from", title: "From", render: (e) => <button type="button" className="link mono" onClick={() => setSelected(e.source)}>{byId.get(e.source)?.label}</button> },
              { key: "type", title: "Relationship", render: (e) => label(e.type).toLowerCase() },
              { key: "to", title: "To", render: (e) => <button type="button" className="link mono" onClick={() => setSelected(e.target)}>{byId.get(e.target)?.label}</button> },
              { key: "basis", title: "Basis", render: (e) => label(e.basis) },
              { key: "confidence", title: "Confidence", render: (e) => e.confidence },
              { key: "evidence", title: "Evidence", render: (e) => (e.evidence_id ? <EvidenceLink id={e.evidence_id} text="View" /> : <span className="small wrap">{e.note ?? "None"}</span>) },
            ]}
          />
        ) : <p className="empty">No connection matches the filters.</p>}
      </Panel>
    </>
  );
}

function NodeDetail({ node, edges, byId, onSelect, focus, setFocus }: { node: GraphNode; edges: GraphEdge[]; byId: Map<string, GraphNode>; onSelect: (id: string) => void; focus: boolean; setFocus: (on: boolean) => void }) {
  const near = edges.filter((e) => e.source === node.id || e.target === node.id);
  return (
    <div className="stack">
      <div><p className="row"><Symbol type={node.type} /> {label(node.type)}</p><p className="mono">{node.label}</p></div>
      {node.severity && <Severity value={node.severity} />}
      {node.criticality && <p>Criticality: {node.criticality}</p>}
      {node.environment && <p>Environment: {node.environment}</p>}
      {node.source_class && <p>Provenance: {label(node.source_class)}</p>}
      {node.live_verified !== undefined && <p>Verification: {node.live_verified ? "Live verified" : "Passive — not live verified"}</p>}
      <p className="row"><Link to={node.link}>Open record</Link><label><input type="checkbox" checked={focus} onChange={(e) => setFocus(e.target.checked)} /> Only show neighbours</label></p>
      <div><h3>Connections ({near.length})</h3>
        <ul className="stack-s small">{near.slice(0, 25).map((e) => {
          const other = byId.get(e.source === node.id ? e.target : e.source);
          return <li key={e.id} className="wrap">{e.source === node.id ? label(e.type) : `${label(e.type)} (incoming)`}: <button type="button" className="link mono" onClick={() => onSelect(other!.id)}>{other?.label}</button> <span className="muted">{e.basis}, {e.confidence.toLowerCase()}</span> {e.evidence_id && <EvidenceLink id={e.evidence_id} text="Evidence" />}</li>;
        })}</ul></div>
    </div>
  );
}

function Canvas({ flagged, nodes, edges, route, routeEdges, selected, onSelect }: { flagged: Set<string>; nodes: GraphNode[]; edges: GraphEdge[]; route: string[]; routeEdges: string[]; selected: string | null; onSelect: (id: string | null) => void }) {
  const holder = useRef<HTMLDivElement>(null);
  const graph = useRef<cytoscape.Core | null>(null);
  const pick = useRef(onSelect);
  pick.current = onSelect;
  const shape = nodes.map((n) => n.id).join() + edges.map((e) => e.id).join();

  useEffect(() => {
    if (!holder.current) return;
    const cy = cytoscape({
      container: holder.current,
      elements: [
        ...nodes.map((n) => ({
          data: { id: n.id, label: n.label.replace(/^https?:\/\//, ""), shape: STYLE[n.type]?.[0] ?? "ellipse", color: STYLE[n.type]?.[1] ?? "#64748b" },
          classes: [flagged.has(n.id) ? "flagged" : "", n.live_verified === false ? "passive" : ""].filter(Boolean).join(" "),
        })),
        ...edges.map((e) => ({ data: { id: e.id, source: e.source, target: e.target, line: e.basis === "inferred" ? "dashed" : "solid" } })),
      ],
      style: [
        { selector: "node", style: { shape: "data(shape)" as never, "background-color": "data(color)", label: "data(label)", color: "#0f172a", "font-size": 14, "font-weight": 500, "text-valign": "bottom", "text-margin-y": 6, width: 30, height: 30, "min-zoomed-font-size": 6, "text-outline-color": "#f8fafd", "text-outline-width": 3, "text-max-width": "190px", "text-wrap": "ellipsis" } },
        { selector: ".passive", style: { "border-style": "dashed", "border-color": "#64748b", "border-width": 2, "background-opacity": 0.6 } },
        { selector: "edge", style: { width: 1.5, "line-color": "#94a3b8", "line-style": "data(line)" as never, "target-arrow-color": "#64748b", "target-arrow-shape": "triangle", "arrow-scale": 0.8, "curve-style": "bezier" } },
        { selector: ".flagged", style: { "border-color": "#c2410c", "border-width": 4 } },
        { selector: ".route", style: { "line-color": "#d97706", "target-arrow-color": "#d97706", width: 4, "border-color": "#d97706", "border-width": 3 } },
        { selector: ".chosen", style: { "border-color": "#0f172a", "border-width": 3 } },
      ],
      layout: { name: "cose", animate: false, randomize: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 60, componentSpacing: 60, boundingBox: { x1: 0, y1: 0, w: 1100, h: 620 }, nodeDimensionsIncludeLabels: true, padding: 24 } as cytoscape.LayoutOptions,
      minZoom: 0.2,
      maxZoom: 3,
      // The page keeps its normal scrolling; the buttons zoom.
      userZoomingEnabled: false,
    });
    cy.on("tap", "node", (event) => pick.current(event.target.id()));
    cy.on("tap", (event) => event.target === cy && pick.current(null));
    const resize = new ResizeObserver(() => { cy.resize(); cy.fit(undefined, 24); });
    resize.observe(holder.current);
    graph.current = cy;
    return () => { resize.disconnect(); cy.destroy(); graph.current = null; };
  }, [shape]);

  useEffect(() => {
    const cy = graph.current;
    if (!cy) return;
    cy.elements().removeClass("route chosen");
    for (const id of route) cy.getElementById(id).addClass("route");
    for (const id of routeEdges) cy.getElementById(id).addClass("route");
    if (selected) cy.getElementById(selected).addClass("chosen");
  }, [shape, route, routeEdges, selected]);

  const zoom = (factor: number) => { const cy = graph.current; if (cy) cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }); };
  return (
    <>
      <div className="graph-tools" role="group" aria-label="Drawing controls">
        <button type="button" className="btn" onClick={() => zoom(1.3)}>Zoom in</button>
        <button type="button" className="btn" onClick={() => zoom(1 / 1.3)}>Zoom out</button>
        <button type="button" className="btn" onClick={() => graph.current?.fit(undefined, 24)}>Fit</button>
        <span className="small muted" role="status">{nodes.length} items, {edges.length} connections</span>
      </div>
      <div ref={holder} className="graph-canvas" role="img" aria-label={`Drawing of ${nodes.length} items and ${edges.length} connections. The same content is in the table below.`} />
    </>
  );
}
