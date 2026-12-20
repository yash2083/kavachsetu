"""Attack-surface graph, modelled exposure paths, choke points and what-if simulation.

The relational tables are the source of truth. The graph is rebuilt from them and every edge names its evidence.
A path here is a modelled dependency route. It is never proof that anything can be attacked.
"""

from collections import defaultdict
from itertools import islice
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .intel.matching import OPEN_STATES
from .intel.refresh import criticality_by_asset
from .models import (
    Asset,
    BusinessService,
    Dependency,
    Finding,
    GraphSnapshot,
    IndicatorMatch,
    Relationship,
    ServiceMapping,
    TechnologyFingerprint,
    ThirdParty,
    ThreatIndicator,
    new_id,
)
from .store import digest

MODEL_VERSION = "1.0"
INTERNET = "internet"
MAX_PATH_LENGTH = 7
MAX_PATHS = 2000
CRITICALITY_WEIGHT = {"Critical": 4.0, "High": 3.0, "Medium": 2.0, "Low": 1.0}
CONFIDENCE_WEIGHT = {"High": 1.0, "Medium": 0.75, "Low": 0.4, "Unverified": 0.2}
ENTRY_TYPES = {"web_application", "domain", "subdomain", "mobile_application"}
# Relationships along which a problem at the first node can affect the second.
FLOW = {
    "hosted_on": "backward",
    "related_to": "forward",
    "calls": "forward",
    "serves": "forward",
    "references_script": "backward",
    "references_resource": "backward",
    "alias_of": "backward",
    "depends_on": "backward",
}


def build(db: Session, org_id: str) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def node(node_id: str, kind: str, name: str, **data: Any) -> None:
        nodes[node_id] = {"id": node_id, "type": kind, "label": name, **data}

    def edge(
        source: str, target: str, kind: str, basis: str, confidence: str, evidence: str | None, **data: Any
    ) -> None:
        if source in nodes and target in nodes:
            edges.append(
                {"id": f"{source}>{kind}>{target}", "source": source, "target": target, "type": kind}
                | {"basis": basis, "confidence": confidence, "evidence_id": evidence, **data}
            )

    assets = list(
        db.scalars(
            select(Asset)
            .where(
                Asset.organisation_id == org_id,
                Asset.merged_into_id.is_(None),
                Asset.ownership_status != "rejected",
            )
            .order_by(Asset.canonical_identifier)
        )
    )
    levels = criticality_by_asset(db, org_id, assets)
    for a in assets:
        node(
            a.id, a.asset_type, a.display_name, environment=a.environment, criticality=levels[a.id],
            ownership=a.ownership_status, live_verified=a.live_verified, source_class=a.source_class,
            link=f"/assets/{a.id}",
        )  # fmt: skip
    for party in db.scalars(
        select(ThirdParty).where(ThirdParty.organisation_id == org_id, ThirdParty.identity != "rejected")
    ):
        node(
            party.id,
            "third_party",
            party.name,
            category=party.category,
            link=f"/third-parties?q={party.name}",
        )
    for service in db.scalars(select(BusinessService).where(BusinessService.organisation_id == org_id)):
        node(service.id, "business_service", service.name, criticality=service.criticality, link="/services")

    for r in db.scalars(select(Relationship).where(Relationship.organisation_id == org_id)):
        edge(r.source_asset_id, r.target_asset_id, r.relationship_type, r.basis, r.confidence, r.evidence_id)
    for d in db.scalars(select(Dependency).where(Dependency.organisation_id == org_id)):
        edge(d.via_asset_id, d.third_party_id, "provided_by", "inferred", d.confidence, d.evidence_id)
    for t in db.scalars(select(TechnologyFingerprint).where(TechnologyFingerprint.organisation_id == org_id)):
        if t.asset_id in nodes and t.category != "Operating system":
            name = f"{t.product} {t.version}".strip()
            tech_id = f"tech:{t.asset_id}:{t.product}"
            node(tech_id, "technology", name, link=f"/technologies?asset_id={t.asset_id}")
            edge(t.asset_id, tech_id, "uses_technology", "observed", t.confidence, t.evidence_id)
    findings = select(Finding).where(
        Finding.organisation_id == org_id,
        Finding.current.is_(True),
        Finding.applicability.in_(OPEN_STATES),
        Finding.review_status.not_in(("false_positive", "resolved", "accepted_risk")),
    )
    for f in db.scalars(findings):
        if f.asset_id not in nodes:
            continue
        node(
            f.id, "finding", f.key, severity=f.severity, applicability=f.applicability, score=f.risk_score,
            link=f"/findings/{f.id}",
        )  # fmt: skip
        parent = f"tech:{f.asset_id}:{f.product}" if f.product else f.asset_id
        basis = "observed" if f.applicability == "applicable_evidence_supported" else "inferred"
        edge(
            parent if parent in nodes else f.asset_id,
            f.id,
            "potentially_affected_by",
            basis,
            f.confidence,
            f.evidence_id,
        )
    matches = (
        select(IndicatorMatch, ThreatIndicator)
        .join(ThreatIndicator, ThreatIndicator.id == IndicatorMatch.indicator_id)
        .where(IndicatorMatch.organisation_id == org_id, IndicatorMatch.status != "dismissed")
    )
    for match, indicator in db.execute(matches):
        node(indicator.id, "threat_indicator", indicator.value, category=indicator.category, link="/threats")
        edge(
            indicator.id,
            match.asset_id,
            "correlates_with",
            "inferred",
            match.confidence,
            None,
            note=match.explanation,
        )
    for mapping in db.scalars(select(ServiceMapping)):
        if mapping.service_id in nodes:
            edge(mapping.asset_id, mapping.service_id, "supports", "analyst", "High", None, note=mapping.reason)

    unique = {e["id"]: e for e in edges}
    return {
        "nodes": [nodes[k] for k in sorted(nodes)],
        "edges": [unique[k] for k in sorted(unique)],
        "model_version": MODEL_VERSION,
    }


def snapshot(db: Session, org_id: str) -> GraphSnapshot:
    """Store the graph once per distinct content, so an analysis can be repeated on the same input."""
    graph = build(db, org_id)
    key = digest(graph)
    row = db.scalar(
        select(GraphSnapshot).where(GraphSnapshot.organisation_id == org_id, GraphSnapshot.content_hash == key).limit(1)
    )
    if row is None:
        row = GraphSnapshot(id=new_id(), organisation_id=org_id, content_hash=key, graph=graph)
        db.add(row)
        db.flush()
    return row


# --- exposure model --------------------------------------------------------------------------------------


def exposure(graph: dict[str, Any]) -> tuple[nx.DiGraph, dict[str, dict[str, Any]]]:
    """Directed graph of how a weakness could reach a business service.

    internet -> entry point with an open finding -> dependent assets -> business service
    """
    nodes = {n["id"]: n for n in graph["nodes"]}
    model: nx.DiGraph = nx.DiGraph()
    weak: dict[str, float] = defaultdict(float)
    owner = {e["target"]: e["source"] for e in graph["edges"] if e["type"] == "uses_technology"}
    for e in graph["edges"]:
        if e["type"] == "potentially_affected_by":
            asset = owner.get(e["source"], e["source"])
            score = (nodes[e["target"]].get("score") or 0) / 100 * CONFIDENCE_WEIGHT[e["confidence"]]
            weak[asset] = max(weak[asset], score)
        elif e["type"] == "supports":
            model.add_edge(e["source"], e["target"], confidence=e["confidence"], basis=e["basis"], via=e["id"])
        elif direction := FLOW.get(e["type"]):
            a, b = (e["source"], e["target"]) if direction == "forward" else (e["target"], e["source"])
            # Keep the better-supported edge when two relationships link the same pair.
            old = model.get_edge_data(a, b)
            if not old or CONFIDENCE_WEIGHT[old["confidence"]] < CONFIDENCE_WEIGHT[e["confidence"]]:
                model.add_edge(a, b, confidence=e["confidence"], basis=e["basis"], via=e["id"])
    for asset, score in weak.items():
        if nodes[asset]["type"] in ENTRY_TYPES | {"external_host", "ip_address"}:
            model.add_edge(INTERNET, asset, confidence="High", basis="modelled", via="", weakness=score)
    return model, nodes


def paths(graph: dict[str, Any]) -> dict[str, Any]:
    model, nodes = exposure(graph)
    services = [n["id"] for n in graph["nodes"] if n["type"] == "business_service"]
    found: list[dict[str, Any]] = []
    truncated = False
    if INTERNET in model:
        for service in services:
            if service not in model:
                continue
            routes = islice(nx.all_simple_paths(model, INTERNET, service, cutoff=MAX_PATH_LENGTH), MAX_PATHS + 1)
            for route in routes:
                if len(found) >= MAX_PATHS:
                    truncated = True
                    break
                steps = [model.edges[a, b] for a, b in zip(route, route[1:], strict=False)]
                weight = steps[0]["weakness"] * CRITICALITY_WEIGHT.get(nodes[service]["criticality"], 1.0)
                for step in steps[1:]:
                    weight *= CONFIDENCE_WEIGHT[step["confidence"]]
                found.append(
                    {
                        "id": digest(route)[:16],
                        "nodes": route,
                        "labels": ["Internet"] + [nodes[n]["label"] for n in route[1:]],
                        "edges": [s["via"] for s in steps if s["via"]],
                        "service": service,
                        "weight": round(weight, 4),
                        "inferred_steps": sum(s["basis"] == "inferred" for s in steps),
                    }
                )
    found.sort(key=lambda p: (-p["weight"], p["id"]))
    return {"paths": found, "truncated": truncated, "total_weight": round(sum(p["weight"] for p in found), 4)}


def choke_points(graph: dict[str, Any], budget: int = 3) -> dict[str, Any]:
    """Assets whose fix or isolation removes the most modelled path weight."""
    model, nodes = exposure(graph)
    result = paths(graph)
    routes = result["paths"]
    services = {n["id"] for n in graph["nodes"] if n["type"] == "business_service"}
    centrality = nx.betweenness_centrality(model) if model else {}
    crossing: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for route in routes:
        for item in route["nodes"][1:-1]:
            crossing[item].append(route)
    total = result["total_weight"]
    ranked = []
    for item, crossed in crossing.items():
        weight = sum(r["weight"] for r in crossed)
        reached = sorted({nodes[r["service"]]["label"] for r in crossed})
        ranked.append(
            {
                "id": item,
                "label": nodes[item]["label"],
                "type": nodes[item]["type"],
                "link": nodes[item]["link"],
                "paths": len(crossed),
                "weight_share": round(weight / total, 4) if total else 0.0,
                "services": reached,
                "centrality": round(centrality.get(item, 0.0), 4),
                "inferred_share": round(sum(bool(r["inferred_steps"]) for r in crossed) / len(crossed), 2),
            }
        )
    ranked.sort(key=lambda c: (-c["weight_share"], -c["centrality"], c["label"]))

    chosen: list[dict[str, Any]] = []
    left = routes
    while left and len(chosen) < budget:
        gain: dict[str, float] = defaultdict(float)
        for route in left:
            for item in route["nodes"][1:-1]:
                gain[item] += route["weight"]
        best = min(gain, key=lambda k: (-gain[k], nodes[k]["label"]))
        left = [r for r in left if best not in r["nodes"]]
        remaining = sum(r["weight"] for r in left)
        chosen.append(
            {"id": best, "label": nodes[best]["label"], "paths_left": len(left)}
            | {"weight_left_share": round(remaining / total, 4) if total else 0.0}
        )
    return {
        "candidates": ranked[:20],
        "fix_order": chosen,
        "minimum_cut": [nodes[n]["label"] for n in sorted(_min_cut(model, services), key=lambda n: nodes[n]["label"])],
        "path_count": len(routes),
        "total_weight": total,
        "truncated": result["truncated"],
        "assumptions": ASSUMPTIONS,
        "gaps": _gaps(graph, routes, services),
    }


ASSUMPTIONS = [
    "A path starts at an asset that has an open finding and follows recorded dependencies to a business service.",
    "Path weight multiplies the finding's risk, the confidence of each step and the criticality of the service.",
    "Steps are treated as independent, which real systems are not. Use the weight to rank, not as a probability.",
    "No path was tested. It shows what to check first, not what an attacker can do.",
]


def _min_cut(model: nx.DiGraph, services: set[str]) -> set[str]:
    """Fewest assets that separate the internet from every service, found by splitting each node in two."""
    targets = [s for s in services if s in model]
    if INTERNET not in model or not targets:
        return set()
    split: nx.DiGraph = nx.DiGraph()
    for n in model:
        fixed = n == INTERNET or n in services
        split.add_edge(f"{n}/in", f"{n}/out", **({} if fixed else {"capacity": 1}))
    for a, b in model.edges:
        split.add_edge(f"{a}/out", f"{b}/in")
    for s in targets:
        split.add_edge(f"{s}/out", "sink")
    try:
        _, (near, _far) = nx.minimum_cut(split, f"{INTERNET}/in", "sink")
    except nx.NetworkXUnbounded:
        return set()
    return {n for n in model if f"{n}/in" in near and f"{n}/out" not in near}


def _gaps(graph: dict[str, Any], routes: list[Any], services: set[str]) -> list[str]:
    gaps = []
    if not services:
        gaps.append("No business service is defined, so no path can be modelled.")
    unmapped = services - {e["target"] for e in graph["edges"] if e["type"] == "supports"}
    if unmapped:
        names = sorted(n["label"] for n in graph["nodes"] if n["id"] in unmapped)
        gaps.append(f"No asset is mapped to: {', '.join(names)}.")
    if not any(n["type"] == "finding" for n in graph["nodes"]):
        gaps.append("There are no open findings to start a path from.")
    if services and not routes and not gaps:
        gaps.append("No recorded dependency connects an asset with findings to a business service.")
    return gaps


# --- what-if ------------------------------------------------------------------------------------------------

ACTIONS = {
    "patch": "Fix the findings on an asset or one finding",
    "isolate": "Remove the asset from every path",
    "restrict": "Close public access to the asset",
    "add_control": "Add a WAF or MFA control, modelled as halving the weight of entry",
    "remove_dependency": "Stop using a third party",
}


def apply(graph: dict[str, Any], actions: list[dict[str, str]]) -> dict[str, Any]:
    """Return a changed copy. The stored graph and the inventory are never touched."""
    nodes = {n["id"]: dict(n) for n in graph["nodes"]}
    edges = [dict(e) for e in graph["edges"]]
    for action in actions:
        target = action["target"]
        if target not in nodes:
            raise KeyError(target)
        kind = action["kind"]
        under = {e["target"] for e in edges if e["source"] == target and e["type"] == "uses_technology"} | {target}
        findings = {e["target"] for e in edges if e["source"] in under and e["type"] == "potentially_affected_by"}
        if kind in ("patch", "restrict"):
            drop = findings | ({target} if nodes[target]["type"] == "finding" else set())
        elif kind == "isolate":
            drop = {target}
        elif kind == "remove_dependency":
            hosts = {e["source"] for e in edges if e["target"] == target and e["type"] == "provided_by"}
            drop = {target} | hosts
        elif kind == "add_control":
            for f in findings:
                nodes[f]["score"] = round((nodes[f].get("score") or 0) / 2, 1)
            drop = set()
        else:
            raise ValueError(kind)
        for item in drop:
            nodes.pop(item, None)
        edges = [e for e in edges if e["source"] in nodes and e["target"] in nodes]
    return graph | {"nodes": list(nodes.values()), "edges": edges}


def measure(graph: dict[str, Any]) -> dict[str, Any]:
    result = paths(graph)
    names = {n["id"]: n["label"] for n in graph["nodes"]}
    return {
        "paths": len(result["paths"]),
        "weight": result["total_weight"],
        "services_reached": sorted({names[p["service"]] for p in result["paths"]}),
        "open_findings": sum(n["type"] == "finding" for n in graph["nodes"]),
        "top_paths": [{"labels": p["labels"], "weight": p["weight"]} for p in result["paths"][:10]],
    }
