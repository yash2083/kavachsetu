"""Vulnerability feed ingestion. Files and downloads use the same parsers.

Only `sync` uses the network, and only to the fixed official addresses below. It never contacts an asset.
"""

import csv
import gzip
import io
import json
import re
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..db import utcnow
from ..models import DistroFix, FeedState, Vulnerability, VulnerableProduct

CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
STALE_AFTER = timedelta(days=7)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SOURCES: dict[str, tuple[str, str]] = {
    "nvd": (
        NVD_URL,
        "NVD API terms. This product uses the NVD API but is not endorsed or certified by the NVD.",
    ),
    "kev": (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "CISA KEV catalog, Creative Commons 0 1.0.",
    ),
    "epss": (
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        "EPSS scores by FIRST.org. Attribution requested.",
    ),
    "debian": (
        "https://security-tracker.debian.org/tracker/data/json",
        "Debian Security Tracker. See debian.org for licence terms.",
    ),
    "osv": (
        "https://api.osv.dev/v1/query",
        "OSV.dev advisory database (Open Source Vulnerabilities), CC-BY-4.0.",
    ),
    "ubuntu": (
        "https://ubuntu.com/security/cves.json",
        "Ubuntu Security Notices / CVE tracker. See ubuntu.com/legal for terms.",
    ),
    "redhat": (
        "https://access.redhat.com/hydra/rest/securitydata/cve.json",
        "Red Hat Security Data API. See redhat.com for licence terms.",
    ),
}

# Maps OSV ecosystem/package names to the CPE (vendor, product) pairs used in matching.CATALOGUE.
OSV_PACKAGES: dict[str, tuple[str, str]] = {
    "express": ("openjsf", "express"),
    "jquery": ("jquery", "jquery"),
    "angular": ("angular", "angular"),
    "@angular/core": ("angular", "angular"),
    "bootstrap": ("getbootstrap", "bootstrap"),
    "nginx": ("f5", "nginx"),
    "openssl": ("openssl", "openssl"),
    "php": ("php", "php"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "apache2": ("apache", "http_server"),
}


class FeedError(ValueError):
    """The document is not a usable feed. Stored records are left unchanged."""


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise FeedError("The feed is not valid JSON") from exc


def _time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _vulnerability(db: Session, cve_id: str) -> Vulnerability:
    row = db.get(Vulnerability, cve_id)
    if row is None:
        row = Vulnerability(cve_id=cve_id, configurations=[], references=[], updated_at=utcnow())
        db.add(row)
    return row


# --- NVD ---------------------------------------------------------------------------------------


def _cpe_rule(match: dict[str, Any]) -> dict[str, Any]:
    # Colons inside a CPE field are escaped as "\:".
    parts = re.split(r"(?<!\\):", match["criteria"])
    if len(parts) < 7 or parts[0] != "cpe":
        raise KeyError("criteria")
    rule: dict[str, Any] = {
        "part": parts[2],
        "vendor": parts[3],
        "product": parts[4].replace("\\", ""),
        "version": parts[5].replace("\\", ""),
        "update": "" if parts[6] in ("*", "-") else parts[6],
        "vulnerable": bool(match.get("vulnerable")),
    }
    for bound, name in (("Start", "start"), ("End", "end")):
        for kind in ("Including", "Excluding"):
            if value := match.get(f"version{bound}{kind}"):
                rule[name], rule[f"{name}_incl"] = value, kind == "Including"
    return rule


def _groups(configurations: list[dict[str, Any]]) -> list[list[list[dict[str, Any]]]]:
    """Each configuration is a list of nodes that must all hold; each node is a list of alternatives."""
    out = []
    for config in configurations:
        nodes = [[_cpe_rule(m) for m in node.get("cpeMatch", [])] for node in config.get("nodes", [])]
        if config.get("operator") == "AND":
            out.append(nodes)
        else:
            out += [[node] for node in nodes]
    return out


def _cvss(metrics: dict[str, Any]) -> tuple[str, float | None, str]:
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(name) or []
        # NIST's own score is listed as Primary; a vendor's may differ.
        for entry in sorted(entries, key=lambda e: e.get("type") != "Primary"):
            data = entry.get("cvssData", {})
            if "baseScore" in data:
                return (
                    str(data.get("version", "")),
                    float(data["baseScore"]),
                    str(data.get("vectorString", "")),
                )
    return "", None, ""


def ingest_nvd(db: Session, text: str) -> tuple[int, int, datetime | None]:
    document = _json(text)
    items = document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(items, list):
        raise FeedError("This is not an NVD CVE API 2.0 document")
    good = bad = 0
    for item in items:
        try:
            cve = item["cve"]
            cve_id = cve["id"]
            if not CVE.match(cve_id):
                raise KeyError("id")
            groups = _groups(cve.get("configurations") or [])
            version, score, vector = _cvss(cve.get("metrics") or {})
            summary = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
        except (KeyError, TypeError, ValueError, AttributeError):
            bad += 1
            continue
        row = _vulnerability(db, cve_id)
        row.description, row.configurations = summary[:4000], groups
        row.status = str(cve.get("vulnStatus", ""))
        tags = [t for entry in cve.get("cveTags") or [] for t in entry.get("tags", [])]
        row.disputed = "disputed" in tags
        row.published_at, row.modified_at = _time(cve.get("published")), _time(cve.get("lastModified"))
        row.cvss_version, row.cvss_score, row.cvss_vector = version, score, vector
        row.references = [r["url"] for r in (cve.get("references") or [])[:10] if "url" in r]
        db.flush()
        db.execute(delete(VulnerableProduct).where(VulnerableProduct.cve_id == cve_id))
        products = {(r["vendor"], r["product"]) for g in groups for n in g for r in n if r["vulnerable"]}
        db.add_all(VulnerableProduct(vendor=v, product=p, cve_id=cve_id) for v, p in products)
        good += 1
    return good, bad, _time(document.get("timestamp"))


# --- KEV, EPSS and Debian ------------------------------------------------------------------------


def ingest_kev(db: Session, text: str) -> tuple[int, int, datetime | None]:
    document = _json(text)
    if not isinstance(document, dict) or "catalogVersion" not in document:
        raise FeedError("This is not a CISA KEV catalog")
    listed: dict[str, dict[str, Any]] = {}
    bad = 0
    for item in document.get("vulnerabilities", []):
        if isinstance(item, dict) and CVE.match(str(item.get("cveID"))):
            listed[item["cveID"]] = item
        else:
            bad += 1
    if not listed:
        raise FeedError("The KEV catalog has no usable entries")
    # The catalog is complete each time, so an entry that has gone was withdrawn.
    for row in db.scalars(select(Vulnerability).where(Vulnerability.kev.is_(True))):
        if row.cve_id not in listed:
            row.kev, row.kev_added, row.kev_due, row.kev_action = False, "", "", ""
    for cve_id, item in listed.items():
        row = _vulnerability(db, cve_id)
        row.kev, row.kev_added = True, str(item.get("dateAdded", ""))[:10]
        row.kev_due, row.kev_action = (
            str(item.get("dueDate", ""))[:10],
            str(item.get("requiredAction", ""))[:1000],
        )
    return len(listed), bad, _time(document.get("dateReleased"))


def ingest_epss(db: Session, text: str) -> tuple[int, int, datetime | None]:
    """Scores are kept only for CVEs already stored; the full file lists every CVE ever published."""
    first, _, rest = text.partition("\n")
    stamp = re.search(r"score_date:([\dT:.+-]+)", first)
    if not first.startswith("#") or not stamp or not rest.startswith("cve,epss,percentile"):
        raise FeedError("This is not an EPSS score file")
    known = {row.cve_id: row for row in db.scalars(select(Vulnerability))}
    good = bad = 0
    for line in csv.DictReader(io.StringIO(rest)):
        row = known.get(line.get("cve") or "")
        if row is None:
            continue
        try:
            score, percentile = float(line["epss"]), float(line["percentile"])
        except (TypeError, ValueError):
            bad += 1
            continue
        if not (0 <= score <= 1 and 0 <= percentile <= 1):
            bad += 1
            continue
        row.epss, row.epss_percentile, row.epss_date = score, percentile, stamp.group(1)[:10]
        good += 1
    return good, bad, _time(stamp.group(1).replace("+0000", "+00:00"))


def _ingest_tracker(db: Session, distro: str, text: str, label: str) -> tuple[int, int, datetime | None]:
    document = _json(text)
    if not isinstance(document, dict) or not document:
        raise FeedError(f"This is not a {label} tracker export")
    known = set(db.scalars(select(Vulnerability.cve_id)))
    rows, bad = [], 0
    for package, cves in document.items():
        if not isinstance(cves, dict):
            raise FeedError(f"This is not a {label} tracker export")
        for cve_id, entry in cves.items():
            if cve_id not in known:
                continue
            try:
                for release, info in entry["releases"].items():
                    fixed = str(info.get("fixed_version", ""))
                    rows.append(
                        DistroFix(
                            distro=distro,
                            release=release[:40],
                            package=package[:120],
                            cve_id=cve_id,
                            status=str(info["status"])[:30],
                            fixed_version=fixed[:100],
                        )
                    )
            except (KeyError, TypeError, AttributeError):
                bad += 1
    if not rows:
        raise FeedError("No tracker entry refers to a stored CVE. Import NVD data first.")
    db.execute(delete(DistroFix).where(DistroFix.distro == distro))
    db.add_all(rows)
    return len(rows), bad, None


def ingest_debian(db: Session, text: str) -> tuple[int, int, datetime | None]:
    return _ingest_tracker(db, "debian", text, "Debian")


def ingest_ubuntu(db: Session, text: str) -> tuple[int, int, datetime | None]:
    """Accept either tracker-style JSON or Ubuntu security API (`cves`) JSON."""
    document = _json(text)
    if isinstance(document, dict) and isinstance(document.get("cves"), list):
        known = set(db.scalars(select(Vulnerability.cve_id)))
        rows, bad = [], 0
        for item in document["cves"]:
            if not isinstance(item, dict) or item.get("id") not in known:
                continue
            cve_id = str(item["id"])
            for pkg in item.get("packages") or []:
                try:
                    name = str(pkg["name"])[:120]
                    for st in pkg.get("statuses") or []:
                        release = str(st["release_codename"])[:40]
                        raw_status = str(st["status"])
                        status = "resolved" if raw_status in ("released", "not-affected", "ignored") else raw_status
                        fixed = "0" if raw_status == "not-affected" else str(st.get("description", ""))[:100]
                        rows.append(
                            DistroFix(
                                distro="ubuntu",
                                release=release,
                                package=name,
                                cve_id=cve_id,
                                status=status[:30],
                                fixed_version=fixed,
                            )
                        )
                except (KeyError, TypeError, AttributeError):
                    bad += 1
        if not rows:
            raise FeedError("No Ubuntu advisory refers to a stored CVE. Import NVD data first.")
        db.execute(delete(DistroFix).where(DistroFix.distro == "ubuntu"))
        db.add_all(rows)
        return len(rows), bad, None
    return _ingest_tracker(db, "ubuntu", text, "Ubuntu")


def _split_rpm(pkg_raw: str) -> tuple[str, str]:
    """Split `group/pkg:ver-rel` or `pkg-ver-rel` into `(name, version)`."""
    if ":" in pkg_raw:
        name, _, ver = pkg_raw.partition(":")
        return name.rsplit("/", 1)[-1][:120], ver[:100]
    match = re.match(r"^(.+?)-(\d.*)$", pkg_raw)
    if match:
        return match.group(1).rsplit("/", 1)[-1][:120], match.group(2)[:100]
    return pkg_raw.rsplit("/", 1)[-1][:120], ""


def ingest_redhat(db: Session, text: str) -> tuple[int, int, datetime | None]:
    """Accept normalised `advisories` JSON, Red Hat Security Data API list/detail JSON, or tracker JSON."""
    document = _json(text)
    known = set(db.scalars(select(Vulnerability.cve_id)))
    dedup: dict[tuple[str, str, str, str], DistroFix] = {}
    bad = 0

    def add(release: str, package: str, cve_id: str, status: str, fixed: str) -> None:
        key = ("rhel", release[:40], package[:120], cve_id)
        dedup[key] = DistroFix(
            distro="rhel",
            release=key[1],
            package=key[2],
            cve_id=cve_id,
            status=status[:30],
            fixed_version=fixed[:100],
        )

    if isinstance(document, dict) and isinstance(document.get("advisories"), list):
        for entry in document["advisories"]:
            try:
                cve_id = str(entry["cve"])
                if not CVE.match(cve_id):
                    bad += 1
                    continue
                if cve_id not in known:
                    continue
                add(
                    str(entry["release"]),
                    str(entry["package"]),
                    cve_id,
                    str(entry.get("status", "resolved")),
                    str(entry.get("fixed_version", "")),
                )
            except (KeyError, TypeError, AttributeError):
                bad += 1
    elif isinstance(document, list) or (isinstance(document, dict) and document.get("name") in known):
        items = document if isinstance(document, list) else [document]
        for entry in items:
            if not isinstance(entry, dict):
                bad += 1
                continue
            cve_id = str(entry.get("CVE") or entry.get("name") or "")
            if cve_id not in known:
                continue
            for rel in entry.get("affected_release") or []:
                try:
                    name, ver = _split_rpm(str(rel["package"]))
                    add(str(rel.get("product_name", "rhel")), name, cve_id, "resolved", ver)
                except (KeyError, TypeError, AttributeError):
                    bad += 1
            for pkg_raw in entry.get("affected_packages") or []:
                if not isinstance(pkg_raw, str):
                    bad += 1
                    continue
                name, ver = _split_rpm(pkg_raw)
                add("rhel", name, cve_id, "resolved", ver)
    else:
        return _ingest_tracker(db, "rhel", text, "Red Hat")
    if not dedup:
        raise FeedError("No Red Hat advisory refers to a stored CVE. Import NVD data first.")
    db.execute(delete(DistroFix).where(DistroFix.distro == "rhel"))
    db.add_all(dedup.values())
    return len(dedup), bad, None


def _osv_rules(affected: list[dict[str, Any]]) -> list[list[list[dict[str, Any]]]]:
    groups: list[list[list[dict[str, Any]]]] = []
    for item in affected:
        pkg = item.get("package") or {}
        name = str(pkg.get("name", "")).lower()
        pair = OSV_PACKAGES.get(name)
        if not pair:
            continue
        vendor, product = pair
        for rng in item.get("ranges") or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            start = fixed = ""
            for event in rng.get("events") or []:
                if "introduced" in event:
                    start = str(event["introduced"])
                elif "fixed" in event:
                    fixed = str(event["fixed"])
                    rule: dict[str, Any] = {
                        "part": "a",
                        "vendor": vendor,
                        "product": product,
                        "version": "*",
                        "update": "",
                        "vulnerable": True,
                        "end": fixed,
                        "end_incl": False,
                    }
                    if start and start != "0":
                        rule["start"], rule["start_incl"] = start, True
                    groups.append([[rule]])
                    start = ""
    return groups


def ingest_osv(db: Session, text: str) -> tuple[int, int, datetime | None]:
    """Ingest OSV.dev JSON (`vulns` array or single advisory object) without clobbering NVD scores."""
    document = _json(text)
    if isinstance(document, dict) and isinstance(document.get("vulns"), list):
        items = document["vulns"]
    elif isinstance(document, dict) and "id" in document and "affected" in document:
        items = [document]
    else:
        raise FeedError("This is not an OSV advisory document")
    good = bad = 0
    newest: datetime | None = None
    for item in items:
        try:
            aliases = [str(a) for a in item.get("aliases") or []]
            cve_id = next((a for a in [str(item["id"]), *aliases] if CVE.match(a)), "")
            if not cve_id:
                bad += 1
                continue
            groups = _osv_rules(item.get("affected") or [])
            summary = str(item.get("summary") or item.get("details") or "")[:4000]
            refs = [str(r["url"]) for r in (item.get("references") or [])[:10] if isinstance(r, dict) and "url" in r]
            mod = _time(item.get("modified"))
            if mod and (newest is None or mod > newest):
                newest = mod
        except (KeyError, TypeError, ValueError, AttributeError):
            bad += 1
            continue
        row = _vulnerability(db, cve_id)
        if not row.description:
            row.description = summary
        if not row.status:
            row.status = "OSV"
        if not row.configurations and groups:
            row.configurations = groups
        if not row.published_at:
            row.published_at = _time(item.get("published"))
        if mod and (not row.modified_at or mod > row.modified_at):
            row.modified_at = mod
        row.references = list(dict.fromkeys([*(row.references or []), *refs]))[:10]
        db.flush()
        existing_pairs = {
            (r.vendor, r.product)
            for r in db.scalars(select(VulnerableProduct).where(VulnerableProduct.cve_id == cve_id))
        }
        new_pairs = {
            (r["vendor"], r["product"])
            for g in groups
            for n in g
            for r in n
            if r["vulnerable"] and (r["vendor"], r["product"]) not in existing_pairs
        }
        db.add_all(VulnerableProduct(vendor=v, product=p, cve_id=cve_id) for v, p in sorted(new_pairs))
        good += 1
    return good, bad, newest


PARSERS: dict[str, Callable[[Session, str], tuple[int, int, datetime | None]]] = {
    "nvd": ingest_nvd,
    "kev": ingest_kev,
    "epss": ingest_epss,
    "debian": ingest_debian,
    "osv": ingest_osv,
    "ubuntu": ingest_ubuntu,
    "redhat": ingest_redhat,
}


def _record(db: Session, name: str, source: str, **values: Any) -> FeedState:
    state = db.get(FeedState, name)
    if state is None:
        state = FeedState(name=name, source=source, last_attempt_at=utcnow(), status="failed")
        db.add(state)
    state.source, state.terms, state.last_attempt_at = source, SOURCES[name][1], utcnow()
    for key, value in values.items():
        setattr(state, key, value)
    return state


def ingest(db: Session, name: str, text: str, source: str) -> FeedState:
    """Replace or update one feed. On failure the old data stays and the failure is recorded."""
    if name not in PARSERS:
        raise FeedError("Unknown feed")
    try:
        with db.begin_nested():
            good, bad, published = PARSERS[name](db, text)
            if not good and bad:
                raise FeedError("Every record in the feed was malformed")
    except FeedError as exc:
        _record(db, name, source, status="failed", error=str(exc))
        db.commit()
        raise
    if name == "nvd":
        # NVD arrives as several queries, so report what is stored and not only the last answer.
        good = db.scalar(select(func.count()).select_from(Vulnerability).where(Vulnerability.status != "")) or 0
    state = _record(
        db,
        name,
        source,
        status="ok",
        error="",
        record_count=good,
        rejected_count=bad,
        published_at=published,
        last_success_at=utcnow(),
    )
    db.commit()
    return state


def is_stale(state: FeedState | None) -> bool:
    if state is None or state.last_success_at is None:
        return True
    return utcnow() - (state.published_at or state.last_success_at) > STALE_AFTER


# --- controlled download ---------------------------------------------------------------------------


def _download(client: httpx.Client, url: str, params: dict[str, Any] | None = None) -> bytes:
    for attempt in range(3):
        try:
            reply = client.get(url, params=params)
            if reply.status_code == 200:
                return reply.content
            if reply.status_code not in (429, 503):
                raise FeedError(f"The source answered {reply.status_code}")
        except httpx.HTTPError as exc:
            if attempt == 2:
                raise FeedError(f"Download failed: {type(exc).__name__}") from exc
        time.sleep(10 * (attempt + 1))
    raise FeedError("The source is rate limiting requests")


def sync(db: Session, names: Iterable[str], cpes: Iterable[tuple[str, str]], report: Callable[[str], None]) -> None:
    """Download feeds. NVD is asked only about products that are in the inventory."""
    with httpx.Client(timeout=120, follow_redirects=True, headers={"User-Agent": "KavachSetu feed updater"}) as client:
        for name in names:
            url = SOURCES[name][0]
            try:
                if name == "nvd":
                    for index, (vendor, product) in enumerate(cpes):
                        if index:
                            time.sleep(6)  # NVD allows 5 requests in 30 seconds without a key.
                        query = {
                            "virtualMatchString": f"cpe:2.3:a:{vendor}:{product}",
                            "resultsPerPage": 2000,
                        }
                        ingest(db, name, _download(client, url, query).decode(), url)
                        report(f"nvd: updated {vendor} {product}")
                    continue
                if name == "osv":
                    for index, (_vendor, product) in enumerate(cpes):
                        if index:
                            time.sleep(1)
                        query_body = {"package": {"name": product.lower(), "ecosystem": "npm"}}
                        reply = client.post(url, json=query_body)
                        if reply.status_code != 200:
                            raise FeedError(f"The source answered {reply.status_code}")
                        if "vulns" in (reply.json() or {}):
                            ingest(db, name, reply.text, url)
                            report(f"osv: updated {product}")
                    continue
                if name == "ubuntu":
                    # Ubuntu's single-CVE endpoint is compact and avoids downloading the full tracker.
                    known = sorted(db.scalars(select(Vulnerability.cve_id)))[:50]
                    cves_out = []
                    for cve_id in known:
                        single = f"https://ubuntu.com/security/cves/{cve_id}.json"
                        reply = client.get(single)
                        if reply.status_code == 200:
                            cves_out.append(reply.json())
                    if cves_out:
                        ingest(db, name, json.dumps({"cves": cves_out}), url)
                        report(f"ubuntu: updated {len(cves_out)} CVEs")
                    continue
                if name == "redhat":
                    known = sorted(db.scalars(select(Vulnerability.cve_id)))[:50]
                    if known:
                        body = _download(client, url, {"ids": ",".join(known)})
                        ingest(db, name, body.decode(), url)
                        report(f"redhat: queried {len(known)} CVEs")
                    continue
                body = _download(client, url)
                text = gzip.decompress(body).decode() if url.endswith(".gz") else body.decode()
                state = ingest(db, name, text, url)
                report(f"{name}: {state.record_count} records")
            except (FeedError, OSError, UnicodeDecodeError) as exc:
                db.rollback()
                _record(db, name, url, status="failed", error=str(exc)[:500])
                db.commit()
                report(f"{name}: failed, {exc}")
