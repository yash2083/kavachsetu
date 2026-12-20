"""The discovery pipeline: root metadata, bounded crawl, script parsing, optional lab verification."""

import logging
from collections import deque
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import utcnow
from ..intel.correlate import EXPECTED_HEADERS
from ..models import Asset, Evidence, ScanJob, Scope
from ..normalise import (
    InvalidTarget,
    host_matches,
    parameter_names,
    parse_ip,
    parse_url,
    path_template,
    redact_url,
)
from ..scope_guard import PROFILES
from ..store import (
    digest,
    mark_conflicts,
    save_evidence,
    upsert_asset,
    upsert_endpoint,
    upsert_relationship,
    upsert_technology,
)
from . import parsers
from .client import GuardedClient, JobStopped, Response
from .environment import classify_environment
from .fingerprint import PageSignals, fingerprint
from .snapshots import record_snapshot

log = logging.getLogger("kavachsetu.scanner")
MAX_PAGES = 40
MAX_SCRIPTS = 25
MAX_VERIFY = 80
# Requested only under LAB_ACTIVE_TEST: content discovery is never run outside the lab.
LAB_SPEC_PATHS = ("/openapi.json", "/swagger.json", "/api-docs/swagger.json", "/api-docs/swagger-ui-init.js")
KEPT_HEADERS = (
    "server",
    "x-powered-by",
    "content-type",
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "access-control-allow-origin",
    "via",
    "www-authenticate",
)


def scope_roots(scope: Scope) -> list[str]:
    """The exact list of starting URLs, used by both the preview and the scan."""
    roots = []
    for entry in scope.hosts:
        host = f"[{entry['host']}]" if ":" in entry["host"] else entry["host"]
        roots += [f"{'https' if port in (443, 8443) else 'http'}://{host}:{port}/" for port in scope.ports]
    return roots


class Scanner:
    def __init__(self, db: Session, job: ScanJob, scope: Scope, client: GuardedClient) -> None:
        self.db, self.job, self.scope, self.client = db, job, scope, client
        self.categories = PROFILES[job.profile]
        self.started: datetime = utcnow()
        self.source_class = "LOCAL_LAB" if scope.scope_type == "LAB" else "LIVE_AUTHORISED"
        self.state: dict[str, Any] = {
            "assets": {},
            "asset_ids": {},
            "endpoints": {},
            "technologies": {},
            "relationships": {},
        }

    def run(self) -> None:
        server = get_settings().dns_server
        if server and "dns_lookup" in self.scope.allowed_categories:
            for entry in self.scope.hosts:
                if not parse_ip(entry["host"]):
                    self._dns(entry["host"], server)
        for root in scope_roots(self.scope):
            self._scan_site(root)

    # --- recording helpers -------------------------------------------------------------------

    def _evidence(self, kind: str, response: Response, excerpt: str = "") -> Evidence:
        lines = [f"GET {redact_url(response.url.url)}", f"Status: {response.status}"]
        lines += [f"Redirected from: {url}" for url in response.redirects]
        lines += [f"{h}: {response.headers[h]}" for h in KEPT_HEADERS if h in response.headers]
        if response.truncated:
            lines.append("Note: the response exceeded the size limit and was truncated")
        return save_evidence(
            self.db,
            organisation_id=self.job.organisation_id,
            scan_job_id=self.job.id,
            evidence_type=kind,
            source_name=f"scan:{kind}",
            source_reference=redact_url(response.url.url),
            collector="kavachsetu-scanner/0.1",
            source_class=self.source_class,
            content="\n".join(lines) + (f"\n\n{excerpt}" if excerpt else ""),
            at=utcnow(),
        )

    def _asset(
        self,
        kind: str,
        identifier: str,
        evidence: Evidence,
        attributes: dict[str, Any],
        confidence: str = "High",
        live: bool = True,
        **extra: Any,
    ) -> Asset:
        asset = upsert_asset(
            self.db,
            organisation_id=self.job.organisation_id,
            asset_type=kind,
            identifier=identifier,
            evidence=evidence,
            attributes=attributes,
            confidence=confidence,
            live=live,
            **extra,
        )
        self.state["assets"][f"{kind} {identifier}"] = attributes
        self.state["asset_ids"][asset.id] = identifier
        return asset

    def _endpoint(
        self,
        site: Asset,
        evidence: Evidence,
        method: str,
        path: str,
        basis: str,
        source: str,
        parameters: list[str] | None = None,
        **fields: Any,
    ) -> None:
        template = path_template(path)[:1000]
        fields.setdefault("api_type", parsers.api_type_of(template, fields.get("content_type", "")))
        fields.setdefault("api_version", parsers.api_version_of(template))
        row = upsert_endpoint(
            self.db,
            site,
            evidence,
            method=method,
            path=template,
            basis=basis,
            source=source,
            parameters=parameters,
            **fields,
        )
        location = f"{site.canonical_identifier}{template}"
        if row.method != "ANY":
            self.state["endpoints"].pop(f"ANY {location}", None)
        self.state["endpoints"][f"{row.method} {location}"] = {
            "basis": row.basis,
            "status": row.response_status,
            "authentication": row.authentication,
        }

    def _observed(self, site: Asset, evidence: Evidence, response: Response, source: str) -> None:
        self._endpoint(
            site,
            evidence,
            "GET",
            response.url.path,
            "observed",
            source,
            parameter_names(response.url.query),
            response_status=response.status,
            content_type=response.headers.get("content-type", "").split(";")[0][:100],
            # One unauthenticated 200 does not prove that authentication is absent.
            authentication="observed" if response.status == 401 else "not_observed",
        )

    def _technologies(self, site: Asset, evidence: Evidence, page: PageSignals) -> None:
        for match in fingerprint(page):
            upsert_technology(self.db, site, evidence, match)
            key = f"{site.canonical_identifier} {match.product} [{match.rule_id}]"
            self.state["technologies"][key] = {"version": match.version or "unknown"}

    def _references(self, site: Asset, evidence: Evidence, base: str, refs: list[str], kind: str) -> None:
        own = parse_url(base).host
        for ref in refs:
            url = parsers.resolve(base, ref)
            try:
                host = parse_url(url).host if url else own
            except InvalidTarget:
                continue
            if host == own:
                continue
            target = self._asset(
                "external_host",
                host,
                evidence,
                {},
                confidence="Medium",
                live=False,
                ownership_status="third_party_candidate",
            )
            upsert_relationship(self.db, site, target, evidence, kind=kind, basis="observed", confidence="Medium")
            self.state["relationships"][f"{site.canonical_identifier} {kind} {host}"] = {"basis": "observed"}

    def _dns(self, name: str, server: str) -> None:
        result = self.client.lookup(name, server)
        if result is None:
            return
        lines = [f"Status: {result.status}", *(f"CNAME {c}" for c in result.cname)]
        lines += [f"{kind} {value}" for kind, values in result.records.items() for value in values]
        evidence = save_evidence(
            self.db,
            organisation_id=self.job.organisation_id,
            scan_job_id=self.job.id,
            evidence_type="dns_response",
            source_name="scan:dns_response",
            source_reference=f"dns:{name}",
            collector="kavachsetu-scanner/0.1",
            source_class=self.source_class,
            content="\n".join(lines),
            at=utcnow(),
        )
        attributes: dict[str, Any] = {k.lower(): sorted(v) for k, v in result.records.items()}
        if result.cname:
            # A resolver failure says nothing about the target, so it is not called dangling.
            answered = result.status in ("NOERROR", "NXDOMAIN")
            attributes |= {"cname": result.cname[-1], "cname_resolves": result.resolves if answered else None}
        attributes["dns_status"] = result.status
        kind = "domain" if name.count(".") <= 1 else "subdomain"
        asset = self._asset(
            kind, name, evidence, attributes, ownership_status="attributed", ownership_confidence="High"
        )
        targets = [(c, "alias_of") for c in result.cname]
        targets += [(v, "mail_handled_by") for v in result.records.get("MX", [])]
        targets += [(v, "dns_served_by") for v in result.records.get("NS", [])]
        for host, relation in targets:
            if host == name or any(host_matches(host, h["host"], True) for h in self.scope.hosts):
                continue
            other = self._asset(
                "external_host", host, evidence, {}, live=False, ownership_status="third_party_candidate"
            )
            upsert_relationship(self.db, asset, other, evidence, kind=relation, basis="observed", confidence="High")
            self.state["relationships"][f"{name} {relation} {host}"] = {"basis": "observed"}
        self.db.commit()
        self.client.event("progress", f"DNS {name}: {result.status}, {sum(map(len, result.records.values()))} records")

    # --- pipeline ----------------------------------------------------------------------------

    def _scan_site(self, root: str) -> None:
        response = self.client.fetch(root, "http_metadata")
        if response is None:
            self.client.event("unreachable", f"No usable response from {root}")
            return
        origin = response.url.origin
        page = parsers.parse_html(response.text)
        evidence = self._evidence("http_response", response, response.text[:3000])
        site = self._asset(
            "web_application",
            origin,
            evidence,
            {
                "status": response.status,
                "title": page.title,
                "content_type": response.headers.get("content-type", ""),
                "server": response.headers.get("server", ""),
                "missing_security_headers": self._missing_headers(response),
                "scripts_without_integrity": self._loose_scripts(response, page),
            },
            ownership_status="attributed",
            ownership_confidence="High",
        )
        if response.url.scheme == "https":
            self._tls(site, root)
        address = self._asset(
            "ip_address",
            response.ip,
            evidence,
            {"family": 6 if ":" in response.ip else 4},
            ownership_status="attributed",
            ownership_confidence="High",
        )
        upsert_relationship(self.db, site, address, evidence, kind="hosted_on", basis="observed", confidence="High")
        if site.environment_basis != "analyst":
            label = classify_environment(response.url.host, page.title, page.text)
            site.environment, site.environment_confidence = label["environment"], label["confidence"]
            site.environment_signals = label["signals"]
            site.environment_basis = "inferred" if label["signals"] else "unknown"
        self.db.commit()
        self.client.event("progress", f"Identified {origin} ({page.title or 'no title'})")

        fallback = digest(response.text)
        disallowed = self._robots(origin)
        scripts, seen = self._crawl(site, response, page, evidence, fallback, disallowed)
        inferred, specs = self._scripts(site, scripts)
        if "endpoint_verification" in self.categories:
            specs += [p for p in LAB_SPEC_PATHS if p not in specs]
            self._verify(site, origin, inferred - seen, fallback)
        for path in specs[:10]:
            self._spec(site, origin + path)
        mark_conflicts(self.db, site.id, self.started)
        self.db.commit()

    @staticmethod
    def _missing_headers(response: Response) -> list[str]:
        expected = [h for h in EXPECTED_HEADERS if h not in response.headers]
        # HSTS has no meaning on plain HTTP, so its absence there is not an observation.
        return [h for h in expected if h != "strict-transport-security" or response.url.scheme == "https"]

    def _tls(self, site: Asset, url: str) -> None:
        obs = self.client.probe_tls(url)
        if obs is None:
            return
        lines = [
            f"TLS: {obs.host}:{obs.port}",
            f"Protocol: {obs.tls_version}",
            f"Cipher: {obs.cipher_name} ({obs.cipher_bits} bits)",
            f"Verified: {obs.verified}",
            f"SHA-256: {obs.sha256_fingerprint}",
        ]
        if obs.issuer_cn:
            lines.append(f"Issuer: {obs.issuer_cn}")
        if obs.not_after:
            lines.append(f"Valid until: {obs.not_after}")
        if obs.verify_error:
            lines.append(f"Verify error: {obs.verify_error}")
        evidence = save_evidence(
            self.db,
            organisation_id=self.job.organisation_id,
            scan_job_id=self.job.id,
            evidence_type="tls_certificate",
            source_name="scan:tls_certificate",
            source_reference=f"tls://{obs.host}:{obs.port}",
            collector="kavachsetu-scanner/0.1",
            source_class=self.source_class,
            content="\n".join(lines),
            at=utcnow(),
        )
        site.attributes = site.attributes | {
            "tls_version": obs.tls_version,
            "tls_cipher": obs.cipher_name,
            "tls_verified": obs.verified,
        }
        ident = f"serial:{obs.serial_number}" if obs.serial_number else f"sha256:{obs.sha256_fingerprint}"
        cert_attrs: dict[str, Any] = {
            "tls_version": obs.tls_version,
            "cipher": obs.cipher_name,
            "verified": obs.verified,
            "sha256": obs.sha256_fingerprint,
        }
        if obs.issuer_cn:
            cert_attrs["issuer"] = obs.issuer_cn
        if obs.not_before:
            cert_attrs["not_before"] = obs.not_before
        if obs.not_after:
            cert_attrs["not_after"] = obs.not_after
        if obs.san_names:
            cert_attrs["names"] = obs.san_names
        if obs.verify_error:
            cert_attrs["verify_error"] = obs.verify_error
        cert = self._asset(
            "certificate",
            ident,
            evidence,
            cert_attrs,
            display_name=obs.subject_cn or obs.host,
            ownership_status="attributed",
            ownership_confidence="High" if obs.verified else "Medium",
        )
        upsert_relationship(
            self.db, site, cert, evidence, kind="serves_certificate", basis="observed", confidence="High"
        )
        self.state["relationships"][f"{site.canonical_identifier} serves_certificate {ident}"] = {"basis": "observed"}
        self.db.commit()

    @staticmethod
    def _loose_scripts(response: Response, page: parsers.Page) -> list[str]:
        hosts = set()
        for source in page.unprotected_scripts:
            url = parsers.resolve(response.url.url, source)
            try:
                host = parse_url(url).host if url else response.url.host
            except InvalidTarget:
                continue
            if host != response.url.host:
                hosts.add(host)
        return sorted(hosts)

    def _robots(self, origin: str) -> list[str]:
        response = self.client.fetch(origin + "/robots.txt", "http_metadata")
        if response is None or response.status != 200 or "html" in response.headers.get("content-type", ""):
            return []
        self._evidence("robots_txt", response, response.text[:2000])
        rules = [
            line.split(":", 1)[1].strip() for line in response.text.splitlines() if line.lower().startswith("disallow:")
        ]
        return [r for r in rules if r.startswith("/")]

    def _crawl(
        self,
        site: Asset,
        first: Response,
        page: parsers.Page,
        evidence: Evidence,
        fallback: str,
        disallowed: list[str],
    ) -> tuple[list[str], set[str]]:
        scripts: dict[str, None] = {}
        seen = {first.url.path}
        queue = deque([(first, page, evidence, 0)])
        fetched = 0
        while queue:
            response, page, evidence, depth = queue.popleft()
            base, prefix = response.url.url, response.url.origin + "/"
            self._observed(site, evidence, response, "crawl")
            absolute = [u for s in page.scripts if (u := parsers.resolve(base, s))]
            signals = PageSignals(response.headers, response.text, response.text, absolute)
            self._technologies(site, evidence, signals)
            self._references(site, evidence, base, page.scripts, "references_script")
            self._references(site, evidence, base, page.resources, "references_resource")
            self._references(site, evidence, base, page.links, "links_to")
            scripts |= {u: None for u in absolute if u.startswith(prefix)}
            for method, action, names in page.forms:
                target = parsers.resolve(base, action or base)
                if target and target.startswith(prefix):
                    try:
                        form_path = parse_url(target).path
                    except InvalidTarget:
                        continue
                    self._endpoint(site, evidence, method[:10], form_path, "inferred", "form", names)
            self.db.commit()
            if depth >= self.scope.max_depth:
                continue
            for link in page.links:
                url = parsers.resolve(base, link)
                if not url or not url.startswith(prefix) or fetched >= MAX_PAGES:
                    continue
                try:
                    path = parse_url(url).path
                except InvalidTarget:
                    continue
                if path in seen or any(path.startswith(rule) for rule in disallowed):
                    continue
                seen.add(path)
                fetched += 1
                reply = self.client.fetch(url, "crawl")
                if reply is None or reply.url.origin != first.url.origin or digest(reply.text) == fallback:
                    continue
                proof = self._evidence("http_response", reply, reply.text[:1500])
                is_html = "html" in reply.headers.get("content-type", "")
                parsed = parsers.parse_html(reply.text) if is_html else parsers.Page()
                queue.append((reply, parsed, proof, depth + 1))
        return list(scripts), seen

    def _scripts(self, site: Asset, scripts: list[str]) -> tuple[set[str], list[str]]:
        inferred: set[str] = set()
        specs: list[str] = []
        for url in scripts[:MAX_SCRIPTS]:
            response = self.client.fetch(url, "js_parse")
            if response is None or response.status != 200:
                continue
            paths = parsers.extract_js_paths(response.text)
            specs += parsers.extract_spec_paths(response.text)
            signals = PageSignals(body=response.text)
            if paths or fingerprint(signals):
                listing = "API-like string literals found in this script:\n" + "\n".join(paths)
                evidence = self._evidence("script_routes", response, listing)
                for path in paths:
                    self._endpoint(site, evidence, "ANY", path, "inferred", "javascript")
                self._technologies(site, evidence, signals)
                inferred |= set(paths)
            self.db.commit()
            self.client.event("progress", f"Parsed {response.url.path}: {len(paths)} inferred routes")
        return inferred, list(dict.fromkeys(specs))

    def _verify(self, site: Asset, origin: str, paths: set[str], fallback: str) -> None:
        """Lab only: one GET per inferred route. The app's catch-all page does not count as a route."""
        candidates = sorted(p for p in paths if "{" not in p)[:MAX_VERIFY]
        confirmed = 0
        for path in candidates:
            response = self.client.fetch(origin + path, "endpoint_verification")
            if response is None or response.status == 404 or digest(response.text) == fallback:
                continue
            evidence = self._evidence("endpoint_check", response, response.text[:800])
            if response.status < 500:
                self._observed(site, evidence, response, "lab_verification")
                confirmed += 1
            self._technologies(site, evidence, PageSignals(response.headers, "", response.text))
            self.db.commit()
        self.client.event("progress", f"Lab verification confirmed {confirmed} of {len(candidates)} routes")

    def _spec(self, site: Asset, url: str) -> None:
        response = self.client.fetch(url, "api_spec")
        if response is None or response.status != 200:
            return
        text = response.text
        if response.url.path.endswith(".js"):
            text = parsers.embedded_swagger(text)
        try:
            operations = parsers.parse_openapi(text)
        except parsers.SpecError:
            return
        evidence = self._evidence("api_specification", response, text[:5000])
        reference = redact_url(response.url.url)
        for op in operations:
            self._endpoint(
                site,
                evidence,
                op["method"],
                op["path"],
                "documented",
                "openapi",
                op["parameters"],
                api_type="REST",
                api_version=op["version"],
                authentication=op["authentication"],
                documentation_reference=reference[:1000],
            )
        self.db.commit()
        self.client.event("progress", f"Imported {len(operations)} documented operations from {reference}")


def run_job(db: Session, job: ScanJob, **client_options: Any) -> None:
    """Execute one claimed job and always leave it in a terminal state."""
    scope = db.get_one(Scope, job.scope_id)
    client = GuardedClient(db, job, scope, **client_options)
    scanner = Scanner(db, job, scope, client)
    partial = True
    try:
        scanner.run()
        if scanner.state["assets"]:
            status, reason, partial = "completed", "", False
        else:
            status, reason = "failed", "NO_RESPONSE: no approved target returned a usable response"
    except JobStopped as stop:
        db.rollback()
        status, reason = stop.status, f"{stop.code}: {stop.reason}"
    except Exception as exc:  # noqa: BLE001 - the job record must never be left running
        db.rollback()
        log.exception("scan failed", extra={"job_id": job.id})
        status, reason = "failed", f"INTERNAL_ERROR: {type(exc).__name__}"
    finally:
        client.close()
    snapshot = record_snapshot(db, job, scanner.state, partial=partial)
    job.status, job.stop_reason, job.finished_at = status, reason, utcnow()
    job.result = {
        "assets": len(scanner.state["assets"]),
        "endpoints": len(scanner.state["endpoints"]),
        "technologies": len(scanner.state["technologies"]),
        "external_references": len(scanner.state["relationships"]),
        "changes": len(snapshot.changes),
        "partial": partial,
    }
    client.event(status, reason or "Scan finished")
