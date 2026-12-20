"""Passive importers. They parse documents supplied by an operator and never open a network connection."""

import csv
import io
import ipaddress
import json
from datetime import UTC, date, datetime, time, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import utcnow
from .discovery.parsers import SpecError, parse_openapi
from .intel.correlate import refang
from .models import Asset, Organisation, ScanEvent, ScanJob, ThreatIndicator, new_id
from .normalise import InvalidTarget, normalise_host, parse_ip, parse_url, path_template, redact_url
from .redaction import redact
from .store import save_evidence, upsert_asset, upsert_endpoint, upsert_relationship

Confidence = Literal["High", "Medium", "Low", "Unverified"]
HOST_TYPES = {"domain", "subdomain"}


class ImportRejected(ValueError):
    """The document cannot be imported; nothing was written."""


class SeedRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["domain", "subdomain", "web_application", "mobile_application", "third_party"]
    value: str = Field(min_length=1, max_length=500)
    description: str = Field("", max_length=1000)
    source_name: str = Field(min_length=3, max_length=200)
    source_url: str = Field(min_length=8, max_length=1000)
    collected_on: date
    source_reliability: Literal["authoritative", "reliable", "unassessed"] = "unassessed"
    confidence: Confidence = "Unverified"
    # Only these relationship kinds can be asserted by a public document.
    related_to: str | None = Field(None, max_length=500)

    @field_validator("source_url")
    @classmethod
    def _source(cls, value: str) -> str:
        if not value.startswith(("https://", "http://", "fixture:")):
            raise ValueError("must be an http(s) URL or fixture: reference")
        return value

    @field_validator("collected_on")
    @classmethod
    def _not_future(cls, value: date) -> date:
        if value > utcnow().date():
            raise ValueError("collection date is in the future")
        return value


class SeedDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset: str = Field(min_length=3, max_length=200)
    source_class: Literal["PUBLIC_SOURCE", "SIMULATED"]
    records: list[dict[str, Any]] = Field(min_length=1, max_length=2000)


def _load(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ImportRejected("The file is not valid JSON") from exc


def _job(db: Session, org: Organisation, actor: str, result: dict[str, Any]) -> ScanJob:
    """Passive imports appear in job history with zero requests and no scope."""
    now = utcnow()
    job = ScanJob(
        id=new_id(),
        organisation_id=org.id,
        scope_id=None,
        profile="PASSIVE_IMPORT",
        status="completed",
        requested_by=actor,
        started_at=now,
        finished_at=now,
        result=result,
        synthetic_lab=org.data_mode == "LOCAL_LAB",
    )
    db.add(job)
    db.flush()
    return job


def _finish(db: Session, job: ScanJob, result: dict[str, Any]) -> dict[str, Any]:
    job.result = result
    summary = f"Imported {result['imported']} records, rejected {len(result['rejected'])}. No traffic was sent."
    db.add(ScanEvent(scan_job_id=job.id, kind="completed", message=summary))
    return {"job_id": job.id, **result}


def _identifier(kind: str, value: str) -> str:
    if kind in HOST_TYPES:
        if parse_ip(value):
            raise InvalidTarget("An IP address is not a domain")
        return normalise_host(value)
    if kind == "web_application":
        return parse_url(value).origin
    return " ".join(value.split())


def import_seed(db: Session, org: Organisation, text: str, actor: str) -> dict[str, Any]:
    try:
        document = SeedDocument.model_validate(_load(text))
    except ValidationError as exc:
        first = exc.errors()[0]
        raise ImportRejected(f"{'.'.join(map(str, first['loc']))}: {first['msg']}") from exc
    if org.data_mode != "PUBLIC_SEED" and document.source_class == "PUBLIC_SOURCE":
        raise ImportRejected("Public-source records belong in a public seed workspace")

    job = _job(db, org, actor, {})
    rejected: list[dict[str, Any]] = []
    assets: dict[str, Asset] = {}
    links: list[tuple[SeedRecord, Asset, Any]] = []
    for index, raw in enumerate(document.records):
        try:
            record = SeedRecord.model_validate(raw)
            identifier = _identifier(record.type, record.value)
        except ValidationError as exc:
            first = exc.errors()[0]
            reason = f"{'.'.join(map(str, first['loc']))}: {first['msg']}"
            rejected.append({"index": index, "reason": reason})
            continue
        except InvalidTarget as exc:
            rejected.append({"index": index, "reason": str(exc)})
            continue
        at = datetime.combine(record.collected_on, time(), UTC)
        evidence = save_evidence(
            db,
            organisation_id=org.id,
            scan_job_id=job.id,
            evidence_type="public_seed_record",
            source_name=record.source_name,
            source_reference=record.source_url,
            collector="seed-import/0.1",
            source_class=document.source_class,
            content=record.model_dump_json(indent=2),
            at=at,
        )
        asset = upsert_asset(
            db,
            organisation_id=org.id,
            asset_type=record.type,
            identifier=identifier,
            evidence=evidence,
            attributes={
                "description": record.description,
                "source_reliability": record.source_reliability,
                "collection": "manual",
            },
            confidence=record.confidence,
            ownership_status="third_party_candidate" if record.type == "third_party" else "candidate",
            ownership_confidence=record.confidence,
        )
        assets[identifier] = asset
        if record.related_to:
            links.append((record, asset, evidence))
    for record, asset, evidence in links:
        target = assets.get((record.related_to or "").strip().lower())
        if target and target.id != asset.id:
            upsert_relationship(
                db, asset, target, evidence, kind="related_to", basis="observed", confidence=record.confidence
            )
    if not assets:
        raise ImportRejected("No valid records: " + "; ".join(r["reason"] for r in rejected[:3]))
    return _finish(
        db,
        job,
        {
            "dataset": document.dataset,
            "imported": len(document.records) - len(rejected),
            "rejected": rejected,
        },
    )


def _ct_time(value: Any) -> datetime:
    parsed = datetime.fromisoformat(str(value))
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def import_certificates(db: Session, org: Organisation, text: str, actor: str) -> dict[str, Any]:
    """Certificate Transparency JSON in crt.sh export format, downloaded separately by an analyst.

    A name on a certificate is a lead. It never becomes an attributed asset by itself.
    """
    rows = _load(text)
    if not isinstance(rows, list) or not rows or len(rows) > 5000:
        raise ImportRejected("Expected a JSON list of 1 to 5000 certificate entries")
    job = _job(db, org, actor, {})
    source_class = "PUBLIC_SOURCE" if org.data_mode == "PUBLIC_SEED" else "SIMULATED"
    rejected, imported = [], 0
    for index, row in enumerate(rows):
        try:
            names = {n.strip().lower() for n in str(row["name_value"]).splitlines() if n.strip()}
            not_before, not_after = _ct_time(row["not_before"]), _ct_time(row["not_after"])
            serial = str(row.get("serial_number") or row["id"])[:100]
            issuer = str(row["issuer_name"])[:300]
        except (KeyError, TypeError, ValueError):
            rejected.append({"index": index, "reason": "Missing or malformed certificate fields"})
            continue
        evidence = save_evidence(
            db,
            organisation_id=org.id,
            scan_job_id=job.id,
            evidence_type="certificate_transparency",
            source_name="Certificate Transparency export",
            source_reference=f"crt.sh id {row.get('id', 'unknown')}",
            collector="ct-import/0.1",
            source_class=source_class,
            content=json.dumps(
                {"names": sorted(names), "issuer": issuer, "serial": serial}
                | {"not_before": not_before.isoformat(), "not_after": not_after.isoformat()},
                indent=2,
            ),
            at=utcnow(),
        )
        certificate = upsert_asset(
            db,
            organisation_id=org.id,
            asset_type="certificate",
            identifier=f"serial:{serial}",
            evidence=evidence,
            attributes={
                "issuer": issuer,
                "names": sorted(names)[:100],
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
            },
            confidence="Medium",
            display_name=str(row.get("common_name") or sorted(names)[0])[:500],
        )
        imported += 1
        for name in sorted(names)[:200]:
            try:
                host = normalise_host(name.removeprefix("*."))
            except InvalidTarget:
                continue
            if parse_ip(host):
                continue
            target = upsert_asset(
                db,
                organisation_id=org.id,
                asset_type="domain" if host.count(".") == 1 else "subdomain",
                identifier=host,
                evidence=evidence,
                attributes={"seen_on_certificate": True},
                confidence="Low",
            )
            upsert_relationship(
                db,
                certificate,
                target,
                evidence,
                kind="certificate_names",
                basis="observed",
                confidence="Medium",
            )
    if not imported:
        raise ImportRejected("No valid certificate entries were found")
    return _finish(db, job, {"dataset": "Certificate Transparency", "imported": imported, "rejected": rejected})


def import_openapi(db: Session, org: Organisation, asset: Asset, text: str, actor: str) -> dict[str, Any]:
    """Attach documented operations from a supplied OpenAPI/Swagger JSON file to a web application."""
    try:
        operations = parse_openapi(text)
    except SpecError as exc:
        raise ImportRejected(str(exc)) from exc
    if not operations:
        raise ImportRejected("The specification documents no operations")
    job = _job(db, org, actor, {})
    evidence = save_evidence(
        db,
        organisation_id=org.id,
        scan_job_id=job.id,
        evidence_type="api_specification",
        source_name="Supplied API specification",
        source_reference=f"Uploaded for {asset.canonical_identifier}",
        collector="openapi-import/0.1",
        source_class=asset.source_class,
        content=text,
        at=utcnow(),
    )
    for op in operations:
        upsert_endpoint(
            db,
            asset,
            evidence,
            method=op["method"],
            path=path_template(op["path"]),
            basis="documented",
            source="openapi_upload",
            parameters=op["parameters"],
            api_type="REST",
            api_version=op["version"],
            authentication=op["authentication"],
            documentation_reference="Uploaded specification",
        )
    return _finish(db, job, {"dataset": "API specification", "imported": len(operations), "rejected": []})


# --- threat indicators and networks ---------------------------------------------------------------------

CATEGORIES = (
    "phishing", "malicious_domain", "malicious_ip", "malware_infrastructure", "extortion_claim",
    "credential_exposure_alert", "vendor_incident",
)  # fmt: skip
CLAIMS = ("unverified_claim", "reported_incident", "provider_alert", "confirmed_by_source")


class IndicatorRecord(BaseModel):
    """Metadata only. There is deliberately no field for credentials or leaked content."""

    model_config = ConfigDict(extra="forbid")
    type: Literal["domain", "ip", "url", "certificate"]
    value: str = Field(min_length=2, max_length=1000)
    category: Literal[CATEGORIES]  # type: ignore[valid-type]
    claim_status: Literal[CLAIMS] = "unverified_claim"  # type: ignore[valid-type]
    confidence: Confidence = "Low"
    reference: str = Field(min_length=3, max_length=1000)
    first_seen: date
    last_seen: date
    expires: date | None = None
    handling: Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER"] = "TLP:CLEAR"
    tags: list[str] = Field(default_factory=list, max_length=20)


class IndicatorDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_name: str = Field(min_length=3, max_length=200)
    source_class: Literal["PUBLIC_SOURCE", "SIMULATED", "PROVIDER"]
    indicators: list[dict[str, Any]] = Field(min_length=1, max_length=5000)


DEFAULT_EXPIRY = {"ip": 30, "url": 30, "domain": 90, "certificate": 180}


def _misp(document: dict[str, Any]) -> dict[str, Any]:
    """Translate one MISP event. Attribute types outside this list are reported as rejected."""
    event = document["Event"]
    kinds = {"domain": "domain", "hostname": "domain", "ip-dst": "ip", "ip-src": "ip", "url": "url",
             "x509-fingerprint-sha1": "certificate"}  # fmt: skip
    category = {"domain": "malicious_domain", "ip": "malicious_ip", "url": "malware_infrastructure"}
    out = []
    for item in event.get("Attribute", []):
        kind = kinds.get(item.get("type", ""), str(item.get("type")))
        seen = datetime.fromtimestamp(int(item.get("timestamp", 0)), UTC).date().isoformat()
        out.append({
            "type": kind, "value": item.get("value", ""), "category": category.get(kind, "malware_infrastructure"),
            "claim_status": "provider_alert", "confidence": "Medium" if item.get("to_ids") else "Low",
            "reference": f"MISP event {event.get('uuid', 'unknown')}", "first_seen": seen, "last_seen": seen,
        })  # fmt: skip
    name = str(event.get("Orgc", {}).get("name", "unknown"))
    return {"source_name": f"MISP: {name}", "source_class": "PUBLIC_SOURCE", "indicators": out}


def _urlhaus_json(document: dict[str, Any]) -> dict[str, Any]:
    """Translate a URLhaus JSON export (`urls` array) into KavachSetu indicator metadata."""
    out = []
    for item in document.get("urls", []):
        if not isinstance(item, dict) or not item.get("url"):
            continue
        raw_date = str(item.get("date_added") or item.get("dateadded") or "")[:10]
        try:
            seen = date.fromisoformat(raw_date).isoformat()
        except ValueError:
            seen = utcnow().date().isoformat()
        last = str(item.get("last_online") or "")[:10]
        try:
            last_seen = date.fromisoformat(last).isoformat()
        except ValueError:
            last_seen = seen
        tags = [str(t)[:60] for t in (item.get("tags") or []) if t] if isinstance(item.get("tags"), list) else []
        out.append(
            {
                "type": "url",
                "value": str(item["url"]),
                "category": "malware_infrastructure",
                "claim_status": "reported_incident",
                "confidence": "Medium",
                "reference": str(item.get("urlhaus_reference") or "https://urlhaus.abuse.ch/"),
                "first_seen": seen,
                "last_seen": last_seen,
                "tags": tags[:20],
            }
        )
    return {"source_name": "URLhaus", "source_class": "PUBLIC_SOURCE", "indicators": out}


def _urlhaus_csv(text: str) -> dict[str, Any] | None:
    """Translate a URLhaus CSV export into indicator metadata, or return None if not URLhaus CSV."""
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    if not lines or "urlhaus_link" not in lines[0]:
        return None
    header = [h.strip().strip('"') for h in lines[0].split(",")]
    reader = csv.DictReader(io.StringIO("\n".join([",".join(header), *lines[1:]])))
    items = []
    for row in reader:
        raw_tags = (row.get("tags") or "").strip()
        tags = [t.strip() for t in raw_tags.split(",") if t.strip() and t.strip().lower() != "none"]
        items.append(
            {
                "url": row.get("url", ""),
                "dateadded": row.get("dateadded", ""),
                "last_online": row.get("last_online", ""),
                "urlhaus_reference": row.get("urlhaus_link", ""),
                "tags": tags,
            }
        )
    return _urlhaus_json({"urls": items})


def import_indicators(db: Session, org: Organisation, text: str, actor: str) -> dict[str, Any]:
    raw: Any = _urlhaus_csv(text)
    if raw is None:
        raw = _load(text)
    try:
        if isinstance(raw, dict) and "Event" in raw:
            raw = _misp(raw)
        elif isinstance(raw, dict) and isinstance(raw.get("urls"), list):
            raw = _urlhaus_json(raw)
        document = IndicatorDocument.model_validate(raw)
    except (ValidationError, KeyError, TypeError, ValueError) as exc:
        detail = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else "malformed MISP event"
        raise ImportRejected(f"Not an indicator file: {detail}") from exc
    if org.data_mode == "PUBLIC_SEED" and document.source_class == "SIMULATED":
        raise ImportRejected("Simulated indicators cannot be mixed with public records")
    job = _job(db, org, actor, {})
    rejected: list[dict[str, Any]] = []
    good = 0
    for index, item in enumerate(document.indicators):
        try:
            record = IndicatorRecord.model_validate(item)
            value = refang(record.value)
            if record.type == "domain":
                value = normalise_host(value)
            elif record.type == "ip":
                address = parse_ip(value)
                if address is None:
                    raise InvalidTarget("Not an IP address")
                value = str(address)
            elif record.type == "url":
                value = redact_url(parse_url(value).url)
            else:
                value = value.lower().replace(":", "")
        except ValidationError as exc:
            first = exc.errors()[0]
            rejected.append({"index": index, "reason": f"{'.'.join(map(str, first['loc']))}: {first['msg']}"})
            continue
        except InvalidTarget as exc:
            rejected.append({"index": index, "reason": str(exc)})
            continue
        first_seen, last_seen = (datetime.combine(d, time(), UTC) for d in (record.first_seen, record.last_seen))
        expires = (
            datetime.combine(record.expires, time(), UTC)
            if record.expires
            else last_seen + timedelta(days=DEFAULT_EXPIRY[record.type])
        )
        row = db.scalar(
            select(ThreatIndicator).where(
                ThreatIndicator.organisation_id == org.id,
                ThreatIndicator.source_name == document.source_name,
                ThreatIndicator.indicator_type == record.type,
                ThreatIndicator.value == value,
            )
        )
        if row is None:
            row = ThreatIndicator(
                organisation_id=org.id, source_name=document.source_name, indicator_type=record.type, value=value,
                first_seen_at=first_seen, last_seen_at=last_seen, expires_at=expires, source_reference="",
                source_class=document.source_class, category=record.category, claim_status=record.claim_status,
                confidence=record.confidence,
            )  # fmt: skip
            db.add(row)
        row.first_seen_at, row.last_seen_at = (
            min(row.first_seen_at, first_seen),
            max(row.last_seen_at, last_seen),
        )
        row.expires_at = max(row.expires_at, expires)
        row.category, row.claim_status = record.category, record.claim_status
        row.confidence, row.handling = record.confidence, record.handling
        row.source_reference, row.tags = redact(record.reference)[0], [redact(t)[0][:60] for t in record.tags]
        db.flush()
        good += 1
    if not good:
        raise ImportRejected("No valid indicators: " + "; ".join(r["reason"] for r in rejected[:3]))
    return _finish(db, job, {"dataset": document.source_name, "imported": good, "rejected": rejected})


class NetworkRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prefix: str
    asn: int = Field(ge=1, le=4_294_967_295)
    as_name: str = Field(min_length=1, max_length=200)
    provider_kind: Literal["cloud", "cdn", "hosting", "isp", "enterprise", "unknown"] = "unknown"
    source_url: str = Field(min_length=8, max_length=1000)
    collected_on: date


def import_networks(db: Session, org: Organisation, text: str, actor: str) -> dict[str, Any]:
    """Add ASN facts to IP addresses that are already stored. It never creates addresses from a range."""
    rows = _load(text)
    if not isinstance(rows, list) or not 0 < len(rows) <= 5000:
        raise ImportRejected("Expected a JSON list of 1 to 5000 network records")
    job = _job(db, org, actor, {})
    networks, rejected = [], []
    for index, row in enumerate(rows):
        try:
            record = NetworkRecord.model_validate(row)
            networks.append((ipaddress.ip_network(record.prefix), record))
        except ValueError as exc:
            detail = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else str(exc)
            rejected.append({"index": index, "reason": detail})
    updated = 0
    addresses = select(Asset).where(Asset.organisation_id == org.id, Asset.asset_type == "ip_address")
    for asset in db.scalars(addresses):
        ip = ipaddress.ip_address(asset.canonical_identifier)
        hits = [(net, r) for net, r in networks if ip.version == net.version and ip in net]
        if not hits:
            continue
        net, record = max(hits, key=lambda h: h[0].prefixlen)
        evidence = save_evidence(
            db, organisation_id=org.id, scan_job_id=job.id, evidence_type="network_registry",
            source_name="Network registry import", source_reference=record.source_url, collector="network-import/0.1",
            source_class=asset.source_class, content=record.model_dump_json(indent=2), at=utcnow(),
        )  # fmt: skip
        upsert_asset(
            db, organisation_id=org.id, asset_type="ip_address", identifier=asset.canonical_identifier,
            evidence=evidence, confidence="Medium",
            attributes={
                "asn": record.asn, "as_name": record.as_name, "prefix": str(net), "provider_kind": record.provider_kind,
                "shared_hosting": record.provider_kind in ("cloud", "cdn", "hosting"),
            },
        )  # fmt: skip
        updated += 1
    if not networks:
        raise ImportRejected("No valid network records")
    return _finish(db, job, {"dataset": "Network registry", "imported": updated, "rejected": rejected})


class DnsRecordInput(BaseModel):
    """One passively obtained DNS record (never resolved live during import)."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=253)
    record_type: Literal["A", "AAAA", "CNAME", "MX", "NS", "TXT"]
    value: str = Field(min_length=1, max_length=1000)
    cname_resolves: bool | None = None
    source_name: str = Field(min_length=3, max_length=200)
    source_url: str = Field(min_length=8, max_length=1000)
    collected_on: date
    confidence: Confidence = "Medium"

    @field_validator("source_url")
    @classmethod
    def _dns_source(cls, value: str) -> str:
        if not value.startswith(("https://", "http://", "fixture:")):
            raise ValueError("must be an http(s) URL or fixture: reference")
        return value


def import_dns_records(db: Session, org: Organisation, text: str, actor: str) -> dict[str, Any]:
    """Correlate passive DNS exports with candidate assets without sending any DNS query."""
    rows = _load(text)
    if not isinstance(rows, list) or not 0 < len(rows) <= 5000:
        raise ImportRejected("Expected a JSON list of 1 to 5000 DNS records")
    job = _job(db, org, actor, {})
    source_class = "PUBLIC_SOURCE" if org.data_mode == "PUBLIC_SEED" else "SIMULATED"
    imported, rejected = 0, []
    for index, raw in enumerate(rows):
        try:
            record = DnsRecordInput.model_validate(raw)
            host = normalise_host(record.name)
            if parse_ip(host):
                raise InvalidTarget("DNS owner name must be a hostname, not an IP")
        except (ValidationError, InvalidTarget) as exc:
            detail = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else str(exc)
            rejected.append({"index": index, "reason": detail})
            continue
        at = datetime.combine(record.collected_on, time(), UTC)
        evidence = save_evidence(
            db,
            organisation_id=org.id,
            scan_job_id=job.id,
            evidence_type="dns_response",
            source_name=record.source_name,
            source_reference=record.source_url,
            collector="dns-import/0.1",
            source_class=source_class,
            content=record.model_dump_json(indent=2),
            at=at,
        )
        attrs: dict[str, Any] = {record.record_type.lower(): [redact(record.value)[0][:253]]}
        target_host = ""
        if record.record_type in ("CNAME", "MX", "NS"):
            try:
                target_host = normalise_host(record.value.rstrip("."))
            except InvalidTarget:
                rejected.append({"index": index, "reason": f"Invalid {record.record_type} target"})
                continue
            attrs[record.record_type.lower()] = target_host if record.record_type == "CNAME" else [target_host]
            if record.record_type == "CNAME" and record.cname_resolves is not None:
                attrs["cname_resolves"] = record.cname_resolves
        elif record.record_type in ("A", "AAAA"):
            addr = parse_ip(record.value)
            if addr is None:
                rejected.append({"index": index, "reason": "Invalid IP address value"})
                continue
            attrs[record.record_type.lower()] = [str(addr)]
            target_host = str(addr)

        asset = upsert_asset(
            db,
            organisation_id=org.id,
            asset_type="domain" if host.count(".") == 1 else "subdomain",
            identifier=host,
            evidence=evidence,
            attributes=attrs,
            confidence=record.confidence,
            live=False,
        )
        if record.record_type in ("A", "AAAA") and target_host:
            ip_asset = upsert_asset(
                db,
                organisation_id=org.id,
                asset_type="ip_address",
                identifier=target_host,
                evidence=evidence,
                attributes={"family": 6 if ":" in target_host else 4},
                confidence=record.confidence,
                live=False,
            )
            upsert_relationship(
                db, asset, ip_asset, evidence, kind="hosted_on", basis="observed", confidence=record.confidence
            )
        elif record.record_type in ("CNAME", "MX", "NS") and target_host and target_host != host:
            rel_kind = {"CNAME": "alias_of", "MX": "mail_handled_by", "NS": "dns_served_by"}[record.record_type]
            other = upsert_asset(
                db,
                organisation_id=org.id,
                asset_type="external_host",
                identifier=target_host,
                evidence=evidence,
                attributes={},
                confidence=record.confidence,
                live=False,
                ownership_status="third_party_candidate",
            )
            upsert_relationship(
                db, asset, other, evidence, kind=rel_kind, basis="observed", confidence=record.confidence
            )
        imported += 1
    if not imported:
        raise ImportRejected("No valid DNS records: " + "; ".join(str(r["reason"]) for r in rejected[:3]))
    return _finish(db, job, {"dataset": "Passive DNS export", "imported": imported, "rejected": rejected})
