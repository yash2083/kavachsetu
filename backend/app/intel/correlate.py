"""Rules for third parties, configuration observations and threat-indicator matches."""

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..normalise import parse_ip

# Suffix -> (provider, category). A match names the technical service, not a contract.
PROVIDERS: list[tuple[str, str, str]] = [
    ("cloudfront.net", "Amazon CloudFront", "CDN/WAF"),
    ("amazonaws.com", "Amazon Web Services", "Cloud provider"),
    ("azureedge.net", "Microsoft Azure CDN", "CDN/WAF"),
    ("azurewebsites.net", "Microsoft Azure", "Cloud provider"),
    ("cloudflare.com", "Cloudflare", "CDN/WAF"),
    ("akamaiedge.net", "Akamai", "CDN/WAF"),
    ("fastly.net", "Fastly", "CDN/WAF"),
    ("googleapis.com", "Google APIs", "External API provider"),
    ("gstatic.com", "Google static content", "CDN/WAF"),
    ("google-analytics.com", "Google Analytics", "Analytics"),
    ("googletagmanager.com", "Google Tag Manager", "Analytics"),
    ("jsdelivr.net", "jsDelivr", "Open-source CDN"),
    ("cdnjs.cloudflare.com", "cdnjs", "Open-source CDN"),
    ("unpkg.com", "unpkg", "Open-source CDN"),
    ("jquery.com", "jQuery CDN", "Open-source CDN"),
    ("razorpay.com", "Razorpay", "Payment gateway"),
    ("billdesk.com", "BillDesk", "Payment gateway"),
    ("salesforce.com", "Salesforce", "CRM"),
    ("force.com", "Salesforce", "CRM"),
    ("zendesk.com", "Zendesk", "Support"),
    ("freshdesk.com", "Freshdesk", "Support"),
    ("okta.com", "Okta", "Identity provider"),
    ("onmicrosoft.com", "Microsoft 365", "Identity provider"),
    ("hotjar.com", "Hotjar", "Analytics"),
    # Fictional services used by the synthetic demonstration workspace.
    ("paysetu.example", "PaySetu (fictional)", "Payment gateway"),
    ("kycbridge.example", "KYC Bridge (fictional)", "KYC/identity service"),
    ("crmcloud.example", "CRM Cloud (fictional)", "CRM"),
    ("edgecdn.example", "Edge CDN (fictional)", "CDN/WAF"),
    ("onboardly.example", "Onboardly (fictional)", "Customer onboarding SaaS"),
]
SHARED_CATEGORIES = {"CDN/WAF", "Cloud provider", "Open-source CDN"}


def provider_of(host: str) -> tuple[str, str] | None:
    for suffix, name, category in sorted(PROVIDERS, key=lambda p: -len(p[0])):
        if host == suffix or host.endswith("." + suffix):
            return name, category
    return None


# --- configuration observations -----------------------------------------------------------------

EXPECTED_HEADERS = {
    "strict-transport-security": "HTTP Strict Transport Security",
    "content-security-policy": "Content Security Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
}


@dataclass(frozen=True)
class Observation:
    key: str
    title: str
    severity: str
    confidence: str
    supports: str
    limits: str
    recommendation: str


def configuration_findings(asset_type: str, name: str, attributes: dict[str, Any], now: datetime) -> list[Observation]:
    found = []
    missing = attributes.get("missing_security_headers") or []
    if missing:
        labels = ", ".join(EXPECTED_HEADERS.get(h, h) for h in missing)
        found.append(
            Observation(
                "missing-security-headers",
                f"Security headers not sent: {labels}",
                "Low",
                "Medium",
                f"The start page response did not include: {', '.join(missing)}",
                "One response was read. A proxy or another page may set these headers.",
                "Set the missing headers at the web server or load balancer, then check again.",
            )
        )
    loose = attributes.get("scripts_without_integrity") or []
    if loose:
        found.append(
            Observation(
                "script-without-integrity",
                f"{len(loose)} third-party script{'s' if len(loose) > 1 else ''} loaded without an integrity check",
                "Medium",
                "High",
                f"Loaded without an integrity attribute from: {', '.join(loose)}",
                "This does not show that the provider or the script is compromised.",
                "Add Subresource Integrity, or host the script yourself.",
            )
        )
    if asset_type == "certificate" and attributes.get("not_after"):
        expiry = datetime.fromisoformat(attributes["not_after"])
        if expiry <= now:
            found.append(
                Observation(
                    "certificate-expired",
                    f"Certificate for {name} expired on {expiry:%d %b %Y}",
                    "Medium",
                    "Medium",
                    f"The certificate record ends on {expiry:%d %b %Y}",
                    "A newer certificate may already be in use. The record does not show what is served today.",
                    "Confirm which certificate is served and renew it if needed.",
                )
            )
    if attributes.get("cname") and attributes.get("cname_resolves") is False:
        found.append(
            Observation(
                "dangling-cname",
                f"{name} points to {attributes['cname']}, which does not resolve",
                "High",
                "Medium",
                "The alias exists, but its target returned no address",
                "This does not show that the target can be claimed. Do not try to register or claim it.",
                "Ask the DNS owner to confirm the record and remove it if it is unused.",
            )
        )
    tls_version = str(attributes.get("tls_version") or "")
    if tls_version in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3"):
        found.append(
            Observation(
                "weak-tls-version",
                f"Deprecated protocol negotiated on {name}: {tls_version}",
                "Medium",
                "High",
                f"The TLS handshake negotiated {tls_version}",
                "Protocol support was checked with one handshake only.",
                "Disable TLS 1.0/1.1 at the server or load balancer and require TLS 1.2 or 1.3.",
            )
        )
    return found


# --- threat indicators ------------------------------------------------------------------------------

_LOOKALIKE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})
# Generic words are too common in legitimate names to show impersonation on their own.
GENERIC = {
    "bank",
    "www",
    "online",
    "secure",
    "login",
    "mail",
    "example",
    "test",
    "com",
    "net",
    "india",
    "web",
    "app",
}


def refang(value: str) -> str:
    """Feeds often write hxxp://bad[.]example so that nobody opens it by accident."""
    value = value.strip().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    return re.sub(r"^hxxp", "http", value, flags=re.I)


def brand_tokens(domains: list[str]) -> set[str]:
    tokens = set()
    for domain in domains:
        for label in domain.split(".")[:-1]:
            if len(label) >= 5 and label not in GENERIC:
                tokens.add(label)
    return tokens


def _distance(a: str, b: str) -> int:
    """Edit distance where swapping two neighbouring letters counts once."""
    rows = [[i + j if not i * j else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            rows[i][j] = min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                rows[i][j] = min(rows[i][j], rows[i - 2][j - 2] + 1)
    return rows[-1][-1]


def lookalike(candidate: str, owned: list[str]) -> tuple[str, str] | None:
    """Return (owned domain, explanation) when a domain imitates an owned name."""
    if any(candidate == d or candidate.endswith("." + d) for d in owned):
        return None
    labels = candidate.split(".")[:-1]
    parts = {p for label in labels for p in re.split(r"[-_]", label)} | set(labels)
    for domain in owned:
        for brand in brand_tokens([domain]):
            for part in sorted(parts):
                if part == brand:
                    return domain, f"contains the name '{brand}' outside the owned domain {domain}"
                if part.translate(_LOOKALIKE) == brand.translate(_LOOKALIKE):
                    return domain, f"'{part}' swaps characters to look like '{brand}'"
                if len(brand) >= 6 and abs(len(part) - len(brand)) <= 1 and _distance(part, brand) == 1:
                    return domain, f"'{part}' is one edit away from '{brand}'"
    return None


def match_indicator(
    kind: str, value: str, asset_type: str, identifier: str, *, shared_hosting: bool
) -> tuple[str, str, str] | None:
    """Exact, explainable matches only. Returns (method, explanation, confidence)."""
    host = identifier
    if asset_type == "web_application":
        host = (
            identifier.split("://", 1)[-1].rsplit(":", 1)[0]
            if identifier.count(":") > 1
            else identifier.split("://")[-1]
        )
    if kind == "domain" and asset_type in ("domain", "subdomain", "external_host", "web_application") and host == value:
        return "exact_domain", f"The indicator names exactly {value}", "High"
    if kind == "url" and asset_type in ("web_application", "domain", "subdomain", "external_host"):
        target = re.sub(r"^https?://", "", value).split("/", 1)[0].split(":", 1)[0]
        if target == host:
            return "url_host", f"The reported URL is on {host}", "Medium"
    if kind == "ip" and asset_type == "ip_address" and parse_ip(value) == parse_ip(identifier):
        if shared_hosting:
            return (
                "shared_ip",
                f"{value} matches, but it belongs to shared hosting used by many customers",
                "Low",
            )
        return "exact_ip", f"The indicator names exactly {value}", "High"
    if kind == "certificate" and asset_type == "certificate" and identifier == f"serial:{value}":
        return "certificate_serial", "The certificate serial number is identical", "High"
    return None
