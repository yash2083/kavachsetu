"""TLS handshake and certificate metadata inspection (pure metadata, pinned IP only).

Connects strictly to the exact IP address approved by ScopeGuard while sending the original
hostname via SNI. Never sends exploit probes, downgrade scans, or cipher brute-force attempts.
"""

import hashlib
import socket
import ssl
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from ..normalise import ParsedUrl


@dataclass(frozen=True)
class TlsObservation:
    host: str
    port: int
    tls_version: str
    cipher_name: str
    cipher_bits: int
    verified: bool
    sha256_fingerprint: str
    serial_number: str = ""
    subject_cn: str = ""
    issuer_cn: str = ""
    not_before: str = ""
    not_after: str = ""
    san_names: list[str] = field(default_factory=list)
    verify_error: str = ""


def _parse_asn_date(raw: Any) -> str:
    if not raw or not isinstance(raw, str):
        return ""
    try:
        return datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC).isoformat()
    except ValueError:
        return ""


def _common_name(entries: Any) -> str:
    if not isinstance(entries, tuple):
        return ""
    for rdn in entries:
        for pair in rdn:
            if len(pair) == 2 and pair[0] == "commonName":
                return str(pair[1])[:200]
    return ""


def _sans(cert: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for kind, value in cert.get("subjectAltName") or ():
        if kind == "DNS" and isinstance(value, str):
            out.append(value.lower()[:253])
    return sorted(set(out))[:100]


def _handshake(target: ParsedUrl, pinned_ip: str, timeout: float, *, verify: bool) -> TlsObservation:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    family = socket.AF_INET6 if ":" in pinned_ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as raw:
        raw.settimeout(timeout)
        raw.connect((pinned_ip, target.port))
        with ctx.wrap_socket(raw, server_hostname=target.host) as tls:
            version = tls.version() or "unknown"
            cipher = tls.cipher() or ("", "", 0)
            der = tls.getpeercert(binary_form=True) or b""
            fingerprint = hashlib.sha256(der).hexdigest() if der else ""
            cert = tls.getpeercert() if verify else {}
            if not isinstance(cert, dict):
                cert = {}
            return TlsObservation(
                host=target.host,
                port=target.port,
                tls_version=version,
                cipher_name=str(cipher[0])[:100],
                cipher_bits=int(cipher[2] or 0),
                verified=verify,
                sha256_fingerprint=fingerprint,
                serial_number=str(cert.get("serialNumber", ""))[:100].lower(),
                subject_cn=_common_name(cert.get("subject")),
                issuer_cn=_common_name(cert.get("issuer")),
                not_before=_parse_asn_date(cert.get("notBefore")),
                not_after=_parse_asn_date(cert.get("notAfter")),
                san_names=_sans(cert),
            )


def inspect_tls(target: ParsedUrl, pinned_ip: str, timeout: float = 5.0) -> TlsObservation | None:
    """Perform one verified TLS handshake against `pinned_ip`; fall back to metadata-only if self-signed."""
    if target.scheme != "https":
        return None
    try:
        return _handshake(target, pinned_ip, timeout, verify=True)
    except ssl.SSLCertVerificationError as exc:
        verify_reason = str(exc.verify_message or exc)[:200]
        try:
            obs = _handshake(target, pinned_ip, timeout, verify=False)
            return replace(obs, verify_error=verify_reason)
        except (OSError, ssl.SSLError):
            return None
    except (OSError, ssl.SSLError):
        return None
