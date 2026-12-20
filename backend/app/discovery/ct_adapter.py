"""Passive Certificate Transparency log lookup via crt.sh (P1-E / P1-F).

Queries only the public Certificate Transparency registry (`crt.sh`) — never the named domain itself.
Names returned by CT are unverified candidate leads, never permission to probe or scan them.
"""

import json

import httpx

from ..config import get_settings
from ..normalise import InvalidTarget, normalise_host, parse_ip

CRT_SH_URL = "https://crt.sh/"
MAX_CT_BYTES = 2_000_000
MAX_CT_ROWS = 500


class CtLookupError(ValueError):
    """The passive CT lookup could not be completed or returned unusable data."""


def fetch_ct_logs(domain: str, *, timeout: float = 20.0, limit: int = MAX_CT_ROWS) -> str:
    """Query `crt.sh` for certificates matching `%.<domain>` and return normalised JSON text."""
    if get_settings().hosted:
        raise CtLookupError("Live Certificate Transparency lookups are disabled in hosted environments")
    try:
        host = normalise_host(domain)
    except InvalidTarget as exc:
        raise CtLookupError(str(exc)) from exc
    if parse_ip(host) or "." not in host:
        raise CtLookupError("Enter a public domain name such as example.com")
    params = {"q": f"%.{host}", "output": "json"}
    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": "KavachSetu passive CT lookup"},
        ) as client:
            reply = client.get(CRT_SH_URL, params=params)
    except httpx.HTTPError as exc:
        raise CtLookupError(f"crt.sh request failed: {type(exc).__name__}") from exc
    if reply.status_code != 200:
        raise CtLookupError(f"crt.sh answered {reply.status_code}")
    if len(reply.content) > MAX_CT_BYTES:
        raise CtLookupError("crt.sh returned more than 2 MB; download and split the JSON export manually")
    try:
        rows = reply.json()
    except ValueError as exc:
        raise CtLookupError("crt.sh did not return valid JSON") from exc
    if not isinstance(rows, list):
        raise CtLookupError("crt.sh returned an unexpected document shape")
    return json.dumps(rows[: max(1, min(limit, MAX_CT_ROWS))])
