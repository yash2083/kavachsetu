"""Guarded HTTP client. Every hop passes ScopeGuard, the budget, pacing and the circuit breaker."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import utcnow
from ..models import AssessmentApproval, ControlFlag, ScanEvent, ScanJob, Scope
from ..normalise import ParsedUrl, redact_url
from ..scope_guard import Resolver, check_request, check_scope_state, system_resolver
from .dns_adapter import TYPES, DnsResult, check_name, lookup
from .tls_adapter import TlsObservation, inspect_tls

USER_AGENT = "KavachSetu-Discovery/0.1 (defensive inventory)"
MAX_REDIRECTS = 5
MAX_5XX = 5
MAX_CONNECTION_ERRORS = 3
MAX_SLOW = 3


class JobStopped(Exception):
    """Ends the job. `code` explains why and decides whether a retry is offered."""

    def __init__(self, code: str, reason: str, status: str = "stopped") -> None:
        super().__init__(reason)
        self.code, self.reason, self.status = code, reason, status


@dataclass(frozen=True)
class Response:
    url: ParsedUrl
    ip: str
    status: int
    headers: dict[str, str]
    text: str
    truncated: bool
    redirects: list[str]


def emergency_stop_engaged(db: Session) -> bool:
    flag = db.get(ControlFlag, "emergency_stop", populate_existing=True)
    return bool(flag and flag.enabled)


def requests_last_day(db: Session, scope_id: str) -> int:
    since = utcnow() - timedelta(days=1)
    total = db.scalar(
        select(func.coalesce(func.sum(ScanJob.request_count), 0)).where(
            ScanJob.scope_id == scope_id, ScanJob.created_at >= since
        )
    )
    return total or 0


class GuardedClient:
    def __init__(
        self,
        db: Session,
        job: ScanJob,
        scope: Scope,
        resolver: Resolver = system_resolver,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.db, self.job, self.scope = db, job, scope
        self.resolver, self.sleep = resolver, sleep
        self.settings = get_settings()
        self._last_request = 0.0
        self._consecutive = {"5xx": 0, "connection": 0, "slow": 0}
        # trust_env=False: never route assessment traffic through an ambient proxy.
        self._http = httpx.Client(
            timeout=self.settings.request_timeout_seconds,
            trust_env=False,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )

    def close(self) -> None:
        self._http.close()

    def event(self, kind: str, message: str) -> None:
        self.db.add(ScanEvent(scan_job_id=self.job.id, kind=kind, message=message))
        self.db.commit()

    def _approval(self) -> AssessmentApproval | None:
        if not self.scope.approval_id:
            return None
        return self.db.get(AssessmentApproval, self.scope.approval_id, populate_existing=True)

    def checkpoint(self) -> None:
        """Re-read operator controls and scope state. Called before every request and while paused."""
        paused_at: float | None = None
        while True:
            self.db.commit()
            self.db.refresh(self.job)
            self.db.refresh(self.scope)
            self.job.heartbeat_at = utcnow()
            # Never sleep or wait on the network with a write pending: SQLite would lock operators out.
            self.db.commit()
            if self.job.control == "stop":
                raise JobStopped("OPERATOR_STOP", "Stopped by an operator", "cancelled")
            state = check_scope_state(self.scope, utcnow(), emergency_stop_engaged(self.db), approval=self._approval())
            if not state.allowed:
                raise JobStopped(state.code, state.reason)
            if self.job.control != "pause":
                if paused_at is not None:
                    self.job.status = "running"
                    self.event("resumed", "Resumed by an operator")
                return
            if paused_at is None:
                paused_at = time.monotonic()
                self.job.status = "paused"
                self.event("paused", "Paused by an operator")
            elif time.monotonic() - paused_at > self.settings.max_pause_seconds:
                raise JobStopped("PAUSE_TIMEOUT", "Paused longer than the permitted maximum")
            self.sleep(0.5)

    def _spend_budget(self) -> None:
        per_job = min(self.scope.max_requests_per_job, self.settings.hard_max_requests_per_job)
        if self.job.request_count >= per_job:
            raise JobStopped("JOB_BUDGET_EXHAUSTED", f"The job budget of {per_job} requests is used up")
        if requests_last_day(self.db, self.scope.id) >= self.scope.max_requests_per_day:
            raise JobStopped("DAILY_BUDGET_EXHAUSTED", "The scope's 24-hour request budget is used up")
        self.job.request_count += 1
        self.db.commit()

    def _pace(self) -> None:
        delay = max(self.scope.min_delay_ms, self.settings.hard_min_delay_ms) / 1000
        wait = self._last_request + delay - time.monotonic()
        if wait > 0:
            self.sleep(wait)
        self._last_request = time.monotonic()

    def _trip(self, kind: str, bad: bool, limit: int, reason: str = "") -> None:
        self._consecutive[kind] = self._consecutive[kind] + 1 if bad else 0
        if self._consecutive[kind] >= limit:
            raise JobStopped(f"CIRCUIT_{kind.upper()}", reason)

    def lookup(self, name: str, server: str) -> DnsResult | None:
        """DNS questions spend the same budget and obey the same controls as HTTP requests."""
        result = DnsResult(name)
        for record_type in TYPES:
            self.checkpoint()
            decision = check_name(self.scope, name)
            if not decision.allowed:
                self.job.blocked_count += 1
                self.event("blocked", f"{decision.code}: DNS {name} - {decision.reason}")
                return None
            self._spend_budget()
            self._pace()
            lookup(name, record_type, server, result)
            if result.status != "NOERROR":
                break
        return result

    def probe_tls(self, url: str) -> TlsObservation | None:
        """Inspect TLS certificate/protocol metadata via ScopeGuard and the exact pinned IP."""
        self.checkpoint()
        decision = check_request(
            self.scope,
            url,
            method="GET",
            category="http_metadata",
            now=utcnow(),
            resolver=self.resolver,
            approval=self._approval(),
        )
        if not decision.allowed or decision.target is None or decision.pinned_ip is None:
            self.job.blocked_count += 1
            self.event("blocked", f"{decision.code}: TLS {redact_url(url)} - {decision.reason}")
            return None
        if decision.target.scheme != "https":
            return None
        self._spend_budget()
        self._pace()
        return inspect_tls(decision.target, decision.pinned_ip, timeout=min(self.settings.request_timeout_seconds, 5.0))

    def fetch(self, url: str, category: str, method: str = "GET") -> Response | None:
        """None means this one URL was refused or unreachable; JobStopped means the job is over."""
        redirects: list[str] = []
        for _ in range(MAX_REDIRECTS + 1):
            self.checkpoint()
            decision = check_request(
                self.scope,
                url,
                method=method,
                category=category,
                now=utcnow(),
                resolver=self.resolver,
                approval=self._approval(),
            )
            if not decision.allowed or decision.target is None or decision.pinned_ip is None:
                self.job.blocked_count += 1
                self.event("blocked", f"{decision.code}: {redact_url(url)} - {decision.reason}")
                return None
            self._spend_budget()
            self._pace()
            response = self._send(method, decision.target, decision.pinned_ip, redirects)
            if response is None:
                return None
            location = response.headers.get("location")
            if response.status not in (301, 302, 303, 307, 308) or not location:
                return response
            redirects.append(redact_url(response.url.url))
            try:
                url = str(httpx.URL(response.url.url).join(location))
            except httpx.InvalidURL:
                url = ""
        self.event("blocked", f"TOO_MANY_REDIRECTS: {redact_url(url)}")
        return None

    def _send(self, method: str, target: ParsedUrl, ip: str, redirects: list[str]) -> Response | None:
        address = f"[{ip}]" if ":" in ip else ip
        query = f"?{target.query}" if target.query else ""
        pinned = f"{target.scheme}://{address}:{target.port}{target.path}{query}"
        started = time.monotonic()
        try:
            request = self._http.build_request(
                method,
                pinned,
                headers={"Host": target.origin.split("://", 1)[1]},
                extensions={"sni_hostname": target.host},
            )
            response = self._http.send(request, stream=True)
            try:
                body, truncated = self._read(response)
            finally:
                response.close()
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            self.job.error_count += 1
            self.event("error", f"{type(exc).__name__}: {redact_url(target.url)}")
            self._trip("connection", True, MAX_CONNECTION_ERRORS, "Repeated connection failures")
            return None
        elapsed = time.monotonic() - started
        status = response.status_code
        self.job.status_histogram = self.job.status_histogram | {
            str(status): self.job.status_histogram.get(str(status), 0) + 1
        }
        self.db.commit()
        # A block is an instruction to leave, not an obstacle. The first one ends the job.
        if status in (403, 429):
            raise JobStopped(
                f"BLOCKED_{status}",
                f"Target answered {status} at {redact_url(target.url)}; operator review is needed",
            )
        self._trip("connection", False, MAX_CONNECTION_ERRORS)
        self._trip("5xx", status >= 500, MAX_5XX, "Repeated server errors")
        slow = elapsed > self.settings.latency_stop_seconds
        self._trip("slow", slow, MAX_SLOW, "Target latency is abnormal")
        try:
            text = body.decode(response.charset_encoding or "utf-8", "replace")
        except LookupError:
            text = body.decode("utf-8", "replace")
        headers = {k.lower(): v[:500] for k, v in response.headers.items()}
        return Response(target, ip, status, headers, text, truncated, redirects)

    def _read(self, response: httpx.Response) -> tuple[bytes, bool]:
        limit = self.settings.max_response_bytes
        deadline = time.monotonic() + self.settings.request_timeout_seconds * 2
        chunks, size = [], 0
        for chunk in response.iter_bytes():
            chunks.append(chunk)
            size += len(chunk)
            if size > limit:
                return b"".join(chunks)[:limit], True
            if time.monotonic() > deadline:
                raise httpx.ReadTimeout("Response took too long")
        return b"".join(chunks), False
