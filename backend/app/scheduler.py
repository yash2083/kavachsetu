"""Provider-neutral scheduler adapters (P3-E / P3-G).

Local deployments poll inside the scan worker (`WorkerPollScheduler`), avoiding Redis or
external brokers. `EventBridgeSchedulerSpec` defines the future AWS rule contract without
requiring AWS credentials or SDKs locally.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from sqlalchemy.orm import Session

from .jobs import tick
from .models import ScanJob


class SchedulerAdapter(Protocol):
    name: str

    def run_due(self, db: Session, now: datetime | None = None) -> list[ScanJob]:
        """Queue any due scheduled jobs through the central ScopeGuard checks."""
        ...


class WorkerPollScheduler:
    """Default local adapter: delegates directly to `app.jobs.tick`."""

    name = "worker_poll"

    def run_due(self, db: Session, now: datetime | None = None) -> list[ScanJob]:
        return tick(db, now=now)


@dataclass(frozen=True)
class EventBridgeSchedulerSpec:
    """Configuration contract for a future AWS EventBridge rule (disabled locally)."""

    rule_name: str
    schedule_expression: str = "rate(48 hours)"
    region: str = "ap-south-1"
    enabled: bool = False

    def validate(self) -> None:
        if self.region != "ap-south-1":
            raise ValueError("AWS schedules must target ap-south-1 unless an exception is approved")
        if not self.rule_name:
            raise ValueError("EventBridge rule name is required")
        if not self.schedule_expression.startswith(("rate(", "cron(")):
            raise ValueError("Schedule expression must use EventBridge rate(...) or cron(...) syntax")


def get_scheduler() -> SchedulerAdapter:
    """Return the active scheduler adapter (worker DB polling in local deployments)."""
    return WorkerPollScheduler()
