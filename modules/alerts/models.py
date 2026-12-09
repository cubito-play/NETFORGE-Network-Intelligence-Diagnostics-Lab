"""Typed rule, alert, and processing result models."""

from dataclasses import asdict, dataclass
from typing import Any, Literal


AlertSeverity = Literal["info", "warning", "critical"]
AlertStatus = Literal["active", "acknowledged", "resolved"]


@dataclass(frozen=True)
class AlertRule:
    rule_id: str
    category: str
    severity: AlertSeverity
    title: str
    description: str
    enabled: bool
    threshold: float | None
    consecutive_occurrences: int
    cooldown_seconds: float

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Alert:
    alert_id: str
    timestamp: str
    updated_at: str
    last_seen_at: str
    category: str
    severity: AlertSeverity
    title: str
    description: str
    evidence: tuple[str, ...]
    rule_id: str
    deduplication_key: str
    status: AlertStatus
    occurrence_count: int
    acknowledged_at: str | None = None
    resolved_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        values = asdict(self)
        values["evidence"] = list(self.evidence)
        return values


@dataclass(frozen=True)
class AlertProcessingResult:
    status: str
    new_alerts: tuple[Alert, ...]
    updated_alerts: tuple[Alert, ...]
    resolved_alerts: tuple[Alert, ...]
    errors: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "new_alerts": [item.as_dict() for item in self.new_alerts],
            "updated_alerts": [item.as_dict() for item in self.updated_alerts],
            "resolved_alerts": [item.as_dict() for item in self.resolved_alerts],
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class AlertSummary:
    total: int
    active: int
    acknowledged: int
    resolved: int
    by_category: dict[str, int]
    by_severity: dict[str, int]
    source: str = "NETFORGE process-local alert history"

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
