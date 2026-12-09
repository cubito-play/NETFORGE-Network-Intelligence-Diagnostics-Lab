"""Typed session, sample, and event models for Network Monitor."""

from dataclasses import asdict, dataclass
from typing import Any

from modules.traffic.models import TrafficObservation


@dataclass(frozen=True)
class ConnectivityCheck:
    kind: str
    status: str
    target: str | None
    detail: str
    elapsed_seconds: float | None
    source: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MonitorEvent:
    timestamp: str
    category: str
    description: str
    evidence: tuple[str, ...]
    interface: str | None = None
    source: str = "NETFORGE Network Monitor"

    def as_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "category": self.category,
            "description": self.description,
            "evidence": list(self.evidence),
            "interface": self.interface,
            "source": self.source,
        }


@dataclass(frozen=True)
class MonitorSample:
    timestamp: str
    elapsed_seconds: float
    traffic: TrafficObservation | None
    connectivity_checks: tuple[ConnectivityCheck, ...]
    connectivity_status: str
    errors: tuple[str, ...]
    status: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "elapsed_seconds": self.elapsed_seconds,
            "traffic": self.traffic.as_dict() if self.traffic else None,
            "connectivity_checks": [
                check.as_dict() for check in self.connectivity_checks
            ],
            "connectivity_status": self.connectivity_status,
            "errors": list(self.errors),
            "status": self.status,
        }


@dataclass(frozen=True)
class MonitorStatus:
    running: bool
    session_id: str | None
    status: str
    started_at: str | None
    ended_at: str | None
    interval_seconds: float | None
    duration_seconds: float | None
    connectivity_enabled: bool
    sample_count: int
    event_count: int
    latest_sample_at: str | None
    errors: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        values = asdict(self)
        values["errors"] = list(self.errors)
        return values


@dataclass(frozen=True)
class MonitorResult:
    session_id: str
    status: str
    started_at: str
    ended_at: str
    elapsed_seconds: float
    interval_seconds: float
    duration_seconds: float | None
    connectivity_enabled: bool
    sample_count: int
    event_count: int
    errors: tuple[str, ...]
    source: str = "NETFORGE Network Monitor"

    def as_dict(self) -> dict[str, Any]:
        values = asdict(self)
        values["errors"] = list(self.errors)
        return values
