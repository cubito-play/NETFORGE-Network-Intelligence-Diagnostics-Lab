"""Typed models for observed router and gateway information."""

from dataclasses import asdict, dataclass
from typing import Any

from modules.diagnostic_engine import DiagnosticReport


@dataclass(frozen=True)
class RouterObservation:
    observed_at: str
    gateway_address: str | None
    mac_address: str | None
    mac_status: str
    manufacturer: str | None
    manufacturer_status: str
    interface_name: str | None
    interface_status: str
    connectivity_status: str
    ping_status: str
    minimum_latency_ms: float | None
    maximum_latency_ms: float | None
    average_latency_ms: float | None
    jitter_ms: float | None
    packet_loss_percent: float | None
    evidence: tuple[str, ...]
    sources: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        values = asdict(self)
        values["evidence"] = list(self.evidence)
        values["sources"] = list(self.sources)
        return values


@dataclass(frozen=True)
class RouterProfile:
    status: str
    elapsed_seconds: float
    ipv4_gateway: str | None
    ipv6_gateway: str | None
    selected_gateway: str | None
    mac_address: str | None
    mac_status: str
    manufacturer: str | None
    manufacturer_status: str
    interface_name: str | None
    interface_identifier: str | None
    interface_status: str
    interface_up: bool | None
    interface_address: str | None
    subnet_mask: str | None
    related_routes: tuple[dict[str, Any], ...]
    connectivity_status: str
    ping_status: str
    sent_count: int
    received_count: int
    packet_loss_percent: float | None
    minimum_latency_ms: float | None
    maximum_latency_ms: float | None
    average_latency_ms: float | None
    jitter_ms: float | None
    last_observed_at: str
    history_count: int
    history: tuple[RouterObservation, ...]
    evidence: tuple[str, ...]
    information_unknown: tuple[str, ...]
    sources: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        values = asdict(self)
        values["history"] = [item.as_dict() for item in self.history]
        for field in (
            "related_routes",
            "evidence",
            "information_unknown",
            "sources",
        ):
            values[field] = list(values[field])
        return values


@dataclass(frozen=True)
class RouterAnalysis:
    profile: RouterProfile
    diagnostic_report: DiagnosticReport

    def as_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.as_dict(),
            "diagnostic_report": asdict(self.diagnostic_report),
        }


@dataclass(frozen=True)
class ObservationChange:
    field: str
    previous_value: str
    current_value: str
    interpretation: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class ObservationComparison:
    status: str
    previous_observed_at: str | None
    current_observed_at: str | None
    changes: tuple[ObservationChange, ...]
    unknown_fields: tuple[str, ...]
    note: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "previous_observed_at": self.previous_observed_at,
            "current_observed_at": self.current_observed_at,
            "changes": [change.as_dict() for change in self.changes],
            "unknown_fields": list(self.unknown_fields),
            "note": self.note,
        }
