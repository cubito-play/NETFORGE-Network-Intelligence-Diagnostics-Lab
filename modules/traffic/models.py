"""Typed models for observed per-interface traffic counters and rates."""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class TrafficCounters:
    bytes_sent: int | None
    bytes_received: int | None
    packets_sent: int | None
    packets_received: int | None
    errors_sent: int | None
    errors_received: int | None
    drops_sent: int | None
    drops_received: int | None

    def as_dict(self) -> dict[str, int | None]:
        return asdict(self)


@dataclass(frozen=True)
class TrafficInterfaceStats:
    name: str
    counters: TrafficCounters
    is_up: bool | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "counters": self.counters.as_dict(),
            "is_up": self.is_up,
        }


@dataclass(frozen=True)
class TrafficSnapshot:
    observed_at: str
    monotonic_seconds: float
    interfaces: tuple[TrafficInterfaceStats, ...]
    status: str
    errors: tuple[str, ...]
    elapsed_seconds: float
    source: str = "psutil.net_io_counters(pernic=True)"

    def as_dict(self) -> dict[str, Any]:
        return {
            "observed_at": self.observed_at,
            "interfaces": [item.as_dict() for item in self.interfaces],
            "status": self.status,
            "errors": list(self.errors),
            "elapsed_seconds": self.elapsed_seconds,
            "source": self.source,
        }


@dataclass(frozen=True)
class TrafficSample:
    interface: str
    observed_at: str
    counters: TrafficCounters | None
    interface_up: bool | None
    interval_seconds: float | None
    bytes_sent_delta: int | None
    bytes_received_delta: int | None
    upload_bytes_per_second: float | None
    download_bytes_per_second: float | None
    upload_kb_per_second: float | None
    download_kb_per_second: float | None
    upload_mb_per_second: float | None
    download_mb_per_second: float | None
    status: str
    unavailable: tuple[str, ...]
    source: str = "psutil.net_io_counters(pernic=True)"

    def as_dict(self) -> dict[str, Any]:
        return {
            "interface": self.interface,
            "observed_at": self.observed_at,
            "counters": self.counters.as_dict() if self.counters else None,
            "interface_up": self.interface_up,
            "interval_seconds": self.interval_seconds,
            "bytes_sent_delta": self.bytes_sent_delta,
            "bytes_received_delta": self.bytes_received_delta,
            "upload_bytes_per_second": self.upload_bytes_per_second,
            "download_bytes_per_second": self.download_bytes_per_second,
            "upload_kb_per_second": self.upload_kb_per_second,
            "download_kb_per_second": self.download_kb_per_second,
            "upload_mb_per_second": self.upload_mb_per_second,
            "download_mb_per_second": self.download_mb_per_second,
            "status": self.status,
            "unavailable": list(self.unavailable),
            "source": self.source,
        }


@dataclass(frozen=True)
class TrafficObservation:
    snapshot: TrafficSnapshot
    samples: tuple[TrafficSample, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "snapshot": self.snapshot.as_dict(),
            "samples": [item.as_dict() for item in self.samples],
        }


@dataclass(frozen=True)
class TrafficEvolutionPoint:
    observed_at: str
    upload_bytes_per_second: float | None
    download_bytes_per_second: float | None
    interfaces_measured: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TrafficSummary:
    status: str
    sample_count: int
    interface_count: int
    total_bytes_sent: int | None
    total_bytes_received: int | None
    observed_bytes_sent: int | None
    observed_bytes_received: int | None
    top_upload_interface: str | None
    top_download_interface: str | None
    average_upload_bytes_per_second: float | None
    average_download_bytes_per_second: float | None
    maximum_upload_bytes_per_second: float | None
    maximum_download_bytes_per_second: float | None
    total_errors_sent: int | None
    total_errors_received: int | None
    total_drops_sent: int | None
    total_drops_received: int | None
    snapshot_status: str | None
    snapshot_errors: tuple[str, ...]
    evolution: tuple[TrafficEvolutionPoint, ...]
    unavailable: tuple[str, ...]
    source: str = "psutil.net_io_counters(pernic=True)"

    def as_dict(self) -> dict[str, Any]:
        values = asdict(self)
        values["snapshot_errors"] = list(self.snapshot_errors)
        values["evolution"] = [point.as_dict() for point in self.evolution]
        values["unavailable"] = list(self.unavailable)
        return values


@dataclass(frozen=True)
class TrafficMonitorResult:
    status: str
    observations: tuple[TrafficObservation, ...]
    elapsed_seconds: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "observations": [item.as_dict() for item in self.observations],
            "elapsed_seconds": self.elapsed_seconds,
        }
