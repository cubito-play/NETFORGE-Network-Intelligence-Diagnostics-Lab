"""Typed models for the local connection inventory."""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ConnectionFilter:
    local_ip: str | None = None
    remote_ip: str | None = None
    local_port: int | None = None
    remote_port: int | None = None
    pid: int | None = None
    process_name: str | None = None
    protocol: str | None = None
    state: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConnectionRecord:
    protocol: str
    local_address: str | None
    local_port: int | None
    remote_address: str | None
    remote_port: int | None
    state: str | None
    pid: int | None
    process_name: str | None
    local_endpoint_status: str
    remote_endpoint_status: str
    state_status: str
    process_info_status: str
    process_error: str | None
    source: str = "psutil.net_connections"

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConnectionInventory:
    connections: tuple[ConnectionRecord, ...]
    total_matches: int
    limit: int
    offset: int
    status: str
    errors: tuple[str, ...]
    elapsed_seconds: float
    source: str = "psutil.net_connections(kind='inet')"
    filters: ConnectionFilter | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "connections": [connection.as_dict() for connection in self.connections],
            "total_matches": self.total_matches,
            "limit": self.limit,
            "offset": self.offset,
            "status": self.status,
            "errors": list(self.errors),
            "elapsed_seconds": self.elapsed_seconds,
            "source": self.source,
            "filters": self.filters.as_dict() if self.filters else None,
        }


@dataclass(frozen=True)
class ProcessConnectionCount:
    pid: int | None
    process_name: str | None
    process_info_status: str
    connection_count: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConnectionStatistics:
    total_connections: int
    protocol_counts: dict[str, int]
    state_counts: dict[str, int]
    process_counts: tuple[ProcessConnectionCount, ...]
    listening_ports: tuple[ConnectionRecord, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "total_connections": self.total_connections,
            "protocol_counts": dict(self.protocol_counts),
            "state_counts": dict(self.state_counts),
            "process_counts": [item.as_dict() for item in self.process_counts],
            "listening_ports": [item.as_dict() for item in self.listening_ports],
        }
