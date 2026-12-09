"""Read-only collection and filtering of local TCP/UDP connections."""

from __future__ import annotations

from collections.abc import Callable, Iterable
import ipaddress
import socket
import time
from typing import Any

import psutil

from modules.connections.models import (
    ConnectionFilter,
    ConnectionInventory,
    ConnectionRecord,
)


ConnectionProvider = Callable[..., Iterable[Any]]
ProcessProvider = Callable[[int], Any]


def _validate_filter(filters: ConnectionFilter | None) -> None:
    if filters is None:
        return
    for field_name in ("local_ip", "remote_ip"):
        value = getattr(filters, field_name)
        if value is not None:
            try:
                ipaddress.ip_address(value.strip())
            except ValueError as exc:
                raise ValueError(f"{field_name} must be a valid IP address.") from exc
    for field_name in ("local_port", "remote_port"):
        value = getattr(filters, field_name)
        if value is not None and not 0 <= value <= 65535:
            raise ValueError(f"{field_name} must be between 0 and 65535.")
    if filters.pid is not None and filters.pid < 0:
        raise ValueError("PID must be zero or greater.")
    if filters.process_name is not None and not filters.process_name.strip():
        raise ValueError("Process name filter cannot be empty.")
    if (
        filters.protocol is not None
        and filters.protocol.strip().upper() not in ("TCP", "UDP")
    ):
        raise ValueError("Protocol must be TCP or UDP.")


def _endpoint(address: Any) -> tuple[str | None, int | None]:
    if not address:
        return None, None
    if hasattr(address, "ip") and hasattr(address, "port"):
        raw_ip = address.ip
        if raw_ip is None or not str(raw_ip):
            return None, None
        try:
            return str(raw_ip), int(address.port)
        except (TypeError, ValueError):
            return str(raw_ip), None
    if isinstance(address, tuple) and len(address) >= 2:
        if address[0] is None or not str(address[0]):
            return None, None
        try:
            return str(address[0]), int(address[1])
        except (TypeError, ValueError):
            return str(address[0]), None
    return None, None


def _protocol(socket_type: int) -> str | None:
    if socket_type == socket.SOCK_STREAM:
        return "TCP"
    if socket_type == socket.SOCK_DGRAM:
        return "UDP"
    return None


def _process_metadata(
    pid: int | None,
    provider: ProcessProvider,
    cache: dict[int, tuple[str | None, str, str | None]],
) -> tuple[str | None, str, str | None]:
    if pid is None or pid < 0:
        return None, "pid_unavailable", None
    if pid in cache:
        return cache[pid]
    try:
        process_name = provider(pid).name()
        if not process_name:
            result = (None, "name_unavailable", "Process name was empty.")
        else:
            result = (str(process_name), "available", None)
    except psutil.AccessDenied as exc:
        result = (None, "access_denied", str(exc) or "Access denied.")
    except psutil.ZombieProcess as exc:
        result = (None, "process_zombie", str(exc) or "Process is a zombie.")
    except (psutil.NoSuchProcess, ProcessLookupError) as exc:
        result = (None, "process_exited", str(exc) or "Process no longer exists.")
    except OSError as exc:
        result = (None, "process_error", str(exc))
    cache[pid] = result
    return result


def _record_from_connection(
    connection: Any,
    process_provider: ProcessProvider,
    process_cache: dict[int, tuple[str | None, str, str | None]],
) -> ConnectionRecord | None:
    protocol = _protocol(connection.type)
    if protocol is None:
        return None

    local_address, local_port = _endpoint(connection.laddr)
    remote_address, remote_port = _endpoint(connection.raddr)
    raw_pid = connection.pid
    pid = raw_pid if isinstance(raw_pid, int) and raw_pid >= 0 else None
    process_name, process_info_status, process_error = _process_metadata(
        pid,
        process_provider,
        process_cache,
    )

    raw_state = getattr(connection, "status", None)
    state = str(raw_state).upper() if raw_state else None
    if protocol == "UDP":
        state = None
        state_status = "not_applicable"
    else:
        state_status = "observed" if state else "unavailable"

    if local_address is not None and local_port is not None:
        local_status = "observed"
    elif local_address is not None:
        local_status = "partial"
    else:
        local_status = "unavailable"

    if remote_address is not None and remote_port is not None:
        remote_status = "observed"
    elif remote_address is not None:
        remote_status = "partial"
    elif protocol == "UDP":
        remote_status = "not_connected"
    elif state == "LISTEN":
        remote_status = "not_applicable"
    else:
        remote_status = "unavailable"

    return ConnectionRecord(
        protocol=protocol,
        local_address=local_address,
        local_port=local_port,
        remote_address=remote_address,
        remote_port=remote_port,
        state=state,
        pid=pid,
        process_name=process_name,
        local_endpoint_status=local_status,
        remote_endpoint_status=remote_status,
        state_status=state_status,
        process_info_status=process_info_status,
        process_error=process_error,
    )


def _filter_matches(
    connection: ConnectionRecord,
    filters: ConnectionFilter | None,
) -> bool:
    if filters is None:
        return True
    if filters.local_ip and connection.local_address != str(
        ipaddress.ip_address(filters.local_ip.strip())
    ):
        return False
    if filters.remote_ip and connection.remote_address != str(
        ipaddress.ip_address(filters.remote_ip.strip())
    ):
        return False
    if filters.local_port is not None and connection.local_port != filters.local_port:
        return False
    if filters.remote_port is not None and connection.remote_port != filters.remote_port:
        return False
    if filters.pid is not None and connection.pid != filters.pid:
        return False
    if (
        filters.process_name
        and filters.process_name.strip().casefold()
        not in (connection.process_name or "").casefold()
    ):
        return False
    if filters.protocol and connection.protocol != filters.protocol.strip().upper():
        return False
    if filters.state:
        requested_state = filters.state.strip().upper()
        actual_state = connection.state or "NONE"
        if actual_state != requested_state:
            return False
    return True


def collect_connections(
    filters: ConnectionFilter | None = None,
    limit: int = 100,
    offset: int = 0,
    connections_provider: ConnectionProvider | None = None,
    process_provider: ProcessProvider | None = None,
) -> ConnectionInventory:
    """Collect and filter TCP/UDP sockets without changing system state."""

    _validate_filter(filters)
    if limit < 1 or limit > 10000:
        raise ValueError("Result limit must be between 1 and 10000.")
    if offset < 0:
        raise ValueError("Result offset must be zero or greater.")

    started = time.perf_counter()
    connection_source = connections_provider or psutil.net_connections
    process_source = process_provider or psutil.Process
    errors: list[str] = []
    try:
        raw_connections = tuple(connection_source(kind="inet"))
    except psutil.AccessDenied as exc:
        elapsed = round(time.perf_counter() - started, 4)
        return ConnectionInventory(
            connections=(),
            total_matches=0,
            limit=limit,
            offset=offset,
            status="unavailable",
            errors=(f"Access denied while reading system-wide connections: {exc}",),
            elapsed_seconds=elapsed,
            filters=filters,
        )
    except (OSError, NotImplementedError, RuntimeError) as exc:
        elapsed = round(time.perf_counter() - started, 4)
        return ConnectionInventory(
            connections=(),
            total_matches=0,
            limit=limit,
            offset=offset,
            status="unavailable",
            errors=(f"Could not read system-wide connections: {exc}",),
            elapsed_seconds=elapsed,
            filters=filters,
        )

    process_cache: dict[int, tuple[str | None, str, str | None]] = {}
    records: list[ConnectionRecord] = []
    missing_pid_count = 0
    for raw_connection in raw_connections:
        try:
            record = _record_from_connection(raw_connection, process_source, process_cache)
        except (AttributeError, TypeError, ValueError) as exc:
            errors.append(f"Skipped malformed connection record: {exc}")
            continue
        if record is None:
            continue
        if record.process_info_status != "available":
            missing_pid_count += 1
            if record.process_error:
                errors.append(
                    f"PID {record.pid}: process info {record.process_info_status}: "
                    f"{record.process_error}"
                )
        if _filter_matches(record, filters):
            records.append(record)

    if missing_pid_count:
        errors.insert(
            0,
            f"Process identity unavailable for {missing_pid_count} connection(s); "
            "limited privileges, missing PID data, or process exit may be responsible.",
        )

    records.sort(
        key=lambda item: (
            item.protocol,
            item.local_address or "",
            item.local_port if item.local_port is not None else -1,
            item.remote_address or "",
            item.remote_port if item.remote_port is not None else -1,
            item.pid if item.pid is not None else -1,
        )
    )
    total_matches = len(records)
    page = tuple(records[offset : offset + limit])
    return ConnectionInventory(
        connections=page,
        total_matches=total_matches,
        limit=limit,
        offset=offset,
        status="partial" if errors else "complete",
        errors=tuple(dict.fromkeys(errors)),
        elapsed_seconds=round(time.perf_counter() - started, 4),
        filters=filters,
    )
