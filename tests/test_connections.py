import socket
from types import SimpleNamespace

import psutil
import pytest

from modules.connections import (
    ConnectionFilter,
    collect_connections,
    connection_statistics,
)


def _connection(
    socket_type=socket.SOCK_STREAM,
    local=("192.0.2.10", 50000),
    remote=("198.51.100.20", 443),
    status="ESTABLISHED",
    pid=123,
):
    return SimpleNamespace(
        type=socket_type,
        laddr=local,
        raddr=remote,
        status=status,
        pid=pid,
    )


def _process_provider(pid: int):
    return SimpleNamespace(name=lambda: f"process-{pid}")


def test_collects_established_tcp_with_process_name() -> None:
    inventory = collect_connections(
        connections_provider=lambda **kwargs: [
            _connection(),
        ],
        process_provider=_process_provider,
    )
    assert inventory.status == "complete"
    assert inventory.total_matches == 1
    connection = inventory.connections[0]
    assert connection.protocol == "TCP"
    assert connection.state == "ESTABLISHED"
    assert connection.local_address == "192.0.2.10"
    assert connection.local_port == 50000
    assert connection.remote_address == "198.51.100.20"
    assert connection.remote_port == 443
    assert connection.pid == 123
    assert connection.process_name == "process-123"
    assert connection.process_info_status == "available"


def test_collects_tcp_listener_and_marks_remote_not_applicable() -> None:
    inventory = collect_connections(
        connections_provider=lambda **kwargs: [
            _connection(
                local=("0.0.0.0", 8080),
                remote=(),
                status="LISTEN",
            )
        ],
        process_provider=_process_provider,
    )
    listener = inventory.connections[0]
    assert listener.state == "LISTEN"
    assert listener.remote_address is None
    assert listener.remote_endpoint_status == "not_applicable"
    assert connection_statistics(inventory.connections).listening_ports == (
        listener,
    )


def test_collects_udp_socket_without_inventing_tcp_state_or_remote_peer() -> None:
    inventory = collect_connections(
        connections_provider=lambda **kwargs: [
            _connection(
                socket_type=socket.SOCK_DGRAM,
                local=("192.0.2.10", 5353),
                remote=(),
                status="",
            )
        ],
        process_provider=_process_provider,
    )
    udp = inventory.connections[0]
    assert udp.protocol == "UDP"
    assert udp.state is None
    assert udp.state_status == "not_applicable"
    assert udp.remote_endpoint_status == "not_connected"


def test_missing_pid_is_explicit_and_inventory_partial() -> None:
    inventory = collect_connections(
        connections_provider=lambda **kwargs: [
            _connection(pid=None),
        ],
    )
    assert inventory.status == "partial"
    assert inventory.connections[0].pid is None
    assert inventory.connections[0].process_name is None
    assert inventory.connections[0].process_info_status == "pid_unavailable"
    assert any("Process identity unavailable" in item for item in inventory.errors)


def test_process_access_denied_is_partial_not_confirmed_name() -> None:
    def denied(pid: int):
        raise psutil.AccessDenied(pid=pid)

    inventory = collect_connections(
        connections_provider=lambda **kwargs: [_connection()],
        process_provider=denied,
    )
    record = inventory.connections[0]
    assert inventory.status == "partial"
    assert record.process_name is None
    assert record.process_info_status == "access_denied"
    assert any("access_denied" in item for item in inventory.errors)


@pytest.mark.parametrize(
    ("exception", "expected_status"),
    [
        (lambda pid: psutil.NoSuchProcess(pid=pid), "process_exited"),
        (lambda pid: psutil.ZombieProcess(pid=pid), "process_zombie"),
        (lambda pid: ProcessLookupError(f"pid {pid} ended"), "process_exited"),
    ],
)
def test_disappeared_or_zombie_process_is_partial(exception, expected_status) -> None:
    def process_provider(pid: int):
        raise exception(pid)

    inventory = collect_connections(
        connections_provider=lambda **kwargs: [_connection()],
        process_provider=process_provider,
    )
    record = inventory.connections[0]
    assert record.process_name is None
    assert record.process_info_status == expected_status
    assert inventory.status == "partial"


def test_system_wide_permission_denial_is_reported() -> None:
    def denied(**kwargs):
        raise psutil.AccessDenied()

    inventory = collect_connections(connections_provider=denied)
    assert inventory.status == "unavailable"
    assert inventory.connections == ()
    assert "Access denied" in inventory.errors[0]


def test_filters_combine_and_process_filter_is_case_insensitive() -> None:
    rows = [
        _connection(pid=123),
        _connection(
            local=("192.0.2.11", 50001),
            remote=("203.0.113.8", 80),
            status="ESTABLISHED",
            pid=456,
        ),
    ]
    inventory = collect_connections(
        filters=ConnectionFilter(
            local_ip="192.0.2.10",
            remote_ip="198.51.100.20",
            local_port=50000,
            remote_port=443,
            pid=123,
            process_name="PROCESS-123",
            protocol="tcp",
            state="established",
        ),
        connections_provider=lambda **kwargs: rows,
        process_provider=_process_provider,
    )
    assert inventory.total_matches == 1
    assert inventory.connections[0].pid == 123


def test_pagination_reports_total_matches() -> None:
    inventory = collect_connections(
        connections_provider=lambda **kwargs: [
            _connection(local=("192.0.2.10", 50001), pid=1),
            _connection(local=("192.0.2.10", 50002), pid=2),
            _connection(local=("192.0.2.10", 50003), pid=3),
        ],
        process_provider=_process_provider,
        limit=1,
        offset=1,
    )
    assert inventory.total_matches == 3
    assert len(inventory.connections) == 1
    assert inventory.offset == 1


def test_statistics_count_protocol_state_process_and_listeners() -> None:
    rows = [
        _connection(pid=123),
        _connection(
            local=("0.0.0.0", 8080),
            remote=(),
            status="LISTEN",
            pid=123,
        ),
        _connection(
            socket_type=socket.SOCK_DGRAM,
            local=("192.0.2.10", 5353),
            remote=(),
            status="",
            pid=456,
        ),
    ]
    inventory = collect_connections(
        connections_provider=lambda **kwargs: rows,
        process_provider=_process_provider,
    )
    stats = connection_statistics(inventory.connections)
    assert stats.total_connections == 3
    assert stats.protocol_counts == {"TCP": 2, "UDP": 1}
    assert stats.state_counts == {
        "ESTABLISHED": 1,
        "LISTEN": 1,
        "N/A (UDP)": 1,
    }
    assert stats.process_counts[0].pid == 123
    assert stats.process_counts[0].connection_count == 2
    assert len(stats.listening_ports) == 1


def test_empty_inventory_has_zero_statistics() -> None:
    inventory = collect_connections(connections_provider=lambda **kwargs: [])
    stats = connection_statistics(inventory.connections)
    assert inventory.status == "complete"
    assert inventory.total_matches == 0
    assert stats.total_connections == 0
    assert stats.protocol_counts == {}
    assert stats.listening_ports == ()


@pytest.mark.parametrize(
    ("filters", "message"),
    [
        (ConnectionFilter(local_ip="not-an-ip"), "local_ip"),
        (ConnectionFilter(remote_port=65536), "remote_port"),
        (ConnectionFilter(protocol="ICMP"), "Protocol"),
    ],
)
def test_invalid_filters_are_rejected(filters, message) -> None:
    with pytest.raises(ValueError, match=message):
        collect_connections(filters=filters, connections_provider=lambda **kwargs: [])


def test_inventory_json_shape_is_serializable() -> None:
    inventory = collect_connections(
        connections_provider=lambda **kwargs: [_connection(pid=None)],
    )
    import json

    encoded = json.dumps(inventory.as_dict())
    assert '"protocol": "TCP"' in encoded
    assert '"process_info_status": "pid_unavailable"' in encoded
