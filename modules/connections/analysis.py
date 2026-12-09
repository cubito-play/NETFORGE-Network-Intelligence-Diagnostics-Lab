"""Aggregations for local connection inventories."""

from collections import Counter

from modules.connections.models import (
    ConnectionRecord,
    ConnectionStatistics,
    ProcessConnectionCount,
)


def connection_statistics(
    connections: tuple[ConnectionRecord, ...],
    top_processes: int = 10,
) -> ConnectionStatistics:
    if top_processes < 1 or top_processes > 10000:
        raise ValueError("Top-process count must be between 1 and 10000.")

    protocols = Counter(connection.protocol for connection in connections)
    states: Counter[str] = Counter()
    for connection in connections:
        if connection.state is not None:
            state = connection.state
        elif connection.protocol == "UDP":
            state = "N/A (UDP)"
        else:
            state = "Unavailable"
        states[state] += 1
    process_groups: dict[
        tuple[int | None, str | None, str], int
    ] = {}
    for connection in connections:
        key = (
            connection.pid,
            connection.process_name,
            connection.process_info_status,
        )
        process_groups[key] = process_groups.get(key, 0) + 1

    process_counts = tuple(
        ProcessConnectionCount(
            pid=pid,
            process_name=name,
            process_info_status=status,
            connection_count=count,
        )
        for (pid, name, status), count in sorted(
            process_groups.items(),
            key=lambda item: (-item[1], item[0][1] or "", item[0][0] or -1),
        )[:top_processes]
    )
    listening_ports = tuple(
        connection
        for connection in connections
        if connection.protocol == "TCP" and connection.state == "LISTEN"
    )
    return ConnectionStatistics(
        total_connections=len(connections),
        protocol_counts=dict(sorted(protocols.items())),
        state_counts=dict(sorted(states.items())),
        process_counts=process_counts,
        listening_ports=listening_ports,
    )
