"""Read-only local TCP/UDP connection analyzer."""

from modules.connections.analysis import connection_statistics
from modules.connections.collector import collect_connections
from modules.connections.models import (
    ConnectionFilter,
    ConnectionInventory,
    ConnectionRecord,
    ConnectionStatistics,
    ProcessConnectionCount,
)

__all__ = [
    "ConnectionFilter",
    "ConnectionInventory",
    "ConnectionRecord",
    "ConnectionStatistics",
    "ProcessConnectionCount",
    "collect_connections",
    "connection_statistics",
]
