"""Read-only collection of operating-system network I/O counters."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import time
from typing import Any, Callable

import psutil

from modules.traffic.models import (
    TrafficCounters,
    TrafficInterfaceStats,
    TrafficSnapshot,
)


CounterProvider = Callable[..., Mapping[str, object] | None]
InterfaceStatsProvider = Callable[[], Mapping[str, Any]]
Clock = Callable[[], float]
WallClock = Callable[[], datetime]

_COUNTER_FIELDS = (
    ("bytes_sent", "bytes_sent"),
    ("bytes_received", "bytes_recv"),
    ("packets_sent", "packets_sent"),
    ("packets_received", "packets_recv"),
    ("errors_sent", "errout"),
    ("errors_received", "errin"),
    ("drops_sent", "dropout"),
    ("drops_received", "dropin"),
)


def _counter_value(record: object, attribute: str) -> int | None:
    value = getattr(record, attribute, None)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def collect_traffic_snapshot(
    counter_provider: CounterProvider | None = None,
    interface_stats_provider: InterfaceStatsProvider | None = None,
    monotonic_clock: Clock | None = None,
    wall_clock: WallClock | None = None,
) -> TrafficSnapshot:
    """Collect per-NIC counters and operational state without changing the host."""

    monotonic = monotonic_clock or time.monotonic
    wall_now = wall_clock or (lambda: datetime.now(timezone.utc))
    started = monotonic()
    errors: list[str] = []
    counters_reader = counter_provider or psutil.net_io_counters
    stats_reader = interface_stats_provider or psutil.net_if_stats

    raw_counters: Mapping[str, object] | None
    try:
        raw_result = counters_reader(pernic=True)
        if raw_result is not None and not isinstance(raw_result, Mapping):
            errors.append("Per-interface counter provider returned an unsupported value.")
            raw_counters = None
        else:
            raw_counters = raw_result
            if raw_counters is None:
                errors.append("Per-interface traffic counters are unavailable.")
    except (OSError, RuntimeError, NotImplementedError, psutil.Error) as exc:
        errors.append(f"Could not read per-interface traffic counters: {exc}")
        raw_counters = None

    captured_monotonic = monotonic()
    observed_at = wall_now().astimezone(timezone.utc).isoformat()

    try:
        raw_interface_stats = stats_reader()
        if not isinstance(raw_interface_stats, Mapping):
            interface_stats = {}
            errors.append("Interface operational-state provider returned an unsupported value.")
        else:
            interface_stats = raw_interface_stats
    except (OSError, RuntimeError, NotImplementedError, psutil.Error) as exc:
        interface_stats = {}
        errors.append(f"Could not read interface operational states: {exc}")

    interfaces: list[TrafficInterfaceStats] = []
    missing_counter_data = False
    if raw_counters is not None:
        for name, raw_record in raw_counters.items():
            if not isinstance(name, str):
                errors.append("Skipped interface entry with a non-string name.")
                missing_counter_data = True
                continue
            values = {
                field: _counter_value(raw_record, source_field)
                for field, source_field in _COUNTER_FIELDS
            }
            missing = tuple(field for field, value in values.items() if value is None)
            if missing:
                missing_counter_data = True
                errors.append(
                    f"{name}: counter fields unavailable: {', '.join(missing)}."
                )
            interface_stat = interface_stats.get(name)
            raw_is_up = getattr(interface_stat, "isup", None)
            is_up = raw_is_up if isinstance(raw_is_up, bool) else None
            if is_up is None:
                errors.append(f"{name}: interface operational state is unavailable.")
            interfaces.append(
                TrafficInterfaceStats(
                    name=name,
                    counters=TrafficCounters(**values),
                    is_up=is_up,
                )
            )

    if raw_counters is None:
        status = "unavailable"
    elif errors or missing_counter_data:
        status = "partial"
    else:
        status = "complete"

    return TrafficSnapshot(
        observed_at=observed_at,
        monotonic_seconds=captured_monotonic,
        interfaces=tuple(interfaces),
        status=status,
        errors=tuple(errors),
        elapsed_seconds=round(max(0.0, monotonic() - started), 6),
    )
