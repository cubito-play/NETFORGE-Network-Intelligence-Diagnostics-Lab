"""Single-threaded network monitor loop with bounded scheduling behavior."""

from __future__ import annotations

from collections.abc import Callable
from threading import Event
import time

from modules.monitor.scheduler import next_deadline, wait_until


Clock = Callable[[], float]
WaitFunction = Callable[[float], bool]


def validate_monitor_options(
    interval_seconds: float,
    duration_seconds: float | None,
    connectivity_interval_seconds: float,
) -> None:
    if not 0.1 <= interval_seconds <= 60:
        raise ValueError("Monitor interval must be between 0.1 and 60 seconds.")
    if duration_seconds is not None and not 0.1 <= duration_seconds <= 86400:
        raise ValueError(
            "Monitor duration must be between 0.1 seconds and 24 hours."
        )
    if not 5 <= connectivity_interval_seconds <= 3600:
        raise ValueError(
            "Connectivity check interval must be between 5 and 3600 seconds."
        )


def wait_for_cycle(
    deadline: float,
    duration_deadline: float | None,
    stop_event: Event,
    clock: Clock,
    wait_function: WaitFunction | None = None,
) -> bool:
    """Wait for the next cycle or duration end; return true on cancellation."""

    actual_deadline = (
        min(deadline, duration_deadline)
        if duration_deadline is not None
        else deadline
    )
    return wait_until(
        actual_deadline,
        stop_event=stop_event,
        clock=clock,
        wait_function=wait_function,
    )


def advance_cycle_deadline(
    deadline: float,
    interval_seconds: float,
    now: float,
) -> tuple[float, int]:
    """Advance one cadence slot and count skipped slots after a slow collection."""

    return next_deadline(deadline, interval_seconds, now)
