"""Single-threaded monotonic scheduler for non-overlapping monitor samples."""

from __future__ import annotations

from collections.abc import Callable
from threading import Event
import time


Clock = Callable[[], float]
WaitFunction = Callable[[float], bool]


def wait_until(
    deadline: float,
    stop_event: Event,
    clock: Clock | None = None,
    wait_function: WaitFunction | None = None,
) -> bool:
    """Wait for an absolute monotonic deadline; return true if interrupted."""

    monotonic = clock or time.monotonic
    waiter = wait_function or stop_event.wait
    while not stop_event.is_set():
        remaining = deadline - monotonic()
        if remaining <= 0:
            return False
        if waiter(remaining):
            return True
    return True


def next_deadline(
    previous_deadline: float,
    interval_seconds: float,
    now: float,
) -> tuple[float, int]:
    """Advance the schedule and skip missed slots rather than queueing samples."""

    deadline = previous_deadline + interval_seconds
    skipped = 0
    if deadline <= now:
        skipped = int((now - deadline) // interval_seconds) + 1
        deadline += skipped * interval_seconds
    return deadline, skipped
