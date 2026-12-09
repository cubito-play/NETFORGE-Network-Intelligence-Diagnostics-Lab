"""Traffic sampling, bounded history, and cancellation-safe monitoring."""

from __future__ import annotations

from collections.abc import Callable
from threading import Event, RLock
import time
from typing import Protocol

from modules.traffic.analyzer import analyze_traffic, calculate_traffic_samples
from modules.traffic.collector import collect_traffic_snapshot
from modules.traffic.models import (
    TrafficMonitorResult,
    TrafficObservation,
    TrafficSample,
    TrafficSnapshot,
    TrafficSummary,
)


class TrafficHistoryStore(Protocol):
    """Storage interface intended to support a future SQLite implementation."""

    def add(self, sample: TrafficSample) -> None:
        """Store one per-interface sample."""

    def get_recent(
        self,
        limit: int | None = None,
        interface: str | None = None,
    ) -> tuple[TrafficSample, ...]:
        """Return recent samples in chronological order."""


class InMemoryTrafficHistoryStore:
    """Thread-safe bounded history that is local to the current process."""

    def __init__(self, max_samples: int = 1000) -> None:
        if not 1 <= max_samples <= 100000:
            raise ValueError("Traffic history size must be between 1 and 100000.")
        self._max_samples = max_samples
        self._samples: list[TrafficSample] = []
        self._lock = RLock()

    def add(self, sample: TrafficSample) -> None:
        with self._lock:
            self._samples.append(sample)
            if len(self._samples) > self._max_samples:
                del self._samples[: len(self._samples) - self._max_samples]

    def get_recent(
        self,
        limit: int | None = None,
        interface: str | None = None,
    ) -> tuple[TrafficSample, ...]:
        if limit is not None and limit < 1:
            raise ValueError("Traffic history limit must be greater than zero.")
        with self._lock:
            samples = tuple(self._samples)
        if interface is not None:
            samples = tuple(sample for sample in samples if sample.interface == interface)
        return samples if limit is None else samples[-limit:]


SnapshotCollector = Callable[[], TrafficSnapshot]
WaitFunction = Callable[[float], bool]
ObservationCallback = Callable[[TrafficObservation], None]
MAX_MONITOR_DURATION_SECONDS = 300.0


class TrafficService:
    """Coordinate real snapshots, rate calculations, and in-memory history."""

    def __init__(
        self,
        history_store: TrafficHistoryStore | None = None,
        snapshot_collector: SnapshotCollector | None = None,
    ) -> None:
        self.history_store = (
            history_store
            if history_store is not None
            else InMemoryTrafficHistoryStore()
        )
        self._snapshot_collector = snapshot_collector or collect_traffic_snapshot
        self._previous_snapshot: TrafficSnapshot | None = None
        self._latest_snapshot: TrafficSnapshot | None = None
        self._lock = RLock()

    @property
    def latest_snapshot(self) -> TrafficSnapshot | None:
        with self._lock:
            return self._latest_snapshot

    def sample(self) -> TrafficObservation:
        with self._lock:
            snapshot = self._snapshot_collector()
            samples = calculate_traffic_samples(self._previous_snapshot, snapshot)
            for sample in samples:
                self.history_store.add(sample)
            self._previous_snapshot = snapshot
            self._latest_snapshot = snapshot
            return TrafficObservation(snapshot=snapshot, samples=samples)

    def history(
        self,
        limit: int | None = None,
        interface: str | None = None,
    ) -> tuple[TrafficSample, ...]:
        return self.history_store.get_recent(limit=limit, interface=interface)

    def summary(self) -> TrafficSummary:
        with self._lock:
            return analyze_traffic(
                self.history_store.get_recent(),
                current_snapshot=self._latest_snapshot,
            )


def monitor_traffic(
    service: TrafficService,
    sample_count: int = 5,
    interval_seconds: float = 1.0,
    stop_event: Event | None = None,
    wait_function: WaitFunction | None = None,
    on_observation: ObservationCallback | None = None,
    monotonic_clock: Callable[[], float] | None = None,
) -> TrafficMonitorResult:
    """Take a bounded series of samples; interruption returns collected results."""

    if not 1 <= sample_count <= 100:
        raise ValueError("Sample count must be between 1 and 100.")
    if interval_seconds < 0.1 or interval_seconds > 60:
        raise ValueError("Sampling interval must be between 0.1 and 60 seconds.")
    if (sample_count - 1) * interval_seconds > MAX_MONITOR_DURATION_SECONDS:
        raise ValueError(
            f"Monitoring duration cannot exceed {MAX_MONITOR_DURATION_SECONDS:g} seconds."
        )

    clock = monotonic_clock or time.monotonic
    started = clock()
    cancellation = stop_event if stop_event is not None else Event()
    waiter = wait_function or cancellation.wait
    observations: list[TrafficObservation] = []
    status = "complete"
    try:
        for index in range(sample_count):
            if index:
                if waiter(interval_seconds) or cancellation.is_set():
                    status = "cancelled"
                    break
            elif cancellation.is_set():
                status = "cancelled"
                break

            observation = service.sample()
            observations.append(observation)
            if on_observation is not None:
                on_observation(observation)
    except KeyboardInterrupt:
        status = "cancelled"

    return TrafficMonitorResult(
        status=status,
        observations=tuple(observations),
        elapsed_seconds=round(max(0.0, clock() - started), 6),
    )


DEFAULT_TRAFFIC_SERVICE = TrafficService()
