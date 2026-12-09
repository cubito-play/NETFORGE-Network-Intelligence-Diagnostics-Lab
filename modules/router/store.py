"""Observation store interface and bounded in-memory implementation."""

from threading import RLock
from typing import Protocol

from modules.router.models import RouterObservation


class ObservationStore(Protocol):
    """Minimal interface intended for a future SQLite-backed implementation."""

    def add(self, observation: RouterObservation) -> None:
        """Store an observation."""

    def get_all(self, limit: int | None = None) -> tuple[RouterObservation, ...]:
        """Return observations in chronological order."""


class InMemoryObservationStore:
    """Thread-safe, bounded storage that does not persist across processes."""

    def __init__(self, max_items: int = 1000) -> None:
        if not 1 <= max_items <= 10000:
            raise ValueError("In-memory history size must be between 1 and 10000.")
        self._max_items = max_items
        self._observations: list[RouterObservation] = []
        self._lock = RLock()

    def add(self, observation: RouterObservation) -> None:
        with self._lock:
            self._observations.append(observation)
            if len(self._observations) > self._max_items:
                del self._observations[: len(self._observations) - self._max_items]

    def get_all(self, limit: int | None = None) -> tuple[RouterObservation, ...]:
        if limit is not None and limit < 1:
            raise ValueError("History limit must be greater than zero.")
        with self._lock:
            observations = tuple(self._observations)
        return observations if limit is None else observations[-limit:]
