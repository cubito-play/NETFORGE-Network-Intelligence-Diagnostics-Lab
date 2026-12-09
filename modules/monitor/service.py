"""Network monitor orchestration, bounded storage, and optional connectivity checks."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from threading import Event, Lock, RLock
import time
from typing import Protocol
from uuid import uuid4

from modules.diagnostics import diagnose_dns, diagnose_gateway
from modules.diagnostics.models import DNSDiagnostic, GatewayDiagnostic
from modules.monitor.analyzer import (
    analyze_sample_transition,
    classify_dns_check,
    classify_gateway_check,
)
from modules.monitor.models import (
    ConnectivityCheck,
    MonitorEvent,
    MonitorResult,
    MonitorSample,
    MonitorStatus,
)
from modules.monitor.monitor import (
    advance_cycle_deadline,
    validate_monitor_options,
    wait_for_cycle,
)
from modules.system import SystemNetworkInfo, get_system_network_info
from modules.traffic import DEFAULT_TRAFFIC_SERVICE, TrafficObservation, TrafficService


class MonitorHistoryStore(Protocol):
    """Bounded sample/event store interface suitable for future SQLite storage."""

    def add_sample(self, sample: MonitorSample) -> None:
        """Store a monitor sample."""

    def add_event(self, event: MonitorEvent) -> None:
        """Store an event."""

    def get_samples(self, limit: int | None = None) -> tuple[MonitorSample, ...]:
        """Return recent monitor samples in chronological order."""

    def get_events(
        self,
        limit: int | None = None,
        category: str | None = None,
    ) -> tuple[MonitorEvent, ...]:
        """Return recent events in chronological order."""


class InMemoryMonitorHistoryStore:
    """Thread-safe bounded in-memory store; does not persist across processes."""

    def __init__(self, max_samples: int = 1000, max_events: int = 2000) -> None:
        if not 1 <= max_samples <= 100000:
            raise ValueError("Monitor sample history must be between 1 and 100000.")
        if not 1 <= max_events <= 100000:
            raise ValueError("Monitor event history must be between 1 and 100000.")
        self._max_samples = max_samples
        self._max_events = max_events
        self._samples: list[MonitorSample] = []
        self._events: list[MonitorEvent] = []
        self._lock = RLock()

    def add_sample(self, sample: MonitorSample) -> None:
        with self._lock:
            self._samples.append(sample)
            if len(self._samples) > self._max_samples:
                del self._samples[: len(self._samples) - self._max_samples]

    def add_event(self, event: MonitorEvent) -> None:
        with self._lock:
            self._events.append(event)
            if len(self._events) > self._max_events:
                del self._events[: len(self._events) - self._max_events]

    def get_samples(self, limit: int | None = None) -> tuple[MonitorSample, ...]:
        if limit is not None and limit < 1:
            raise ValueError("Monitor sample limit must be greater than zero.")
        with self._lock:
            values = tuple(self._samples)
        return values if limit is None else values[-limit:]

    def get_events(
        self,
        limit: int | None = None,
        category: str | None = None,
    ) -> tuple[MonitorEvent, ...]:
        if limit is not None and limit < 1:
            raise ValueError("Monitor event limit must be greater than zero.")
        with self._lock:
            values = tuple(self._events)
        if category is not None:
            values = tuple(item for item in values if item.category == category)
        return values if limit is None else values[-limit:]


SnapshotProvider = Callable[[], TrafficObservation]
ConnectivityProvider = Callable[[], tuple[ConnectivityCheck, ...]]
GatewayProbe = Callable[..., GatewayDiagnostic]
DNSProbe = Callable[..., DNSDiagnostic]
Clock = Callable[[], float]
WaitFunction = Callable[[float], bool]
WallClock = Callable[[], datetime]
UpdateCallback = Callable[[MonitorSample, tuple[MonitorEvent, ...]], None]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def collect_connectivity_checks(
    hostname: str = "example.com",
    dns_timeout_seconds: float = 2.0,
    gateway_timeout_ms: int = 1000,
    network_info_provider: Callable[[], SystemNetworkInfo] | None = None,
    gateway_probe: GatewayProbe | None = None,
    dns_probe: DNSProbe | None = None,
) -> tuple[ConnectivityCheck, ...]:
    """Run one bounded gateway ping and DNS lookup using existing diagnostics."""

    started = time.perf_counter()
    info: SystemNetworkInfo | None = None
    info_error: Exception | None = None
    try:
        info = (network_info_provider or get_system_network_info)()
    except Exception as exc:
        info_error = exc

    try:
        if info_error is not None or info is None:
            raise RuntimeError(f"System network snapshot unavailable: {info_error}")
        gateway_result = (gateway_probe or diagnose_gateway)(
            count=1,
            timeout_ms=gateway_timeout_ms,
            network_info_provider=lambda: info,
        )
        ping = gateway_result.ping
        ping_status = ping.status if ping is not None else None
        if (
            ping is not None
            and ping.samples
            and all(sample.status == "timeout" for sample in ping.samples)
        ):
            ping_status = "timeout"
        gateway_check = classify_gateway_check(
            gateway=gateway_result.gateway,
            ping_status=ping_status,
            received_count=ping.received_count if ping is not None else None,
            elapsed_seconds=ping.elapsed_seconds if ping is not None else None,
            source=gateway_result.source,
        )
    except Exception as exc:
        gateway_check = ConnectivityCheck(
            kind="gateway_icmp",
            status="inconclusive",
            target=None,
            detail=f"Gateway check failed before a result was available: {exc}",
            elapsed_seconds=round(time.perf_counter() - started, 6),
            source="NETFORGE Connectivity Diagnostics",
        )

    dns_started = time.perf_counter()
    try:
        if info_error is not None or info is None:
            raise RuntimeError(f"System network snapshot unavailable: {info_error}")
        dns_result = (dns_probe or diagnose_dns)(
            hostname=hostname,
            timeout=dns_timeout_seconds,
            network_info_provider=lambda: info,
        )
        dns_check = classify_dns_check(
            hostname=dns_result.hostname,
            dns_status=dns_result.dns_status,
            error=dns_result.error,
            elapsed_seconds=dns_result.elapsed_seconds,
            source=dns_result.source,
        )
    except Exception as exc:
        dns_check = ConnectivityCheck(
            kind="dns",
            status="inconclusive",
            target=hostname,
            detail=f"DNS check failed before a result was available: {exc}",
            elapsed_seconds=round(time.perf_counter() - dns_started, 6),
            source="NETFORGE Connectivity Diagnostics",
        )

    return gateway_check, dns_check


def _check_collection_errors(
    checks: tuple[ConnectivityCheck, ...],
) -> tuple[str, ...]:
    return tuple(
        f"{check.kind}: {check.detail}"
        for check in checks
        if check.status == "inconclusive"
        and "failed before a result was available" in check.detail
    )


class NetworkMonitorService:
    """Synchronous monitor coordinator with bounded history and no worker queue."""

    def __init__(
        self,
        traffic_service: TrafficService | None = None,
        history_store: MonitorHistoryStore | None = None,
        connectivity_provider: ConnectivityProvider | None = None,
    ) -> None:
        self.traffic_service = (
            traffic_service
            if traffic_service is not None
            else DEFAULT_TRAFFIC_SERVICE
        )
        self.history_store = (
            history_store
            if history_store is not None
            else InMemoryMonitorHistoryStore()
        )
        self._connectivity_provider = connectivity_provider
        self._run_lock = Lock()
        self._state_lock = RLock()
        self._status = MonitorStatus(
            running=False,
            session_id=None,
            status="idle",
            started_at=None,
            ended_at=None,
            interval_seconds=None,
            duration_seconds=None,
            connectivity_enabled=False,
            sample_count=0,
            event_count=0,
            latest_sample_at=None,
            errors=(),
        )
        self._last_sample: MonitorSample | None = None
        self._last_connectivity_checks: tuple[ConnectivityCheck, ...] | None = None

    def status(self) -> MonitorStatus:
        with self._state_lock:
            return self._status

    def history(
        self,
        sample_limit: int = 100,
        event_limit: int = 100,
        category: str | None = None,
    ) -> tuple[tuple[MonitorSample, ...], tuple[MonitorEvent, ...]]:
        return (
            self.history_store.get_samples(limit=sample_limit),
            self.history_store.get_events(limit=event_limit, category=category),
        )

    def _set_status(self, status: MonitorStatus) -> None:
        with self._state_lock:
            self._status = status

    def start(
        self,
        interval_seconds: float = 1.0,
        duration_seconds: float | None = None,
        interface: str | None = None,
        connectivity_enabled: bool = False,
        connectivity_interval_seconds: float = 30.0,
        connectivity_hostname: str = "example.com",
        stop_event: Event | None = None,
        wait_function: WaitFunction | None = None,
        monotonic_clock: Clock | None = None,
        wall_clock: WallClock | None = None,
        on_update: UpdateCallback | None = None,
    ) -> MonitorResult:
        validate_monitor_options(
            interval_seconds,
            duration_seconds,
            connectivity_interval_seconds,
        )
        if interface is not None and not interface.strip():
            raise ValueError("Interface filter cannot be empty.")
        if not self._run_lock.acquire(blocking=False):
            raise RuntimeError("A Network Monitor session is already running.")

        clock = monotonic_clock or time.monotonic
        wall = wall_clock or _utc_now
        cancellation = stop_event if stop_event is not None else Event()
        started_monotonic = clock()
        started_at = wall().astimezone(timezone.utc).isoformat()
        session_id = str(uuid4())
        deadline = started_monotonic
        duration_deadline = (
            started_monotonic + duration_seconds
            if duration_seconds is not None
            else None
        )
        next_connectivity_at = started_monotonic
        previous = self._last_sample
        previous_connectivity_checks = self._last_connectivity_checks
        samples_count = 0
        events_count = 0
        errors: list[str] = []
        status_value = "running"
        last_sample_at: str | None = None

        self._set_status(
            MonitorStatus(
                running=True,
                session_id=session_id,
                status="running",
                started_at=started_at,
                ended_at=None,
                interval_seconds=interval_seconds,
                duration_seconds=duration_seconds,
                connectivity_enabled=connectivity_enabled,
                sample_count=0,
                event_count=0,
                latest_sample_at=None,
                errors=(),
            )
        )

        try:
            while True:
                if cancellation.is_set():
                    status_value = "cancelled"
                    break
                now = clock()
                if duration_deadline is not None and now >= duration_deadline:
                    break

                sample_started = clock()
                traffic: TrafficObservation | None = None
                sample_errors: list[str] = []
                try:
                    traffic = self.traffic_service.sample()
                    sample_errors.extend(traffic.snapshot.errors)
                    if traffic.snapshot.status != "complete" and not traffic.snapshot.errors:
                        sample_errors.append(
                            f"Traffic snapshot status: {traffic.snapshot.status}."
                        )
                except Exception as exc:
                    sample_errors.append(f"Traffic sample failed: {exc}")

                checks: tuple[ConnectivityCheck, ...] = ()
                checks_due = (
                    connectivity_enabled
                    and clock() >= next_connectivity_at
                )
                if checks_due:
                    try:
                        checks = (
                            self._connectivity_provider()
                            if self._connectivity_provider is not None
                            else collect_connectivity_checks(
                                hostname=connectivity_hostname
                            )
                        )
                    except Exception as exc:
                        checks = (
                            ConnectivityCheck(
                                kind="connectivity",
                                status="inconclusive",
                                target=None,
                                detail=f"Connectivity check collection failed: {exc}",
                                elapsed_seconds=None,
                                source="NETFORGE Connectivity Diagnostics",
                            ),
                        )
                        sample_errors.append(checks[0].detail)
                    sample_errors.extend(_check_collection_errors(checks))
                    next_connectivity_at = clock() + connectivity_interval_seconds

                observed_at = (
                    traffic.snapshot.observed_at if traffic is not None
                    else wall().astimezone(timezone.utc).isoformat()
                )
                elapsed = max(0.0, clock() - sample_started)
                sample_status = (
                    "partial"
                    if sample_errors
                    or (traffic is not None and traffic.snapshot.status != "complete")
                    else "complete"
                )
                connectivity_statuses = {
                    check.status for check in checks
                }
                if not connectivity_statuses:
                    connectivity_status = "not_run"
                elif connectivity_statuses == {"success"}:
                    connectivity_status = "success"
                elif connectivity_statuses == {"timeout"}:
                    connectivity_status = "timeout"
                elif connectivity_statuses == {"failure_observed"}:
                    connectivity_status = "failure_observed"
                elif connectivity_statuses == {"inconclusive"}:
                    connectivity_status = "inconclusive"
                else:
                    connectivity_status = "partial"
                current = MonitorSample(
                    timestamp=observed_at,
                    elapsed_seconds=round(elapsed, 6),
                    traffic=traffic,
                    connectivity_checks=checks,
                    connectivity_status=connectivity_status,
                    errors=tuple(sample_errors),
                    status=sample_status,
                )
                events = analyze_sample_transition(
                    previous=previous,
                    current=current,
                    interface=interface,
                    previous_connectivity_checks=previous_connectivity_checks,
                )
                self.history_store.add_sample(current)
                for event in events:
                    self.history_store.add_event(event)
                samples_count += 1
                events_count += len(events)
                last_sample_at = observed_at
                if sample_errors:
                    errors.extend(sample_errors)
                    errors = errors[-100:]

                if checks:
                    previous_connectivity_checks = checks
                    self._last_connectivity_checks = checks
                previous = current
                self._last_sample = current
                if on_update is not None:
                    on_update(current, events)

                self._set_status(
                    MonitorStatus(
                        running=True,
                        session_id=session_id,
                        status="running",
                        started_at=started_at,
                        ended_at=None,
                        interval_seconds=interval_seconds,
                        duration_seconds=duration_seconds,
                        connectivity_enabled=connectivity_enabled,
                        sample_count=samples_count,
                        event_count=events_count,
                        latest_sample_at=last_sample_at,
                        errors=tuple(errors),
                    )
                )

                now = clock()
                deadline, skipped = advance_cycle_deadline(
                    deadline,
                    interval_seconds,
                    now,
                )
                if skipped:
                    scheduling_event = MonitorEvent(
                        timestamp=wall().astimezone(timezone.utc).isoformat(),
                        category="collection_delay",
                        description="Slow collection caused missed schedule slots; skipped them instead of queueing work.",
                        evidence=(
                            f"Skipped slots: {skipped}.",
                            f"Configured interval: {interval_seconds:.3f}s.",
                        ),
                    )
                    self.history_store.add_event(scheduling_event)
                    events_count += 1
                if wait_for_cycle(
                    deadline=deadline,
                    duration_deadline=duration_deadline,
                    stop_event=cancellation,
                    clock=clock,
                    wait_function=wait_function,
                ):
                    status_value = "cancelled"
                    break

            if status_value == "running":
                status_value = "partial" if errors else "complete"
        except KeyboardInterrupt:
            status_value = "cancelled"
        except Exception as exc:
            failure = f"Monitor session failed: {exc}"
            errors.append(failure)
            errors = errors[-100:]
            self.history_store.add_event(
                MonitorEvent(
                    timestamp=wall().astimezone(timezone.utc).isoformat(),
                    category="collection_failure",
                    description="The monitor session ended after an unexpected internal failure.",
                    evidence=(failure,),
                )
            )
            events_count += 1
            status_value = "partial"
        finally:
            ended_at = wall().astimezone(timezone.utc).isoformat()
            elapsed_total = max(0.0, clock() - started_monotonic)
            self._set_status(
                MonitorStatus(
                    running=False,
                    session_id=session_id,
                    status=status_value,
                    started_at=started_at,
                    ended_at=ended_at,
                    interval_seconds=interval_seconds,
                    duration_seconds=duration_seconds,
                    connectivity_enabled=connectivity_enabled,
                    sample_count=samples_count,
                    event_count=events_count,
                    latest_sample_at=last_sample_at,
                    errors=tuple(errors),
                )
            )
            self._run_lock.release()

        return MonitorResult(
            session_id=session_id,
            status=status_value,
            started_at=started_at,
            ended_at=ended_at,
            elapsed_seconds=round(elapsed_total, 6),
            interval_seconds=interval_seconds,
            duration_seconds=duration_seconds,
            connectivity_enabled=connectivity_enabled,
            sample_count=samples_count,
            event_count=events_count,
            errors=tuple(errors),
        )


DEFAULT_NETWORK_MONITOR = NetworkMonitorService()
