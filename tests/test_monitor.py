import json
from datetime import datetime, timezone
from threading import Event
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

import cli.commands as commands
from cli.app import app
from modules.diagnostics.models import PingResult, PingSample
from modules.monitor import (
    ConnectivityCheck,
    InMemoryMonitorHistoryStore,
    NetworkMonitorService,
    analyze_sample_transition,
    classify_dns_check,
    classify_gateway_check,
    collect_connectivity_checks,
)
from modules.monitor.models import MonitorSample
from modules.monitor.scheduler import next_deadline, wait_until
from modules.system import SystemNetworkInfo
from modules.traffic import (
    TrafficCounters,
    TrafficInterfaceStats,
    TrafficObservation,
    TrafficService,
    TrafficSnapshot,
)


runner = CliRunner()


def _interface(
    name: str = "Wi-Fi",
    sent: int = 0,
    received: int = 0,
    packets_sent: int = 10,
    packets_received: int = 20,
    errors_sent: int = 0,
    errors_received: int = 0,
    drops_sent: int = 0,
    drops_received: int = 0,
    is_up: bool | None = True,
) -> TrafficInterfaceStats:
    return TrafficInterfaceStats(
        name=name,
        counters=TrafficCounters(
            bytes_sent=sent,
            bytes_received=received,
            packets_sent=packets_sent,
            packets_received=packets_received,
            errors_sent=errors_sent,
            errors_received=errors_received,
            drops_sent=drops_sent,
            drops_received=drops_received,
        ),
        is_up=is_up,
    )


def _snapshot(
    at: float,
    interfaces: tuple[TrafficInterfaceStats, ...] = (_interface(),),
    status: str = "complete",
    errors: tuple[str, ...] = (),
) -> TrafficSnapshot:
    return TrafficSnapshot(
        observed_at=datetime.fromtimestamp(
            1_700_000_000 + at,
            timezone.utc,
        ).isoformat(),
        monotonic_seconds=at,
        interfaces=interfaces,
        status=status,
        errors=errors,
        elapsed_seconds=0.001,
    )


def _service(snapshots, history=None) -> NetworkMonitorService:
    traffic = TrafficService(snapshot_collector=lambda: next(snapshots))
    return NetworkMonitorService(
        traffic_service=traffic,
        history_store=history,
    )


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def wait(self, seconds: float) -> bool:
        self.now += seconds
        return False


def _wall_clock() -> datetime:
    return datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_monitor_duration_and_interval_produce_expected_samples() -> None:
    snapshots = iter(
        _snapshot(float(index)) for index in range(5)
    )
    service = _service(snapshots)
    clock = FakeClock()
    result = service.start(
        interval_seconds=0.1,
        duration_seconds=0.25,
        monotonic_clock=clock,
        wait_function=clock.wait,
        wall_clock=_wall_clock,
    )

    assert result.status == "complete"
    assert result.interval_seconds == 0.1
    assert result.duration_seconds == 0.25
    assert result.sample_count == 3
    assert service.status().running is False
    assert service.status().status == "complete"


def test_monitor_can_be_cancelled_safely_after_a_sample() -> None:
    snapshots = iter(_snapshot(float(index)) for index in range(3))
    service = _service(snapshots)
    clock = FakeClock()
    cancellation = Event()

    def stop_after_update(sample, events) -> None:
        cancellation.set()

    result = service.start(
        interval_seconds=0.1,
        stop_event=cancellation,
        wait_function=clock.wait,
        monotonic_clock=clock,
        wall_clock=_wall_clock,
        on_update=stop_after_update,
    )

    assert result.status == "cancelled"
    assert result.sample_count == 1
    assert service.status().running is False


def test_monitor_interruption_via_keyboard_interrupt_is_recorded() -> None:
    snapshots = iter(_snapshot(float(index)) for index in range(2))
    service = _service(snapshots)
    clock = FakeClock()

    def interrupt(_seconds: float) -> bool:
        raise KeyboardInterrupt

    result = service.start(
        interval_seconds=0.1,
        wait_function=interrupt,
        monotonic_clock=clock,
        wall_clock=_wall_clock,
    )
    assert result.status == "cancelled"
    assert result.sample_count == 1
    assert service.status().status == "cancelled"


def test_scheduler_skips_missed_deadlines_instead_of_catching_up() -> None:
    deadline, skipped = next_deadline(0.0, 1.0, 3.2)
    assert deadline == 4.0
    assert skipped == 3


def test_scheduler_wait_is_cancelled_by_event() -> None:
    stop = Event()
    stop.set()
    assert wait_until(10.0, stop_event=stop, clock=lambda: 0.0)


def test_interfaces_appearing_and_disappearing_create_observational_events() -> None:
    snapshots = iter(
        (
            _snapshot(0, (_interface("Wi-Fi"),)),
            _snapshot(1, (_interface("Ethernet"), _interface("Wi-Fi"))),
            _snapshot(2, (_interface("Ethernet"),)),
        )
    )
    store = InMemoryMonitorHistoryStore()
    service = _service(snapshots, store)
    clock = FakeClock()
    stop = Event()
    updates = 0

    def stop_after_three(sample, events) -> None:
        nonlocal updates
        updates += 1
        if updates == 3:
            stop.set()

    result = service.start(
        interval_seconds=0.1,
        stop_event=stop,
        wait_function=clock.wait,
        monotonic_clock=clock,
        wall_clock=_wall_clock,
        on_update=stop_after_three,
    )
    events = store.get_events()
    assert result.sample_count == 3
    assert any(event.category == "interface_detected" and event.interface == "Wi-Fi" for event in events)
    assert any(event.category == "interface_detected" and event.interface == "Ethernet" for event in events)
    removed = next(event for event in events if event.category == "interface_not_observed")
    assert removed.interface == "Wi-Fi"
    assert "unknown" in removed.description


def test_traffic_rate_changes_and_error_counters_create_events() -> None:
    previous_observation = TrafficObservation(
        snapshot=_snapshot(0, (_interface(sent=0, received=0),)),
        samples=(
            _fake_traffic_sample(
                "Wi-Fi",
                sent=0,
                received=0,
                upload_rate=0,
                download_rate=0,
            ),
        ),
    )
    current_observation = TrafficObservation(
        snapshot=_snapshot(
            1,
            (
                _interface(
                    sent=2_000_000,
                    received=3_000_000,
                    errors_sent=1,
                    drops_received=2,
                ),
            ),
        ),
        samples=(
            _fake_traffic_sample(
                "Wi-Fi",
                sent=2_000_000,
                received=3_000_000,
                upload_rate=2_000_000,
                download_rate=3_000_000,
                errors_sent=1,
                drops_received=2,
            ),
        ),
    )
    previous = MonitorSample(
        timestamp="t0",
        elapsed_seconds=0.01,
        traffic=previous_observation,
        connectivity_checks=(),
        connectivity_status="not_run",
        errors=(),
        status="complete",
    )
    current = MonitorSample(
        timestamp="t1",
        elapsed_seconds=0.01,
        traffic=current_observation,
        connectivity_checks=(),
        connectivity_status="not_run",
        errors=(),
        status="complete",
    )

    events = analyze_sample_transition(
        previous,
        current,
        significant_rate_change_bytes_per_second=1_000_000,
    )

    assert any(event.category == "traffic_rate_change" for event in events)
    errors_event = next(
        event for event in events if event.category == "errors_or_drops_increased"
    )
    assert "send errors: 0 -> 1" in errors_event.evidence
    assert "receive drops: 0 -> 2" in errors_event.evidence
    assert errors_event.as_dict()["timestamp"] == "t1"


def test_interface_operational_state_change_is_reported_without_cause_inference() -> None:
    previous = MonitorSample(
        timestamp="t0",
        elapsed_seconds=0,
        traffic=TrafficObservation(
            snapshot=_snapshot(0, (_interface(is_up=True),)),
            samples=(_fake_traffic_sample("Wi-Fi", 0, 0, 0, 0),),
        ),
        connectivity_checks=(),
        connectivity_status="not_run",
        errors=(),
        status="complete",
    )
    current = MonitorSample(
        timestamp="t1",
        elapsed_seconds=0,
        traffic=TrafficObservation(
            snapshot=_snapshot(1, (_interface(is_up=False),)),
            samples=(
                _fake_traffic_sample(
                    "Wi-Fi",
                    0,
                    0,
                    0,
                    0,
                    interface_up=False,
                ),
            ),
        ),
        connectivity_checks=(),
        connectivity_status="not_run",
        errors=(),
        status="complete",
    )

    events = analyze_sample_transition(previous, current)

    event = next(
        item for item in events if item.category == "interface_state_changed"
    )
    assert event.interface == "Wi-Fi"
    assert event.evidence == ("Previous state: True.", "Current state: False.")
    assert "attack" not in event.description.lower()


def _fake_traffic_sample(
    interface: str,
    sent: int,
    received: int,
    upload_rate: float,
    download_rate: float,
    errors_sent: int = 0,
    drops_received: int = 0,
    interface_up: bool | None = True,
):
    from modules.traffic.models import TrafficSample

    return TrafficSample(
        interface=interface,
        observed_at="timestamp",
        counters=TrafficCounters(
            bytes_sent=sent,
            bytes_received=received,
            packets_sent=1,
            packets_received=2,
            errors_sent=errors_sent,
            errors_received=0,
            drops_sent=0,
            drops_received=drops_received,
        ),
        interface_up=interface_up,
        interval_seconds=1.0,
        bytes_sent_delta=sent,
        bytes_received_delta=received,
        upload_bytes_per_second=upload_rate,
        download_bytes_per_second=download_rate,
        upload_kb_per_second=upload_rate / 1000,
        download_kb_per_second=download_rate / 1000,
        upload_mb_per_second=upload_rate / 1_000_000,
        download_mb_per_second=download_rate / 1_000_000,
        status="measured",
        unavailable=(),
    )


def test_collection_failure_is_recorded_without_terminating_session() -> None:
    class BrokenTrafficService:
        def sample(self):
            raise OSError("counter read failed")

    service = NetworkMonitorService(traffic_service=BrokenTrafficService())
    clock = FakeClock()
    result = service.start(
        interval_seconds=0.1,
        duration_seconds=0.1,
        monotonic_clock=clock,
        wait_function=clock.wait,
        wall_clock=_wall_clock,
    )
    samples, events = service.history()
    assert result.status == "partial"
    assert result.sample_count == 1
    assert samples[0].traffic is None
    assert "counter read failed" in samples[0].errors[0]
    assert events[0].category == "collection_failure"
    assert events[0].evidence == samples[0].errors


def test_empty_interface_snapshot_is_valid_and_does_not_invent_devices() -> None:
    snapshots = iter((_snapshot(0, ()),))
    service = _service(snapshots)
    clock = FakeClock()
    result = service.start(
        duration_seconds=0.1,
        monotonic_clock=clock,
        wait_function=clock.wait,
        wall_clock=_wall_clock,
    )
    samples, events = service.history()
    assert result.sample_count == 1
    assert samples[0].traffic.snapshot.interfaces == ()
    assert not any(event.category == "interface_detected" for event in events)


def test_history_limits_samples_and_events() -> None:
    store = InMemoryMonitorHistoryStore(max_samples=2, max_events=1)
    snapshots = iter(_snapshot(float(i)) for i in range(4))
    service = _service(snapshots, store)
    clock = FakeClock()
    stop = Event()
    count = 0

    def stop_after_samples(sample, events):
        nonlocal count
        count += 1
        if count == 4:
            stop.set()

    service.start(
        interval_seconds=0.1,
        stop_event=stop,
        wait_function=clock.wait,
        monotonic_clock=clock,
        wall_clock=_wall_clock,
        on_update=stop_after_samples,
    )
    samples, events = service.history(sample_limit=10, event_limit=10)
    assert len(samples) == 2
    assert len(events) == 1


def test_connectivity_classifiers_represent_success_failure_timeout_unknown() -> None:
    assert classify_gateway_check(
        "192.0.2.1", "success", 1, 0.01, "ping"
    ).status == "success"
    assert classify_gateway_check(
        "192.0.2.1", "no_response", 0, 1.0, "ping"
    ).status == "failure_observed"
    assert classify_gateway_check(
        "192.0.2.1", "timeout", 0, 1.0, "ping"
    ).status == "timeout"
    assert classify_gateway_check(
        None, None, None, None, "system"
    ).status == "inconclusive"
    assert classify_dns_check(
        "host.invalid", "NXDOMAIN", "name does not exist", 0.1, "dnspython"
    ).status == "success"
    assert classify_dns_check(
        "host.invalid", "TIMEOUT", "timed out", 2.0, "dnspython"
    ).status == "timeout"


def test_connectivity_changes_are_compared_across_omitted_checks() -> None:
    previous = MonitorSample(
        timestamp="old",
        elapsed_seconds=0,
        traffic=None,
        connectivity_checks=(
            ConnectivityCheck("dns", "success", "example.com", "response", 0.1, "dns"),
        ),
        connectivity_status="success",
        errors=(),
        status="complete",
    )
    current = MonitorSample(
        timestamp="new",
        elapsed_seconds=0,
        traffic=None,
        connectivity_checks=(
            ConnectivityCheck("dns", "timeout", "example.com", "timeout", 2.0, "dns"),
        ),
        connectivity_status="timeout",
        errors=(),
        status="complete",
    )
    events = analyze_sample_transition(previous, current)
    event = next(item for item in events if item.category == "connectivity_changed")
    assert "Previous status: success." in event.evidence
    assert "Current status: timeout." in event.evidence
    assert "does not establish internet availability" in event.evidence[-1]


def test_optional_connectivity_uses_existing_diagnostics_and_one_system_snapshot() -> None:
    info = SystemNetworkInfo(
        interfaces=(),
        gateways={"IPv4": "192.0.2.1"},
        dns_servers=(),
        routes=(),
        dhcp_servers=(),
        elapsed_seconds=0.01,
        unavailable=(),
    )
    calls = []

    def gateway_probe(**kwargs):
        calls.append("gateway")
        ping = PingResult(
            target="192.0.2.1",
            samples=(
                PingSample(1, "timeout", None, None, "request timed out"),
            ),
            sent_count=1,
            received_count=0,
            packet_loss_percent=100.0,
            minimum_ms=None,
            maximum_ms=None,
            average_ms=None,
            jitter_ms=None,
            elapsed_seconds=1.0,
            status="no_response",
            source="ping",
        )
        return SimpleNamespace(
            gateway="192.0.2.1",
            ping=ping,
            source="gateway diag",
        )

    def dns_probe(**kwargs):
        calls.append("dns")
        return SimpleNamespace(
            hostname="example.com",
            dns_status="TIMEOUT",
            error="timed out",
            elapsed_seconds=2.0,
            source="DNS diag",
        )

    checked = collect_connectivity_checks(
        network_info_provider=lambda: (calls.append("system") or info),
        gateway_probe=gateway_probe,
        dns_probe=dns_probe,
    )
    assert calls == ["system", "gateway", "dns"]
    assert [item.status for item in checked] == ["timeout", "timeout"]


def test_connectivity_cadence_avoids_running_checks_every_sample() -> None:
    snapshots = iter(_snapshot(float(i)) for i in range(10))
    calls = []
    service = NetworkMonitorService(
        traffic_service=TrafficService(snapshot_collector=lambda: next(snapshots)),
        connectivity_provider=lambda: (
            calls.append("check")
            or (
                ConnectivityCheck(
                    "dns",
                    "success",
                    "example.com",
                    "response observed",
                    0.1,
                    "test",
                ),
            )
        ),
    )
    clock = FakeClock()
    result = service.start(
        interval_seconds=1,
        duration_seconds=5.1,
        connectivity_enabled=True,
        connectivity_interval_seconds=5,
        monotonic_clock=clock,
        wait_function=clock.wait,
        wall_clock=_wall_clock,
    )
    samples, _events = service.history()
    assert result.sample_count == 6
    assert len(calls) == 2
    assert sum(bool(sample.connectivity_checks) for sample in samples) == 2
    assert sum(sample.connectivity_status == "not_run" for sample in samples) == 4


def test_invalid_options_and_parallel_start_are_rejected() -> None:
    service = NetworkMonitorService()
    with pytest.raises(ValueError, match="interval"):
        service.start(interval_seconds=0.01, duration_seconds=1)
    assert not service.status().running


def test_monitor_cli_registered_json_and_process_local_status(monkeypatch) -> None:
    help_result = runner.invoke(app, ["monitor", "--help"])
    assert help_result.exit_code == 0
    for command in ("start", "status", "history"):
        assert command in help_result.stdout
    assert "stop" not in help_result.stdout

    snapshots = iter(_snapshot(float(i)) for i in range(3))
    service = _service(snapshots)
    monkeypatch.setattr(commands, "DEFAULT_NETWORK_MONITOR", service)
    result = runner.invoke(
        app,
        ["monitor", "start", "--duration", "0.1", "--json"],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["result"]["status"] == "complete"
    assert payload["result"]["sample_count"] == 1
    assert payload["samples"][0]["connectivity_status"] == "not_run"

    status_result = runner.invoke(app, ["monitor", "status", "--json"])
    assert status_result.exit_code == 0
    status = json.loads(status_result.stdout)
    assert status["running"] is False
    assert status["status"] == "complete"

    history_result = runner.invoke(app, ["monitor", "history", "--json"])
    assert history_result.exit_code == 0
    assert json.loads(history_result.stdout)["sample_count"] == 1


def test_monitor_cli_empty_history_json() -> None:
    result = runner.invoke(app, ["monitor", "history", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["status"] == "empty"
    assert payload["samples"] == []
    assert payload["events"] == []
