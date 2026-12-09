import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

import cli.commands as commands
from cli.app import app
from modules.traffic import (
    InMemoryTrafficHistoryStore,
    TrafficCounters,
    TrafficInterfaceStats,
    TrafficService,
    TrafficSnapshot,
    analyze_traffic,
    calculate_traffic_samples,
    collect_traffic_snapshot,
    monitor_traffic,
)


runner = CliRunner()


def _raw_counters(
    sent: int = 0,
    received: int = 0,
    packets_sent: int = 0,
    packets_received: int = 0,
    errors_sent: int = 0,
    errors_received: int = 0,
    drops_sent: int = 0,
    drops_received: int = 0,
) -> SimpleNamespace:
    return SimpleNamespace(
        bytes_sent=sent,
        bytes_recv=received,
        packets_sent=packets_sent,
        packets_recv=packets_received,
        errout=errors_sent,
        errin=errors_received,
        dropout=drops_sent,
        dropin=drops_received,
    )


def _interface(
    name: str = "Ethernet",
    sent: int = 0,
    received: int = 0,
    is_up: bool | None = True,
    errors_sent: int = 0,
    errors_received: int = 0,
    drops_sent: int = 0,
    drops_received: int = 0,
) -> TrafficInterfaceStats:
    return TrafficInterfaceStats(
        name=name,
        counters=TrafficCounters(
            bytes_sent=sent,
            bytes_received=received,
            packets_sent=10,
            packets_received=20,
            errors_sent=errors_sent,
            errors_received=errors_received,
            drops_sent=drops_sent,
            drops_received=drops_received,
        ),
        is_up=is_up,
    )


def _snapshot(
    monotonic: float,
    interfaces: tuple[TrafficInterfaceStats, ...] | None = None,
    status: str = "complete",
    errors: tuple[str, ...] = (),
) -> TrafficSnapshot:
    return TrafficSnapshot(
        observed_at=datetime.fromtimestamp(
            1_700_000_000 + monotonic,
            timezone.utc,
        ).isoformat(),
        monotonic_seconds=monotonic,
        interfaces=interfaces if interfaces is not None else (_interface(),),
        status=status,
        errors=errors,
        elapsed_seconds=0.001,
    )


def test_collector_reads_pernic_counters_and_preserves_interface_name() -> None:
    calls = []
    snapshot = collect_traffic_snapshot(
        counter_provider=lambda **kwargs: (
            calls.append(kwargs)
            or {"Wi-Fi (5 GHz)": _raw_counters(120, 340, 5, 6, 1, 2, 3, 4)}
        ),
        interface_stats_provider=lambda: {
            "Wi-Fi (5 GHz)": SimpleNamespace(isup=True)
        },
        monotonic_clock=iter((10.0, 10.1, 10.2)).__next__,
        wall_clock=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc),
    )

    assert calls == [{"pernic": True}]
    assert snapshot.status == "complete"
    assert snapshot.interfaces[0].name == "Wi-Fi (5 GHz)"
    assert snapshot.interfaces[0].counters.as_dict() == {
        "bytes_sent": 120,
        "bytes_received": 340,
        "packets_sent": 5,
        "packets_received": 6,
        "errors_sent": 1,
        "errors_received": 2,
        "drops_sent": 3,
        "drops_received": 4,
    }


def test_collector_preserves_error_and_drop_counts_and_partial_values() -> None:
    snapshot = collect_traffic_snapshot(
        counter_provider=lambda **kwargs: {
            "Ethernet": _raw_counters(errors_sent=2, errors_received=3, drops_sent=4, drops_received=5)
        },
        interface_stats_provider=lambda: {"Ethernet": SimpleNamespace(isup=False)},
    )
    counters = snapshot.interfaces[0].counters
    assert snapshot.status == "complete"
    assert snapshot.interfaces[0].is_up is False
    assert counters.errors_sent == 2
    assert counters.errors_received == 3
    assert counters.drops_sent == 4
    assert counters.drops_received == 5

    partial = collect_traffic_snapshot(
        counter_provider=lambda **kwargs: {"Ethernet": SimpleNamespace(bytes_sent=1)},
        interface_stats_provider=lambda: {},
    )
    assert partial.status == "partial"
    assert partial.interfaces[0].counters.bytes_sent == 1
    assert partial.interfaces[0].counters.bytes_received is None
    assert partial.interfaces[0].is_up is None


def test_collector_reports_provider_failure_as_unavailable() -> None:
    def denied(**kwargs):
        raise OSError("permission denied")

    snapshot = collect_traffic_snapshot(counter_provider=denied)
    assert snapshot.status == "unavailable"
    assert not snapshot.interfaces
    assert "permission denied" in snapshot.errors[0]


def test_calculates_rates_from_counter_delta_and_real_interval() -> None:
    previous = _snapshot(2.0, (_interface(sent=100, received=200),))
    current = _snapshot(5.0, (_interface(sent=400, received=800),))

    (sample,) = calculate_traffic_samples(previous, current)

    assert sample.status == "measured"
    assert sample.interval_seconds == 3.0
    assert sample.bytes_sent_delta == 300
    assert sample.bytes_received_delta == 600
    assert sample.upload_bytes_per_second == 100
    assert sample.download_bytes_per_second == 200
    assert sample.upload_kb_per_second == 0.1
    assert sample.download_mb_per_second == 0.0002


def test_first_sample_has_no_invented_rates() -> None:
    (sample,) = calculate_traffic_samples(None, _snapshot(5.0))
    assert sample.status == "initial"
    assert sample.upload_bytes_per_second is None
    assert sample.download_bytes_per_second is None
    assert sample.bytes_sent_delta is None


def test_counter_reset_invalidates_only_the_reset_direction() -> None:
    previous = _snapshot(1.0, (_interface(sent=500, received=100),))
    current = _snapshot(3.0, (_interface(sent=20, received=300),))

    (sample,) = calculate_traffic_samples(previous, current)

    assert sample.status == "counter_reset"
    assert sample.bytes_sent_delta is None
    assert sample.upload_bytes_per_second is None
    assert sample.bytes_received_delta == 200
    assert sample.download_bytes_per_second == 100


def test_invalid_interval_does_not_produce_rates() -> None:
    previous = _snapshot(4.0, (_interface(sent=10, received=20),))
    current = _snapshot(4.0, (_interface(sent=50, received=80),))
    (sample,) = calculate_traffic_samples(previous, current)
    assert sample.status == "invalid_interval"
    assert sample.upload_bytes_per_second is None
    assert sample.download_bytes_per_second is None


def test_removed_interface_is_reported_as_not_observed_not_disconnected() -> None:
    previous = _snapshot(1.0, (_interface("Wi-Fi", sent=5, received=6),))
    current = _snapshot(2.0, (), status="complete")
    (sample,) = calculate_traffic_samples(previous, current)
    assert sample.interface == "Wi-Fi"
    assert sample.status == "not_observed"
    assert sample.interface_up is None
    assert sample.counters is None
    assert "state is unknown" in sample.unavailable[0]


def test_unavailable_snapshot_does_not_claim_interface_disappeared() -> None:
    previous = _snapshot(1.0, (_interface(),))
    current = _snapshot(2.0, (), status="unavailable")
    (sample,) = calculate_traffic_samples(previous, current)
    assert sample.status == "unavailable"


def test_history_is_bounded_and_can_filter_by_interface() -> None:
    store = InMemoryTrafficHistoryStore(max_samples=2)
    snapshots = iter(
        _snapshot(
            float(index + 1),
            (_interface("Ethernet", sent=index), _interface("Wi-Fi", sent=index)),
        )
        for index in range(3)
    )
    service = TrafficService(
        history_store=store,
        snapshot_collector=lambda: next(snapshots),
    )
    for _ in range(3):
        service.sample()

    history = store.get_recent()
    assert len(history) == 2
    assert [item.observed_at for item in history] == [
        _snapshot(3.0).observed_at,
        _snapshot(3.0).observed_at,
    ]
    assert len(store.get_recent(interface="Wi-Fi")) == 1
    assert store.get_recent(limit=1)[0].observed_at == _snapshot(3.0).observed_at


def test_empty_history_summary_marks_rates_and_counters_unavailable() -> None:
    summary = analyze_traffic(())
    assert summary.status == "unavailable"
    assert summary.total_bytes_sent is None
    assert summary.average_upload_bytes_per_second is None
    assert summary.evolution == ()


def test_summary_calculates_cumulative_totals_averages_maxima_and_evolution() -> None:
    snapshots = (
        _snapshot(0.0, (_interface(sent=100, received=200, errors_sent=2, drops_received=3),)),
        _snapshot(2.0, (_interface(sent=200, received=600, errors_sent=2, drops_received=3),)),
        _snapshot(4.0, (_interface(sent=400, received=800, errors_sent=2, drops_received=3),)),
    )
    samples = (
        calculate_traffic_samples(None, snapshots[0])
        + calculate_traffic_samples(snapshots[0], snapshots[1])
        + calculate_traffic_samples(snapshots[1], snapshots[2])
    )
    summary = analyze_traffic(samples, current_snapshot=snapshots[-1])

    assert summary.total_bytes_sent == 400
    assert summary.total_bytes_received == 800
    assert summary.observed_bytes_sent == 300
    assert summary.observed_bytes_received == 600
    assert summary.top_upload_interface == "Ethernet"
    assert summary.top_download_interface == "Ethernet"
    assert summary.average_upload_bytes_per_second == 75
    assert summary.average_download_bytes_per_second == 150
    assert summary.maximum_upload_bytes_per_second == 100
    assert summary.maximum_download_bytes_per_second == 200
    assert summary.total_errors_sent == 2
    assert summary.total_drops_received == 3
    assert len(summary.evolution) == 2


def test_summary_marks_counter_reset_as_incomplete_evidence() -> None:
    first = _snapshot(0.0, (_interface(sent=500, received=100),))
    reset = _snapshot(2.0, (_interface(sent=20, received=300),))
    samples = calculate_traffic_samples(first, reset)

    summary = analyze_traffic(samples, current_snapshot=reset)

    assert summary.status == "partial"
    assert summary.observed_bytes_sent is None
    assert summary.observed_bytes_received == 200
    assert any("counter reset observed" in item for item in summary.unavailable)


def test_monitoring_interruption_returns_samples_collected_so_far() -> None:
    snapshots = iter((_snapshot(1.0), _snapshot(2.0)))
    service = TrafficService(snapshot_collector=lambda: next(snapshots))

    def interrupted_wait(_seconds: float) -> bool:
        raise KeyboardInterrupt

    result = monitor_traffic(
        service,
        sample_count=3,
        interval_seconds=0.1,
        wait_function=interrupted_wait,
    )
    assert result.status == "cancelled"
    assert len(result.observations) == 1
    assert result.observations[0].samples[0].status == "initial"


def test_monitoring_duration_is_bounded() -> None:
    service = TrafficService(snapshot_collector=lambda: _snapshot(1.0))
    with pytest.raises(ValueError, match="cannot exceed"):
        monitor_traffic(
            service,
            sample_count=100,
            interval_seconds=60,
        )


def test_traffic_commands_registered_and_json_is_valid(monkeypatch) -> None:
    result = runner.invoke(app, ["traffic", "--help"])
    assert result.exit_code == 0
    for command in ("interfaces", "stats", "speed", "history", "summary"):
        assert command in result.stdout

    snapshot = _snapshot(1.0)
    monkeypatch.setattr(commands, "collect_traffic_snapshot", lambda: snapshot)
    interfaces_result = runner.invoke(app, ["traffic", "interfaces", "--json"])
    assert interfaces_result.exit_code == 0
    interfaces_payload = json.loads(interfaces_result.stdout)
    assert interfaces_payload["snapshot"]["interfaces"][0]["name"] == "Ethernet"

    service = TrafficService(snapshot_collector=lambda: snapshot)
    monkeypatch.setattr(commands, "DEFAULT_TRAFFIC_SERVICE", service)
    for args in (
        ["traffic", "stats", "--json"],
        ["traffic", "summary", "--json"],
        ["traffic", "history", "--json"],
        ["traffic", "speed", "--count", "1", "--json"],
    ):
        command_result = runner.invoke(app, args)
        assert command_result.exit_code == 0, command_result.stdout
        json.loads(command_result.stdout)


def test_traffic_interfaces_real_psutil_read() -> None:
    snapshot = collect_traffic_snapshot()
    assert snapshot.source == "psutil.net_io_counters(pernic=True)"
    assert snapshot.status in ("complete", "partial", "unavailable")
    assert all(interface.name for interface in snapshot.interfaces)
    for interface in snapshot.interfaces:
        counters = interface.counters
        assert counters.bytes_sent is None or counters.bytes_sent >= 0
        assert counters.bytes_received is None or counters.bytes_received >= 0
