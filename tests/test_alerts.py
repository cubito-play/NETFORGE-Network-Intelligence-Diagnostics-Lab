import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from core.config import ConfigManager
from modules.alerts import AlertEngine, AlertManager, AlertService
from modules.alerts.rules import rule_definition
from modules.monitor.models import ConnectivityCheck, MonitorSample
from modules.traffic.models import (
    TrafficCounters,
    TrafficInterfaceStats,
    TrafficObservation,
    TrafficSample,
    TrafficSnapshot,
)


runner = CliRunner()


def _manager(tmp_path: Path, **kwargs) -> AlertManager:
    return AlertManager(config_manager=ConfigManager(tmp_path), **kwargs)


def _traffic(
    timestamp: str,
    interfaces: tuple[str, ...] = ("Wi-Fi",),
    download: float | None = 0.0,
    upload: float | None = 0.0,
    status: str = "complete",
) -> TrafficObservation:
    stats = tuple(
        TrafficInterfaceStats(
            name=name,
            counters=TrafficCounters(1000, 2000, 10, 20, 0, 0, 0, 0),
            is_up=True,
        )
        for name in interfaces
    )
    samples = tuple(
        TrafficSample(
            interface=name,
            observed_at=timestamp,
            counters=TrafficCounters(1000, 2000, 10, 20, 0, 0, 0, 0),
            interface_up=True,
            interval_seconds=1.0,
            bytes_sent_delta=0,
            bytes_received_delta=0,
            upload_bytes_per_second=upload,
            download_bytes_per_second=download,
            upload_kb_per_second=upload / 1000 if upload is not None else None,
            download_kb_per_second=download / 1000 if download is not None else None,
            upload_mb_per_second=upload / 1_000_000 if upload is not None else None,
            download_mb_per_second=download / 1_000_000 if download is not None else None,
            status="measured" if download is not None and upload is not None else "partial",
            unavailable=(),
        )
        for name in interfaces
    )
    return TrafficObservation(
        snapshot=TrafficSnapshot(
            observed_at=timestamp,
            monotonic_seconds=0.0,
            interfaces=stats,
            status=status,
            errors=(),
            elapsed_seconds=0.001,
        ),
        samples=samples,
    )


def _sample(
    index: int,
    traffic: TrafficObservation | None = None,
    checks: tuple[ConnectivityCheck, ...] = (),
    errors: tuple[str, ...] = (),
    status: str = "complete",
) -> MonitorSample:
    timestamp = datetime.fromtimestamp(
        1_700_000_000 + index,
        timezone.utc,
    ).isoformat()
    if traffic is None and status != "partial":
        traffic = _traffic(timestamp)
    return MonitorSample(
        timestamp=timestamp,
        elapsed_seconds=0.01,
        traffic=traffic,
        connectivity_checks=checks,
        connectivity_status="not_run",
        errors=errors,
        status=status,
    )


def test_threshold_alert_requires_consecutive_observations_and_resolves(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    manager.set_rule(
        "download_rate_high",
        threshold=100,
        consecutive_occurrences=2,
        cooldown_seconds=0,
    )
    engine = AlertEngine(manager)

    first = engine.process_monitor_update(
        _sample(0, _traffic("2023-11-14T22:13:20+00:00", download=200))
    )
    second = engine.process_monitor_update(
        _sample(1, _traffic("2023-11-14T22:13:21+00:00", download=250))
    )
    third = engine.process_monitor_update(
        _sample(2, _traffic("2023-11-14T22:13:22+00:00", download=300))
    )
    resolved = engine.process_monitor_update(
        _sample(3, _traffic("2023-11-14T22:13:23+00:00", download=0))
    )

    assert first.new_alerts == ()
    assert len(second.new_alerts) == 1
    assert third.updated_alerts[0].occurrence_count == 3
    assert len(resolved.resolved_alerts) == 1
    assert resolved.resolved_alerts[0].status == "resolved"


def test_unknown_sample_breaks_streak_without_resolving_active_condition(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    manager.set_rule(
        "download_rate_high",
        threshold=100,
        consecutive_occurrences=2,
        cooldown_seconds=0,
    )
    engine = AlertEngine(manager)
    engine.process_monitor_update(
        _sample(0, _traffic("2023-11-14T22:13:20+00:00", download=200))
    )
    unknown = engine.process_monitor_update(
        _sample(1, traffic=None, errors=("counter sample unavailable",), status="partial")
    )
    after_gap = engine.process_monitor_update(
        _sample(2, _traffic("2023-11-14T22:13:22+00:00", download=200))
    )

    assert unknown.new_alerts == ()
    assert after_gap.new_alerts == ()


def test_rule_configuration_changes_reset_consecutive_streaks(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    manager.set_rule(
        "download_rate_high",
        threshold=100,
        consecutive_occurrences=2,
        cooldown_seconds=0,
    )
    engine = AlertEngine(manager)
    engine.process_monitor_update(
        _sample(0, _traffic("2023-11-14T22:13:20+00:00", download=200))
    )
    manager.set_rule("download_rate_high", enabled=False)
    engine.process_monitor_update(
        _sample(1, _traffic("2023-11-14T22:13:21+00:00", download=200))
    )
    manager.set_rule("download_rate_high", enabled=True)
    first_after_enable = engine.process_monitor_update(
        _sample(2, _traffic("2023-11-14T22:13:22+00:00", download=200))
    )
    second_after_enable = engine.process_monitor_update(
        _sample(3, _traffic("2023-11-14T22:13:23+00:00", download=200))
    )

    assert first_after_enable.new_alerts == ()
    assert len(second_after_enable.new_alerts) == 1


def test_repeated_gateway_failures_ignore_inconclusive_checks(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    engine = AlertEngine(manager)
    failed = ConnectivityCheck(
        "gateway_icmp", "timeout", "192.0.2.1", "Timed out", 1.0, "test"
    )
    unknown = ConnectivityCheck(
        "gateway_icmp", "inconclusive", "192.0.2.1", "Unknown", None, "test"
    )
    assert engine.process_monitor_update(
        _sample(0, checks=(failed,))
    ).new_alerts == ()
    engine.process_monitor_update(_sample(1, checks=(unknown,)))
    assert engine.process_monitor_update(
        _sample(2, checks=(failed,))
    ).new_alerts == ()
    assert engine.process_monitor_update(
        _sample(3, checks=(failed,))
    ).new_alerts == ()
    result = engine.process_monitor_update(_sample(4, checks=(failed,)))

    assert len(result.new_alerts) == 1
    assert result.new_alerts[0].severity == "warning"


def test_repeated_dns_failures_and_monitor_sample_gaps_are_alerted(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    dns_engine = AlertEngine(manager)
    failed_dns = ConnectivityCheck(
        "dns",
        "failure_observed",
        "example.com",
        "Resolver returned SERVFAIL.",
        0.1,
        "test",
    )
    for index in range(2):
        assert dns_engine.process_monitor_update(
            _sample(index, checks=(failed_dns,))
        ).new_alerts == ()
    dns_result = dns_engine.process_monitor_update(
        _sample(2, checks=(failed_dns,))
    )
    assert dns_result.new_alerts[0].rule_id == "dns_failures"

    gap_engine = AlertEngine(_manager(tmp_path / "gap"))
    gap_engine.process_monitor_update(_sample(0))
    gap_result = gap_engine.process_monitor_update(_sample(20))
    assert gap_result.new_alerts[0].rule_id == "no_new_samples"


def test_upload_threshold_and_traffic_spike_use_measured_rates(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    manager.set_rule(
        "upload_rate_high",
        threshold=100,
        consecutive_occurrences=1,
        cooldown_seconds=0,
    )
    manager.set_rule(
        "traffic_spike",
        threshold=3,
        consecutive_occurrences=2,
        cooldown_seconds=0,
    )
    engine = AlertEngine(manager)
    for index in range(3):
        baseline = _sample(
            index,
            _traffic(
                f"2023-11-14T22:13:{20 + index:02d}+00:00",
                download=10,
                upload=10,
            ),
        )
        engine.process_monitor_update(baseline)
    first_spike = engine.process_monitor_update(
        _sample(3, _traffic("2023-11-14T22:13:23+00:00", download=1_000_100, upload=200))
    )
    second_spike = engine.process_monitor_update(
        _sample(4, _traffic("2023-11-14T22:13:24+00:00", download=2_000_500, upload=200))
    )

    assert {
        item.rule_id for item in first_spike.new_alerts
    } == {"upload_rate_high"}
    assert any(item.rule_id == "traffic_spike" for item in second_spike.new_alerts)


def test_dns_inconclusive_and_connectivity_change_are_not_failure_proofs(
    tmp_path: Path,
) -> None:
    from modules.monitor.models import MonitorEvent

    manager = _manager(tmp_path)
    manager.set_rule(
        "dns_failures",
        enabled=False,
        consecutive_occurrences=1,
    )
    engine = AlertEngine(manager)
    inconclusive = ConnectivityCheck(
        "dns", "inconclusive", "example.invalid", "Not run", None, "test"
    )
    result = engine.process_monitor_update(_sample(0, checks=(inconclusive,)))
    assert result.new_alerts == ()

    changed = MonitorEvent(
        timestamp="2023-11-14T22:13:21+00:00",
        category="connectivity_changed",
        description="DNS status changed from success to timeout.",
        evidence=("Previous: success.", "Current: timeout."),
    )
    change_result = engine.process_monitor_update(
        _sample(
            1,
            _traffic("2023-11-14T22:13:21+00:00"),
            checks=(
                ConnectivityCheck(
                    "dns",
                    "timeout",
                    "example.invalid",
                    "Request timed out.",
                    1.0,
                    "test",
                ),
            ),
        ),
        (changed,),
    )
    assert len(change_result.new_alerts) == 1
    assert change_result.new_alerts[0].rule_id == "connectivity_changed"


def test_collection_failures_and_unavailable_samples_have_distinct_rules(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    manager.set_rule("collector_failure", consecutive_occurrences=1)
    manager.set_rule("samples_unavailable", consecutive_occurrences=1)
    engine = AlertEngine(manager)
    result = engine.process_monitor_update(
        _sample(
            0,
            traffic=None,
            errors=("psutil read failed",),
            status="partial",
        )
    )
    rule_ids = {item.rule_id for item in result.new_alerts}

    assert rule_ids == {"collector_failure", "samples_unavailable"}
    assert all(item.evidence for item in result.new_alerts)


def test_monitor_interruption_rule_is_observed_and_cleared_on_completion(
    tmp_path: Path,
) -> None:
    from modules.monitor.models import MonitorResult

    manager = _manager(tmp_path)
    engine = AlertEngine(manager)
    interrupted = MonitorResult(
        session_id="session-1",
        status="cancelled",
        started_at="2026-01-01T00:00:00+00:00",
        ended_at="2026-01-01T00:00:02+00:00",
        elapsed_seconds=2,
        interval_seconds=1,
        duration_seconds=None,
        connectivity_enabled=False,
        sample_count=2,
        event_count=0,
        errors=(),
    )
    completed = MonitorResult(
        session_id="session-2",
        status="complete",
        started_at="2026-01-01T00:01:00+00:00",
        ended_at="2026-01-01T00:01:02+00:00",
        elapsed_seconds=2,
        interval_seconds=1,
        duration_seconds=2,
        connectivity_enabled=False,
        sample_count=2,
        event_count=0,
        errors=(),
    )

    raised = engine.process_monitor_result(interrupted)
    resolved = engine.process_monitor_result(completed)
    assert len(raised.new_alerts) == 1
    assert raised.new_alerts[0].rule_id == "monitor_interrupted"
    assert len(resolved.resolved_alerts) == 1
    assert resolved.resolved_alerts[0].status == "resolved"


def test_initial_interface_baseline_does_not_create_new_interface_alert(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    engine = AlertEngine(manager)
    from modules.monitor.models import MonitorEvent

    initial = MonitorEvent(
        timestamp="2023-11-14T22:13:20+00:00",
        category="interface_detected",
        description="Initial Wi-Fi observation",
        evidence=("Present in initial snapshot.",),
        interface="Wi-Fi",
    )
    first = engine.process_monitor_update(
        _sample(0, _traffic(initial.timestamp)),
        (initial,),
    )
    later_timestamp = "2023-11-14T22:13:21+00:00"
    later = engine.process_monitor_update(
        _sample(1, _traffic(later_timestamp, interfaces=("Wi-Fi", "Ethernet"))),
        (
            MonitorEvent(
                timestamp=later_timestamp,
                category="interface_detected",
                description="Ethernet appeared",
                evidence=("Present in current snapshot.",),
                interface="Ethernet",
            ),
        ),
    )

    assert first.new_alerts == ()
    assert len(later.new_alerts) == 1
    assert later.new_alerts[0].deduplication_key == "Ethernet"


def test_interface_absence_needs_two_complete_snapshots(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    engine = AlertEngine(manager)
    engine.process_monitor_update(_sample(0))
    first_absence = engine.process_monitor_update(
        _sample(1, _traffic("2023-11-14T22:13:21+00:00", interfaces=()))
    )
    partial_absence = engine.process_monitor_update(
        _sample(
            2,
            _traffic(
                "2023-11-14T22:13:22+00:00",
                interfaces=(),
                status="partial",
            ),
            status="partial",
        )
    )
    confirmed = engine.process_monitor_update(
        _sample(3, _traffic("2023-11-14T22:13:23+00:00", interfaces=()))
    )
    confirmed_again = engine.process_monitor_update(
        _sample(4, _traffic("2023-11-14T22:13:24+00:00", interfaces=()))
    )

    assert first_absence.new_alerts == ()
    assert partial_absence.new_alerts == ()
    assert confirmed.new_alerts == ()
    assert len(confirmed_again.new_alerts) == 1
    assert confirmed_again.new_alerts[0].rule_id == "interface_not_observed"


def test_error_events_require_consecutive_occurrences(tmp_path: Path) -> None:
    from modules.monitor.models import MonitorEvent

    manager = _manager(tmp_path)
    engine = AlertEngine(manager)

    def event(index: int) -> MonitorEvent:
        return MonitorEvent(
            timestamp=f"2023-11-14T22:13:{20 + index:02d}+00:00",
            category="errors_or_drops_increased",
            description="Interface error counter increased.",
            evidence=("Observed counter delta: 1.",),
            interface="Wi-Fi",
        )

    assert engine.process_monitor_update(_sample(0), (event(0),)).new_alerts == ()
    result = engine.process_monitor_update(_sample(1), (event(1),))
    assert len(result.new_alerts) == 1
    assert result.new_alerts[0].rule_id == "errors_drops_increased"


def test_acknowledgement_is_not_resolution_and_history_is_bounded(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path, max_alerts=1)
    rule = manager.get_rule("monitor_interrupted")
    created, _ = manager.raise_or_update(
        rule,
        "session-one",
        ("Monitor status: cancelled.",),
    )
    acknowledged = manager.acknowledge(created.alert_id)
    assert acknowledged.status == "acknowledged"

    manager.resolve_condition(rule.rule_id, "session-one")
    assert manager.get_alert(created.alert_id).status == "resolved"
    manager.raise_or_update(rule, "session-two", ("Monitor status: cancelled.",))
    assert manager.history_size() == 1
    assert manager.list_alerts()[0].deduplication_key == "session-two"


def test_rule_settings_persist_and_invalid_large_threshold_is_rejected(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    manager.set_rule(
        "download_rate_high",
        enabled=False,
        threshold=12345,
        consecutive_occurrences=4,
        cooldown_seconds=5,
    )
    loaded = _manager(tmp_path).get_rule("download_rate_high")
    assert loaded.enabled is False
    assert loaded.threshold == 12345
    assert loaded.consecutive_occurrences == 4
    assert loaded.cooldown_seconds == 5

    settings = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert settings["alert_rules"]["download_rate_high"]["enabled"] is False
    with pytest.raises(ValueError, match="finite positive"):
        from modules.alerts.rules import apply_rule_settings

        apply_rule_settings(
            rule_definition("download_rate_high"),
            {"threshold": 10**10000},
        )


def test_cooldown_deduplicates_resolved_alerts(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    rule = manager.get_rule("monitor_interrupted")
    first, created = manager.raise_or_update(
        rule,
        "session",
        ("Cancelled.",),
        timestamp="2026-01-01T00:00:00+00:00",
    )
    manager.resolve_condition(
        rule.rule_id,
        "session",
        timestamp="2026-01-01T00:00:01+00:00",
    )
    cooldown = manager.raise_or_update(
        rule,
        "session",
        ("Cancelled again.",),
        timestamp="2026-01-01T00:01:00+00:00",
    )
    after_cooldown = manager.raise_or_update(
        rule,
        "session",
        ("Cancelled again.",),
        timestamp="2026-01-01T00:06:00+00:00",
    )

    assert created is True
    assert first.status == "active"
    assert cooldown is None
    assert after_cooldown is not None
    assert after_cooldown[1] is True


def test_alert_service_isolates_engine_errors(tmp_path: Path, monkeypatch) -> None:
    service = AlertService(AlertEngine(_manager(tmp_path)))

    def fail(*args, **kwargs):
        raise RuntimeError("test evaluator failure")

    monkeypatch.setattr(service.engine, "process_monitor_update", fail)
    result = service.process_monitor_update(_sample(0))

    assert result.status == "partial"
    assert "monitoring continued" in result.errors[0]
    assert service.errors == result.errors


def test_alert_cli_json_is_valid_for_empty_history_and_rules(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import cli.commands as commands
    from cli.app import app

    manager = _manager(tmp_path)
    monkeypatch.setattr(commands, "DEFAULT_ALERT_MANAGER", manager)
    empty = runner.invoke(app, ["alerts", "list", "--json"])
    rules = runner.invoke(app, ["alerts", "rules", "--json"])
    update = runner.invoke(
        app,
        [
            "alerts",
            "rules",
            "download_rate_high",
            "--threshold",
            "1234",
            "--consecutive",
            "4",
            "--disable",
            "--json",
        ],
    )

    assert empty.exit_code == 0, empty.output
    assert json.loads(empty.stdout)["status"] == "empty"
    assert rules.exit_code == 0, rules.output
    assert len(json.loads(rules.stdout)["rules"]) >= 10
    assert update.exit_code == 0, update.output
    updated_rule = json.loads(update.stdout)["rules"][0]
    assert updated_rule["enabled"] is False
    assert updated_rule["threshold"] == 1234
    assert updated_rule["consecutive_occurrences"] == 4


def test_monitor_callback_alert_failure_does_not_stop_collection(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from threading import Event

    from modules.monitor import NetworkMonitorService

    service = AlertService(AlertEngine(_manager(tmp_path)))
    monkeypatch.setattr(
        service.engine,
        "process_monitor_update",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("failure")),
    )
    snapshots = iter(
        (
            TrafficSnapshot(
                observed_at="2026-01-01T00:00:00+00:00",
                monotonic_seconds=0,
                interfaces=(),
                status="complete",
                errors=(),
                elapsed_seconds=0,
            ),
        )
    )
    from modules.traffic import TrafficService

    monitor = NetworkMonitorService(
        traffic_service=TrafficService(snapshot_collector=lambda: next(snapshots))
    )
    stop = Event()

    def callback(sample, events):
        service.process_monitor_update(sample, events)
        stop.set()

    class Clock:
        now = 0.0

        def __call__(self):
            return self.now

        def wait(self, seconds):
            self.now += seconds
            return stop.is_set()

    clock = Clock()
    result = monitor.start(
        interval_seconds=0.1,
        stop_event=stop,
        wait_function=clock.wait,
        monotonic_clock=clock,
        wall_clock=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc),
        on_update=callback,
    )

    assert result.status == "cancelled"
    assert result.sample_count == 1
    assert "monitoring continued" in service.errors[0]
