"""Evidence-based, stateful alert rule evaluation."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from datetime import datetime, timezone
import math
from threading import RLock

from modules.alerts.manager import AlertManager
from modules.alerts.models import Alert, AlertProcessingResult, AlertRule
from modules.alerts.rules import EVENT_RULE_IDS
from modules.monitor.models import MonitorEvent, MonitorResult, MonitorSample


ConditionKey = tuple[str, str]
ConditionValue = tuple[bool | None, tuple[str, ...]]

_EVENT_CATEGORY_RULES = {
    "interface_detected": "interface_detected",
    "errors_or_drops_increased": "errors_drops_increased",
    "connectivity_changed": "connectivity_changed",
}


def _parse_timestamp(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class AlertEngine:
    """Evaluate monitor observations and maintain per-condition streaks."""

    def __init__(
        self,
        manager: AlertManager,
        rate_history_size: int = 100,
    ) -> None:
        if not 3 <= rate_history_size <= 10000:
            raise ValueError("Rate history size must be between 3 and 10000.")
        self.manager = manager
        self._rate_history_size = rate_history_size
        self._streaks: dict[ConditionKey, int] = {}
        self._active_conditions: set[ConditionKey] = set()
        self._known_interfaces: set[str] | None = None
        self._missing_interfaces: dict[str, int] = defaultdict(int)
        self._rate_history: dict[str, deque[float]] = {}
        self._previous_sample: MonitorSample | None = None
        self._lock = RLock()
        self._last_rules: dict[str, AlertRule] | None = None

    def _active_rules(self) -> dict[str, AlertRule]:
        return {
            rule.rule_id: rule
            for rule in self.manager.list_rules()
            if rule.enabled
        }

    def _sync_rule_changes(self, rules: dict[str, AlertRule]) -> None:
        if self._last_rules is not None:
            changed_ids = {
                rule_id
                for rule_id in self._last_rules.keys() | rules.keys()
                if self._last_rules.get(rule_id) != rules.get(rule_id)
            }
            if changed_ids:
                self._streaks = {
                    key: count
                    for key, count in self._streaks.items()
                    if key[0] not in changed_ids
                }
        self._last_rules = dict(rules)

    @staticmethod
    def _put(
        conditions: dict[ConditionKey, ConditionValue],
        rule_id: str,
        key: str,
        active: bool | None,
        evidence: Iterable[str] = (),
    ) -> None:
        conditions[(rule_id, key)] = (active, tuple(evidence))

    def _monitor_conditions(
        self,
        sample: MonitorSample,
        events: tuple[MonitorEvent, ...],
        expected_interval_seconds: float | None,
        interface_filter: str | None,
        rules: dict[str, AlertRule],
    ) -> dict[ConditionKey, ConditionValue]:
        conditions: dict[ConditionKey, ConditionValue] = {}
        tracked = set(self._streaks) | set(self._active_conditions)
        had_interface_baseline = self._known_interfaces is not None
        traffic = sample.traffic
        snapshot_available = (
            traffic is not None and traffic.snapshot.status != "unavailable"
        )
        for condition_key in tracked:
            rule_id = condition_key[0]
            if rule_id not in EVENT_RULE_IDS or rule_id not in rules:
                continue
            if (
                rule_id in ("interface_detected", "errors_drops_increased")
                and snapshot_available
                and traffic is not None
                and traffic.snapshot.status == "complete"
            ):
                self._put(conditions, *condition_key, False)
            elif rule_id == "connectivity_changed" and any(
                check.status not in ("inconclusive", "not_run")
                for check in sample.connectivity_checks
            ):
                self._put(conditions, *condition_key, False)
            elif rule_id in ("interface_detected", "errors_drops_increased", "connectivity_changed"):
                self._put(conditions, *condition_key, None)

        current_interfaces: set[str] = set()
        if snapshot_available and traffic is not None:
            current_interfaces = {
                item.name for item in traffic.snapshot.interfaces
            }
            if interface_filter is not None:
                current_interfaces &= {interface_filter}

            if self._known_interfaces is not None:
                known = self._known_interfaces.copy()
                if interface_filter is not None:
                    known &= {interface_filter}
                for name in sorted(current_interfaces - known):
                    self._put(
                        conditions,
                        "interface_detected",
                        name,
                        True,
                        (f"Interface '{name}' is present in the current system snapshot.",),
                    )
                for name in sorted(known | current_interfaces):
                    missing = name not in current_interfaces
                    if missing and traffic.snapshot.status == "complete":
                        self._missing_interfaces[name] += 1
                        evidence = (
                            f"Not reported in {self._missing_interfaces[name]} consecutive available snapshots.",
                            "Absence from the counter list does not prove that the interface is disconnected.",
                        )
                        self._put(
                            conditions,
                            "interface_not_observed",
                            name,
                            True,
                            evidence,
                        )
                    elif missing:
                        evidence = (
                            "The interface was absent from a partial snapshot.",
                            "An incomplete collection is not sufficient to determine whether it remains present.",
                        )
                        self._put(
                            conditions,
                            "interface_not_observed",
                            name,
                            None,
                            evidence,
                        )
                    else:
                        self._missing_interfaces[name] = 0
                        evidence = (f"Interface '{name}' is present in the current system snapshot.",)
                        self._put(
                            conditions,
                            "interface_not_observed",
                            name,
                            False,
                            evidence,
                        )

            if self._known_interfaces is None:
                self._known_interfaces = set(current_interfaces)
            else:
                self._known_interfaces.update(current_interfaces)

            observed_rates = {
                item.interface: item
                for item in traffic.samples
                if interface_filter is None or item.interface == interface_filter
            }
            tracked_interface_conditions = {
                condition_key
                for condition_key in tracked
                if condition_key[0]
                in ("download_rate_high", "upload_rate_high", "traffic_spike")
            }
            for condition_key in tracked_interface_conditions:
                rule_id, name = condition_key
                if name not in current_interfaces or name not in observed_rates:
                    self._put(conditions, rule_id, name, None)
            for name, rate in observed_rates.items():
                for direction, rule_id, value_attribute in (
                    (
                        "download",
                        "download_rate_high",
                        "download_bytes_per_second",
                    ),
                    ("upload", "upload_rate_high", "upload_bytes_per_second"),
                ):
                    value = getattr(rate, value_attribute)
                    if value is None or not math.isfinite(value):
                        if (rule_id, name) in tracked:
                            self._put(conditions, rule_id, name, None)
                        continue
                    rule = rules.get(rule_id)
                    if rule is not None and rule.threshold is not None:
                        self._put(
                            conditions,
                            rule_id,
                            name,
                            value > rule.threshold,
                            (
                                f"Observed {direction} rate: {value:.2f} bytes/s.",
                                f"Configured threshold: {rule.threshold:.2f} bytes/s.",
                                f"Traffic sample status: {rate.status}.",
                            ),
                        )

                if (
                    rate.upload_bytes_per_second is None
                    or rate.download_bytes_per_second is None
                    or not math.isfinite(rate.upload_bytes_per_second)
                    or not math.isfinite(rate.download_bytes_per_second)
                ):
                    if ("traffic_spike", name) in tracked:
                        self._put(
                            conditions,
                            "traffic_spike",
                            name,
                            None,
                        )
                    continue
                combined_rate = (
                    rate.upload_bytes_per_second + rate.download_bytes_per_second
                )
                history = self._rate_history.get(name)
                rule = rules.get("traffic_spike")
                if history is not None and len(history) >= 3 and rule is not None:
                    mean_rate = sum(history) / len(history)
                    multiplier = rule.threshold or 3.0
                    spike = (
                        mean_rate > 0
                        and combined_rate >= mean_rate * multiplier
                        and combined_rate - mean_rate >= 1_000_000
                    )
                    self._put(
                        conditions,
                        "traffic_spike",
                        name,
                        spike,
                        (
                            f"Current combined upload/download rate: {combined_rate:.2f} bytes/s.",
                            f"Mean of {len(history)} prior measured samples: {mean_rate:.2f} bytes/s.",
                            f"Configured multiplier: {multiplier:.2f}; minimum increase: 1000000 bytes/s.",
                        ),
                    )
                elif ("traffic_spike", name) in tracked:
                    self._put(
                        conditions,
                        "traffic_spike",
                        name,
                        None,
                    )
                if history is None:
                    history = deque(maxlen=self._rate_history_size)
                    self._rate_history[name] = history
                history.append(combined_rate)

            # A successfully observed interval without an error-counter event
            # clears a previous increase condition; unavailable intervals do not.
            if traffic.snapshot.status == "complete":
                event_interfaces = {
                    event.interface or "__global__"
                    for event in events
                    if event.category == "errors_or_drops_increased"
                }
                for condition_key in tracked:
                    if condition_key[0] == "errors_drops_increased":
                        key = condition_key[1]
                        if key not in event_interfaces:
                            self._put(
                                conditions,
                                condition_key[0],
                                key,
                                False,
                                ("No error/drop increment was reported in this complete sample.",),
                            )

        for event in events:
            rule_id = _EVENT_CATEGORY_RULES.get(event.category)
            if rule_id is None or rule_id not in rules:
                continue
            if interface_filter is not None and event.interface not in (
                None,
                interface_filter,
            ):
                continue
            if rule_id == "interface_detected" and not had_interface_baseline:
                continue
            dedup_key = event.interface or event.description
            if rule_id == "errors_drops_increased" and event.interface is None:
                dedup_key = "__global__"
            self._put(
                conditions,
                rule_id,
                dedup_key,
                True,
                (event.description, *event.evidence),
            )

        if "errors_drops_increased" in rules and snapshot_available:
            for event in events:
                if event.category != "errors_or_drops_increased":
                    continue
                if interface_filter is not None and event.interface not in (
                    None,
                    interface_filter,
                ):
                    continue
                self._put(
                    conditions,
                    "errors_drops_increased",
                    event.interface or "__global__",
                    True,
                    (event.description, *event.evidence),
                )

        if snapshot_available:
            self._put(
                conditions,
                "samples_unavailable",
                "traffic",
                False,
                ("Traffic counter data was available in this sample.",),
            )
        else:
            self._put(
                conditions,
                "samples_unavailable",
                "traffic",
                True,
                sample.errors or ("No traffic snapshot was available.",),
            )
            for condition_key in tracked:
                if condition_key[0] in (
                    "download_rate_high",
                    "upload_rate_high",
                    "traffic_spike",
                    "interface_not_observed",
                ):
                    self._put(conditions, *condition_key, None)

        if sample.errors or any(
            event.category == "collection_failure" for event in events
        ):
            failure_evidence = sample.errors or tuple(
                evidence
                for event in events
                if event.category == "collection_failure"
                for evidence in (event.description, *event.evidence)
            )
            self._put(
                conditions,
                "collector_failure",
                "monitor",
                True,
                failure_evidence,
            )
        elif sample.status == "complete":
            self._put(
                conditions,
                "collector_failure",
                "monitor",
                False,
                ("No collection error was reported in this complete sample.",),
            )

        for check in sample.connectivity_checks:
            rule_id = (
                "gateway_failures"
                if check.kind == "gateway_icmp"
                else "dns_failures"
                if check.kind == "dns"
                else None
            )
            if rule_id is None or rule_id not in rules:
                continue
            if check.status in ("failure_observed", "timeout"):
                self._put(
                    conditions,
                    rule_id,
                    check.kind,
                    True,
                    (
                        f"Check status: {check.status}.",
                        f"Target: {check.target or 'Unavailable'}.",
                        check.detail,
                        f"Source: {check.source}.",
                    ),
                )
            elif check.status == "success":
                self._put(
                    conditions,
                    rule_id,
                    check.kind,
                    False,
                    (f"Successful check observed for {check.target or check.kind}.",),
                )
            else:
                self._put(
                    conditions,
                    rule_id,
                    check.kind,
                    None,
                    (
                        f"Check status: {check.status}.",
                        "This result does not confirm either success or failure.",
                    ),
                )

        if "connectivity_changed" in rules:
            for event in events:
                if event.category == "connectivity_changed":
                    self._put(
                        conditions,
                        "connectivity_changed",
                        event.description,
                        True,
                        (event.description, *event.evidence),
                    )

        if self._previous_sample is not None:
            previous_time = _parse_timestamp(self._previous_sample.timestamp)
            current_time = _parse_timestamp(sample.timestamp)
            if previous_time is not None and current_time is not None:
                gap = max(0.0, (current_time - previous_time).total_seconds())
                interval = expected_interval_seconds or 1.0
                tolerance = max(10.0, interval * 3)
                self._put(
                    conditions,
                    "no_new_samples",
                    "monitor",
                    gap > tolerance,
                    (
                        f"Gap between observed samples: {gap:.2f} seconds.",
                        f"Configured cadence tolerance: {tolerance:.2f} seconds.",
                    ),
                )
        self._previous_sample = sample
        return conditions

    def _apply_conditions(
        self,
        conditions: dict[ConditionKey, ConditionValue],
        rules: dict[str, AlertRule],
        timestamp: str | None = None,
    ) -> AlertProcessingResult:
        new_alerts: list[Alert] = []
        updated_alerts: list[Alert] = []
        resolved_alerts: list[Alert] = []
        all_tracked = set(self._streaks) | set(self._active_conditions)
        for key in all_tracked:
            if key[0] not in rules:
                self._streaks.pop(key, None)

        for key, (active, evidence) in conditions.items():
            rule_id, deduplication_key = key
            rule = rules.get(rule_id)
            if rule is None:
                continue
            if active is None:
                self._streaks.pop(key, None)
                continue
            if active:
                count = self._streaks.get(key, 0) + 1
                self._streaks[key] = count
                if count < rule.consecutive_occurrences:
                    continue
                self._active_conditions.add(key)
                outcome = self.manager.raise_or_update(
                    rule=rule,
                    deduplication_key=deduplication_key,
                    evidence=evidence,
                    timestamp=timestamp,
                    occurrences_on_create=count,
                )
                if outcome is None:
                    continue
                alert, created = outcome
                if created:
                    new_alerts.append(alert)
                else:
                    updated_alerts.append(alert)
            else:
                self._streaks.pop(key, None)
                if key in self._active_conditions:
                    resolved_alerts.extend(
                        self.manager.resolve_condition(
                            rule_id,
                            deduplication_key,
                            timestamp=timestamp,
                        )
                    )
                    self._active_conditions.discard(key)

        for key in all_tracked - conditions.keys():
            if key[0] in EVENT_RULE_IDS and key[0] in rules:
                self._streaks.pop(key, None)
                if key in self._active_conditions:
                    resolved_alerts.extend(
                        self.manager.resolve_condition(
                            key[0],
                            key[1],
                            timestamp=timestamp,
                        )
                    )
                    self._active_conditions.discard(key)

        return AlertProcessingResult(
            status="complete",
            new_alerts=tuple(new_alerts),
            updated_alerts=tuple(updated_alerts),
            resolved_alerts=tuple(resolved_alerts),
            errors=(),
        )

    def process_monitor_update(
        self,
        sample: MonitorSample,
        events: tuple[MonitorEvent, ...] = (),
        expected_interval_seconds: float | None = None,
        interface: str | None = None,
    ) -> AlertProcessingResult:
        with self._lock:
            rules = self._active_rules()
            self._sync_rule_changes(rules)
            conditions = self._monitor_conditions(
                sample,
                events,
                expected_interval_seconds,
                interface,
                rules,
            )
            return self._apply_conditions(
                conditions,
                rules,
                timestamp=sample.timestamp,
            )

    def process_monitor_result(
        self,
        result: MonitorResult,
    ) -> AlertProcessingResult:
        with self._lock:
            rules = self._active_rules()
            self._sync_rule_changes(rules)
            conditions: dict[ConditionKey, ConditionValue] = {}
            key = result.session_id
            active = result.status == "cancelled"
            if "monitor_interrupted" in rules:
                self._put(
                    conditions,
                    "monitor_interrupted",
                    key,
                    active,
                    (
                        f"Monitor session status: {result.status}.",
                        f"Samples collected before completion: {result.sample_count}.",
                        *result.errors,
                    ),
                )
            if result.status != "cancelled":
                for condition_key in (
                    set(self._streaks) | set(self._active_conditions)
                ):
                    if condition_key[0] == "monitor_interrupted":
                        self._put(conditions, *condition_key, False)
            return self._apply_conditions(
                conditions,
                rules,
                timestamp=result.ended_at,
            )

    def resolve_all_monitor_interrupted(
        self,
        timestamp: str | None = None,
    ) -> tuple[Alert, ...]:
        with self._lock:
            resolved: list[Alert] = []
            for rule_id, key in tuple(self._active_conditions):
                if rule_id == "monitor_interrupted":
                    resolved.extend(
                        self.manager.resolve_condition(rule_id, key, timestamp)
                    )
                    self._active_conditions.discard((rule_id, key))
                    self._streaks.pop((rule_id, key), None)
            return tuple(resolved)
