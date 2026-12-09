"""Persistent rule settings and bounded in-memory alert management."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from threading import RLock
from typing import Protocol
from uuid import uuid4

from core.config import ConfigManager
from modules.alerts.models import Alert, AlertRule, AlertSummary
from modules.alerts.rules import apply_rule_settings, rule_definitions


class AlertHistoryStore(Protocol):
    """Alert storage contract for future persistent history implementations."""

    def add(self, alert: Alert) -> None:
        """Append an alert."""

    def replace(self, alert: Alert) -> None:
        """Replace an existing alert by ID."""

    def get_all(self) -> tuple[Alert, ...]:
        """Return alerts from oldest to newest."""


class InMemoryAlertHistoryStore:
    """Thread-safe bounded alert history that does not persist across processes."""

    def __init__(self, max_alerts: int = 1000) -> None:
        if not 1 <= max_alerts <= 100000:
            raise ValueError("Alert history size must be between 1 and 100000.")
        self._max_alerts = max_alerts
        self._alerts: list[Alert] = []
        self._lock = RLock()

    def add(self, alert: Alert) -> None:
        with self._lock:
            self._alerts.append(alert)
            if len(self._alerts) > self._max_alerts:
                del self._alerts[: len(self._alerts) - self._max_alerts]

    def replace(self, alert: Alert) -> None:
        with self._lock:
            for index, existing in enumerate(self._alerts):
                if existing.alert_id == alert.alert_id:
                    self._alerts[index] = alert
                    return
            raise KeyError(f"Alert {alert.alert_id} is not in the history.")

    def get_all(self) -> tuple[Alert, ...]:
        with self._lock:
            return tuple(self._alerts)


Clock = Callable[[], datetime]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_timestamp(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class AlertManager:
    """Manage persistent rule preferences and the current process's alert history."""

    def __init__(
        self,
        config_manager: ConfigManager | None = None,
        history_store: AlertHistoryStore | None = None,
        max_alerts: int = 1000,
        clock: Clock | None = None,
    ) -> None:
        self.config_manager = (
            config_manager if config_manager is not None else ConfigManager()
        )
        self.history_store = (
            history_store
            if history_store is not None
            else InMemoryAlertHistoryStore(max_alerts=max_alerts)
        )
        self._clock = clock or _utc_now
        self._lock = RLock()
        self._rules = self._load_rules()

    def _load_rules(self) -> dict[str, AlertRule]:
        config = self.config_manager.load()
        rules: dict[str, AlertRule] = {}
        for definition in rule_definitions():
            saved = config.alert_rules.get(definition.rule_id, {})
            try:
                rules[definition.rule_id] = apply_rule_settings(definition, saved)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid persisted alert rule settings: {exc}"
                ) from exc
        return rules

    def list_rules(self) -> tuple[AlertRule, ...]:
        with self._lock:
            return tuple(self._rules.values())

    def get_rule(self, rule_id: str) -> AlertRule:
        with self._lock:
            try:
                return self._rules[rule_id]
            except KeyError as exc:
                raise KeyError(f"Unknown alert rule '{rule_id}'.") from exc

    def set_rule(
        self,
        rule_id: str,
        enabled: bool | None = None,
        threshold: float | None = None,
        consecutive_occurrences: int | None = None,
        cooldown_seconds: float | None = None,
    ) -> AlertRule:
        with self._lock:
            current_rule = self.get_rule(rule_id)
            config = self.config_manager.load()
            settings: dict[str, object] = dict(
                config.alert_rules.get(rule_id, {})
            )
            if enabled is not None:
                settings["enabled"] = enabled
            if threshold is not None:
                settings["threshold"] = threshold
            if consecutive_occurrences is not None:
                settings["consecutive_occurrences"] = consecutive_occurrences
            if cooldown_seconds is not None:
                settings["cooldown_seconds"] = cooldown_seconds

            updated_rule = apply_rule_settings(
                current_rule,
                settings,
            )
            updated_settings = dict(config.alert_rules)
            updated_settings[rule_id] = {
                "enabled": updated_rule.enabled,
                "threshold": updated_rule.threshold,
                "consecutive_occurrences": updated_rule.consecutive_occurrences,
                "cooldown_seconds": updated_rule.cooldown_seconds,
            }
            self.config_manager.save(
                replace(config, alert_rules=updated_settings)
            )
            self._rules[rule_id] = updated_rule
            return updated_rule

    def raise_or_update(
        self,
        rule: AlertRule,
        deduplication_key: str,
        evidence: tuple[str, ...],
        timestamp: str | None = None,
        occurrences_on_create: int = 1,
    ) -> tuple[Alert, bool] | None:
        if occurrences_on_create < 1:
            raise ValueError("Alert occurrence count must be at least one.")
        if not deduplication_key.strip():
            raise ValueError("Alert deduplication key cannot be empty.")
        if not evidence:
            raise ValueError("Alerts must include at least one evidence item.")

        with self._lock:
            now = self._clock().astimezone(timezone.utc).isoformat()
            event_time = timestamp or now
            alerts = self.history_store.get_all()
            matching = next(
                (
                    alert
                    for alert in reversed(alerts)
                    if alert.rule_id == rule.rule_id
                    and alert.deduplication_key == deduplication_key
                ),
                None,
            )
            if matching and matching.status in ("active", "acknowledged"):
                updated = replace(
                    matching,
                    updated_at=event_time,
                    last_seen_at=event_time,
                    evidence=evidence,
                    occurrence_count=matching.occurrence_count + 1,
                )
                self.history_store.replace(updated)
                return updated, False

            if matching and rule.cooldown_seconds > 0:
                last_seen = _parse_timestamp(matching.last_seen_at)
                current_time = _parse_timestamp(event_time)
                if (
                    last_seen is not None
                    and current_time is not None
                    and 0 <= (current_time - last_seen).total_seconds()
                    < rule.cooldown_seconds
                ):
                    return None

            alert = Alert(
                alert_id=str(uuid4()),
                timestamp=event_time,
                updated_at=event_time,
                last_seen_at=event_time,
                category=rule.category,
                severity=rule.severity,
                title=rule.title,
                description=rule.description,
                evidence=evidence,
                rule_id=rule.rule_id,
                deduplication_key=deduplication_key,
                status="active",
                occurrence_count=occurrences_on_create,
            )
            self.history_store.add(alert)
            return alert, True

    def resolve_condition(
        self,
        rule_id: str,
        deduplication_key: str,
        timestamp: str | None = None,
    ) -> tuple[Alert, ...]:
        with self._lock:
            now = timestamp or self._clock().astimezone(timezone.utc).isoformat()
            resolved: list[Alert] = []
            for alert in self.history_store.get_all():
                if (
                    alert.rule_id == rule_id
                    and alert.deduplication_key == deduplication_key
                    and alert.status in ("active", "acknowledged")
                ):
                    updated = replace(
                        alert,
                        updated_at=now,
                        last_seen_at=now,
                        status="resolved",
                        resolved_at=now,
                    )
                    self.history_store.replace(updated)
                    resolved.append(updated)
            return tuple(resolved)

    def acknowledge(self, alert_id: str) -> Alert:
        with self._lock:
            alert = next(
                (
                    item
                    for item in self.history_store.get_all()
                    if item.alert_id == alert_id
                ),
                None,
            )
            if alert is None:
                raise KeyError(f"Alert '{alert_id}' was not found in current-process history.")
            if alert.status == "resolved":
                raise ValueError("A resolved alert cannot be acknowledged.")
            if alert.status == "acknowledged":
                return alert
            now = self._clock().astimezone(timezone.utc).isoformat()
            updated = replace(
                alert,
                updated_at=now,
                status="acknowledged",
                acknowledged_at=now,
            )
            self.history_store.replace(updated)
            return updated

    def get_alert(self, alert_id: str) -> Alert:
        alert = next(
            (
                item
                for item in self.history_store.get_all()
                if item.alert_id == alert_id
            ),
            None,
        )
        if alert is None:
            raise KeyError(f"Alert '{alert_id}' was not found in current-process history.")
        return alert

    def list_alerts(
        self,
        limit: int = 100,
        category: str | None = None,
        severity: str | None = None,
        status: str | None = None,
    ) -> tuple[Alert, ...]:
        if not 1 <= limit <= 10000:
            raise ValueError("Alert result limit must be between 1 and 10000.")
        values = self.history_store.get_all()
        if category is not None:
            values = tuple(item for item in values if item.category == category)
        if severity is not None:
            values = tuple(item for item in values if item.severity == severity)
        if status is not None:
            values = tuple(item for item in values if item.status == status)
        return values[-limit:]

    def summary(self) -> AlertSummary:
        alerts = self.history_store.get_all()
        categories = Counter(item.category for item in alerts)
        severities = Counter(item.severity for item in alerts)
        statuses = Counter(item.status for item in alerts)
        return AlertSummary(
            total=len(alerts),
            active=statuses.get("active", 0),
            acknowledged=statuses.get("acknowledged", 0),
            resolved=statuses.get("resolved", 0),
            by_category=dict(sorted(categories.items())),
            by_severity=dict(sorted(severities.items())),
        )

    def history_size(self) -> int:
        return len(self.history_store.get_all())
