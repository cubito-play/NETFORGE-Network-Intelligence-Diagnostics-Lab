"""Safe integration boundary between Network Monitor and Alert Engine."""

from __future__ import annotations

from threading import RLock

from core.config import ConfigManager
from modules.alerts.engine import AlertEngine
from modules.alerts.manager import AlertManager
from modules.alerts.models import AlertProcessingResult
from modules.monitor.models import MonitorEvent, MonitorSample, MonitorResult


class AlertService:
    """Run bounded in-memory rule evaluation without propagating failures."""

    def __init__(self, engine: AlertEngine) -> None:
        self.engine = engine
        self._errors: list[str] = []
        self._lock = RLock()

    @property
    def errors(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._errors)

    def _record_failure(self, message: str) -> AlertProcessingResult:
        with self._lock:
            self._errors.append(message)
            self._errors = self._errors[-100:]
        return AlertProcessingResult(
            status="partial",
            new_alerts=(),
            updated_alerts=(),
            resolved_alerts=(),
            errors=(message,),
        )

    def process_monitor_update(
        self,
        sample: MonitorSample,
        events: tuple[MonitorEvent, ...] = (),
        expected_interval_seconds: float | None = None,
        interface: str | None = None,
    ) -> AlertProcessingResult:
        try:
            return self.engine.process_monitor_update(
                sample=sample,
                events=events,
                expected_interval_seconds=expected_interval_seconds,
                interface=interface,
            )
        except Exception as exc:
            return self._record_failure(
                f"Alert evaluation failed; monitoring continued: {exc}"
            )

    def process_monitor_result(
        self,
        result: MonitorResult,
    ) -> AlertProcessingResult:
        try:
            return self.engine.process_monitor_result(result)
        except Exception as exc:
            return self._record_failure(
                f"Alert session-finalization failed; monitor result retained: {exc}"
            )


DEFAULT_ALERT_MANAGER = AlertManager(config_manager=ConfigManager())
DEFAULT_ALERT_SERVICE = AlertService(AlertEngine(DEFAULT_ALERT_MANAGER))
