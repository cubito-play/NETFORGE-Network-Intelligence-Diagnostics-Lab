"""Evidence-based, process-local alert engine."""

from modules.alerts.engine import AlertEngine
from modules.alerts.manager import (
    AlertHistoryStore,
    AlertManager,
    InMemoryAlertHistoryStore,
)
from modules.alerts.models import (
    Alert,
    AlertProcessingResult,
    AlertRule,
    AlertSeverity,
    AlertStatus,
    AlertSummary,
)
from modules.alerts.rules import DEFAULT_RULES, rule_definitions
from modules.alerts.service import (
    AlertService,
    DEFAULT_ALERT_MANAGER,
    DEFAULT_ALERT_SERVICE,
)

__all__ = [
    "Alert",
    "AlertEngine",
    "AlertHistoryStore",
    "AlertManager",
    "AlertProcessingResult",
    "AlertRule",
    "AlertSeverity",
    "AlertStatus",
    "AlertService",
    "AlertSummary",
    "DEFAULT_ALERT_MANAGER",
    "DEFAULT_ALERT_SERVICE",
    "DEFAULT_RULES",
    "InMemoryAlertHistoryStore",
    "rule_definitions",
]
