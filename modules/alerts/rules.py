"""Conservative built-in alert rules and pure condition helpers."""

from dataclasses import replace
import math

from modules.alerts.models import AlertRule


DEFAULT_RULES: tuple[AlertRule, ...] = (
    AlertRule(
        "download_rate_high",
        "traffic",
        "warning",
        "Download rate above configured limit",
        "Observed download rate exceeded the configured bytes-per-second threshold.",
        True,
        50_000_000.0,
        3,
        120.0,
    ),
    AlertRule(
        "upload_rate_high",
        "traffic",
        "warning",
        "Upload rate above configured limit",
        "Observed upload rate exceeded the configured bytes-per-second threshold.",
        True,
        20_000_000.0,
        3,
        120.0,
    ),
    AlertRule(
        "traffic_spike",
        "traffic",
        "warning",
        "Traffic rose substantially above session average",
        "Observed rate exceeded the prior per-interface session mean by the configured multiplier and minimum delta.",
        True,
        3.0,
        2,
        180.0,
    ),
    AlertRule(
        "interface_not_observed",
        "interfaces",
        "warning",
        "Interface not observed in consecutive samples",
        "The interface was absent from multiple consecutive system counter snapshots; this does not prove it is disconnected.",
        True,
        None,
        2,
        60.0,
    ),
    AlertRule(
        "interface_detected",
        "interfaces",
        "info",
        "New interface detected",
        "A network interface not present in the previous observed snapshot was reported.",
        True,
        None,
        1,
        300.0,
    ),
    AlertRule(
        "errors_drops_increased",
        "interfaces",
        "warning",
        "Interface error or discard counters increased",
        "One or more operating-system interface error or discard counters increased.",
        True,
        None,
        2,
        120.0,
    ),
    AlertRule(
        "gateway_failures",
        "connectivity",
        "warning",
        "Repeated gateway checks did not receive a reply",
        "Consecutive gateway ICMP checks timed out or observed no reply; filtering and loss remain possible.",
        True,
        None,
        3,
        120.0,
    ),
    AlertRule(
        "dns_failures",
        "connectivity",
        "warning",
        "Repeated DNS checks failed",
        "Consecutive DNS checks timed out or returned an observed resolver error.",
        True,
        None,
        3,
        120.0,
    ),
    AlertRule(
        "connectivity_changed",
        "connectivity",
        "info",
        "Connectivity check result changed",
        "An existing diagnostic check changed its observed status.",
        True,
        None,
        1,
        300.0,
    ),
    AlertRule(
        "collector_failure",
        "collection",
        "warning",
        "Repeated monitor collection failures",
        "The monitor reported collection errors in consecutive samples.",
        True,
        None,
        3,
        180.0,
    ),
    AlertRule(
        "samples_unavailable",
        "collection",
        "warning",
        "Monitor samples unavailable",
        "Traffic counters were unavailable in consecutive monitor samples.",
        True,
        None,
        3,
        180.0,
    ),
    AlertRule(
        "no_new_samples",
        "collection",
        "warning",
        "Monitor sample gap exceeded tolerance",
        "A later sample arrived after a gap larger than the configured cadence tolerance.",
        True,
        None,
        1,
        300.0,
    ),
    AlertRule(
        "monitor_interrupted",
        "monitor",
        "warning",
        "Monitor session was interrupted",
        "The monitor reported that its foreground session was cancelled or interrupted.",
        True,
        None,
        1,
        300.0,
    ),
)


EVENT_RULE_IDS = frozenset(
    {
        "interface_detected",
        "errors_drops_increased",
        "connectivity_changed",
    }
)


def rule_definitions() -> tuple[AlertRule, ...]:
    """Return fresh immutable defaults for callers."""

    return tuple(replace(rule) for rule in DEFAULT_RULES)


def rule_definition(rule_id: str) -> AlertRule | None:
    return next((rule for rule in DEFAULT_RULES if rule.rule_id == rule_id), None)


def apply_rule_settings(
    definition: AlertRule,
    settings: dict[str, object],
) -> AlertRule:
    enabled_value = settings.get("enabled", definition.enabled)
    if not isinstance(enabled_value, bool):
        raise ValueError(f"{definition.rule_id}: enabled must be a boolean.")
    if definition.severity not in ("info", "warning", "critical"):
        raise ValueError(
            f"{definition.rule_id}: severity must be info, warning, or critical."
        )

    threshold = settings.get("threshold", definition.threshold)
    if threshold is not None:
        if definition.threshold is None:
            raise ValueError(f"{definition.rule_id} does not accept a threshold.")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise ValueError(f"{definition.rule_id}: threshold must be numeric.")
        try:
            numeric_threshold = float(threshold)
        except (OverflowError, ValueError) as exc:
            raise ValueError(
                f"{definition.rule_id}: threshold must be a finite positive number."
            ) from exc
        if not math.isfinite(numeric_threshold) or numeric_threshold <= 0:
            raise ValueError(f"{definition.rule_id}: threshold must be positive.")
        threshold = numeric_threshold

    consecutive = settings.get(
        "consecutive_occurrences",
        definition.consecutive_occurrences,
    )
    if (
        isinstance(consecutive, bool)
        or not isinstance(consecutive, int)
        or not 1 <= consecutive <= 100
    ):
        raise ValueError(
            f"{definition.rule_id}: consecutive_occurrences must be 1..100."
        )

    cooldown = settings.get("cooldown_seconds", definition.cooldown_seconds)
    if isinstance(cooldown, bool) or not isinstance(cooldown, (int, float)):
        raise ValueError(f"{definition.rule_id}: cooldown_seconds must be numeric.")
    if not 0 <= cooldown <= 86400:
        raise ValueError(f"{definition.rule_id}: cooldown_seconds must be 0..86400.")

    return replace(
        definition,
        enabled=enabled_value,
        threshold=float(threshold) if threshold is not None else None,
        consecutive_occurrences=consecutive,
        cooldown_seconds=float(cooldown),
    )
