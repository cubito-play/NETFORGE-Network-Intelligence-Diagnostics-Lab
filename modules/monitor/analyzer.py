"""Conservative event analysis for successive monitor samples."""

from __future__ import annotations

from datetime import datetime, timezone
import math

from modules.monitor.models import ConnectivityCheck, MonitorEvent, MonitorSample
from modules.traffic.models import TrafficObservation, TrafficSample


def _event(
    category: str,
    description: str,
    evidence: tuple[str, ...],
    interface: str | None = None,
    timestamp: str | None = None,
) -> MonitorEvent:
    return MonitorEvent(
        timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
        category=category,
        description=description,
        evidence=evidence,
        interface=interface,
    )


def _selected_samples(
    observation: TrafficObservation | None,
    interface: str | None,
) -> dict[str, TrafficSample]:
    if observation is None or observation.snapshot.status == "unavailable":
        return {}
    return {
        sample.interface: sample
        for sample in observation.samples
        if sample.status not in ("not_observed", "unavailable")
        and (interface is None or sample.interface == interface)
    }


def analyze_sample_transition(
    previous: MonitorSample | None,
    current: MonitorSample,
    interface: str | None = None,
    significant_rate_change_bytes_per_second: float = 1_000_000.0,
    previous_connectivity_checks: tuple[ConnectivityCheck, ...] | None = None,
) -> tuple[MonitorEvent, ...]:
    """Create events only for directly observed differences or collection errors."""

    if (
        not math.isfinite(significant_rate_change_bytes_per_second)
        or significant_rate_change_bytes_per_second <= 0
    ):
        raise ValueError("Significant rate-change threshold must be positive and finite.")

    timestamp = current.timestamp
    events: list[MonitorEvent] = []
    current_samples = _selected_samples(current.traffic, interface)
    previous_samples = _selected_samples(
        previous.traffic if previous else None,
        interface,
    )

    if current.errors:
        events.append(
            _event(
                "collection_failure",
                "One or more monitor collections failed or returned incomplete data.",
                current.errors,
                timestamp=timestamp,
            )
        )

    if current.traffic is not None:
        current_interfaces = set(current_samples)
        previous_interfaces = set(previous_samples)
        for name in sorted(current_interfaces - previous_interfaces):
            events.append(
                _event(
                    "interface_detected",
                    f"Interface '{name}' was reported by the current traffic snapshot.",
                    (f"Current sample status: {current_samples[name].status}.",),
                    interface=name,
                    timestamp=timestamp,
                )
            )
        if (
            previous is not None
            and previous.traffic is not None
            and current.traffic.snapshot.status != "unavailable"
        ):
            for name in sorted(previous_interfaces - current_interfaces):
                events.append(
                    _event(
                        "interface_not_observed",
                        f"Interface '{name}' was not reported by the current traffic snapshot; connectivity state is unknown.",
                        ("Previous sample included this interface.",),
                        interface=name,
                        timestamp=timestamp,
                    )
                )

        for name in sorted(current_interfaces & previous_interfaces):
            before = previous_samples[name]
            after = current_samples[name]
            if before.interface_up != after.interface_up and (
                before.interface_up is not None or after.interface_up is not None
            ):
                events.append(
                    _event(
                        "interface_state_changed",
                        f"Reported operational state changed for interface '{name}'.",
                        (
                            f"Previous state: {before.interface_up!r}.",
                            f"Current state: {after.interface_up!r}.",
                        ),
                        interface=name,
                        timestamp=timestamp,
                    )
                )

            old_rate = (
                before.upload_bytes_per_second + before.download_bytes_per_second
                if before.upload_bytes_per_second is not None
                and before.download_bytes_per_second is not None
                else None
            )
            new_rate = (
                after.upload_bytes_per_second + after.download_bytes_per_second
                if after.upload_bytes_per_second is not None
                and after.download_bytes_per_second is not None
                else None
            )
            if (
                old_rate is not None
                and new_rate is not None
                and abs(new_rate - old_rate)
                >= significant_rate_change_bytes_per_second
            ):
                direction = "increased" if new_rate > old_rate else "decreased"
                events.append(
                    _event(
                        "traffic_rate_change",
                        f"Combined upload/download rate {direction} substantially on '{name}'.",
                        (
                            f"Previous combined rate: {old_rate:.2f} bytes/s.",
                            f"Current combined rate: {new_rate:.2f} bytes/s.",
                            f"Configured change threshold: {significant_rate_change_bytes_per_second:.2f} bytes/s.",
                        ),
                        interface=name,
                        timestamp=timestamp,
                    )
                )

            old_counters = before.counters
            new_counters = after.counters
            if old_counters is None or new_counters is None:
                continue
            increased: list[str] = []
            for label, field in (
                ("send errors", "errors_sent"),
                ("receive errors", "errors_received"),
                ("send drops", "drops_sent"),
                ("receive drops", "drops_received"),
            ):
                old_value = getattr(old_counters, field)
                new_value = getattr(new_counters, field)
                if (
                    old_value is not None
                    and new_value is not None
                    and new_value > old_value
                ):
                    increased.append(
                        f"{label}: {old_value} -> {new_value}"
                    )
            if increased:
                events.append(
                    _event(
                        "errors_or_drops_increased",
                        f"Error or discard counters increased on '{name}'.",
                        tuple(increased),
                        interface=name,
                        timestamp=timestamp,
                    )
                )

    if previous is not None or previous_connectivity_checks is not None:
        prior_checks = {
            item.kind: item
            for item in (
                previous_connectivity_checks
                if previous_connectivity_checks is not None
                else previous.connectivity_checks
            )
        }
        for check in current.connectivity_checks:
            prior = prior_checks.get(check.kind)
            if prior is not None and prior.status != check.status:
                events.append(
                    _event(
                        "connectivity_changed",
                        f"Observed {check.kind} check status changed.",
                        (
                            f"Previous status: {prior.status}.",
                            f"Current status: {check.status}.",
                            "This observation alone does not establish internet availability or cause.",
                        ),
                        timestamp=timestamp,
                    )
                )

    return tuple(events)


def classify_gateway_check(
    gateway: str | None,
    ping_status: str | None,
    received_count: int | None,
    elapsed_seconds: float | None,
    source: str,
) -> ConnectivityCheck:
    if gateway is None:
        status = "inconclusive"
        detail = "No default gateway was available from local system data."
    elif received_count is not None and received_count > 0:
        status = "success"
        detail = f"ICMP reply observed from gateway {gateway}."
    elif ping_status == "timeout":
        status = "timeout"
        detail = f"No ICMP response from gateway {gateway} before the probe timeout."
    elif ping_status in ("no_response", "partial"):
        status = "failure_observed"
        detail = f"No ICMP reply was observed from gateway {gateway}; filtering or loss remain possible."
    else:
        status = "inconclusive"
        detail = f"Gateway ICMP result was inconclusive ({ping_status or 'not available'})."
    return ConnectivityCheck(
        kind="gateway_icmp",
        status=status,
        target=gateway,
        detail=detail,
        elapsed_seconds=elapsed_seconds,
        source=source,
    )


def classify_dns_check(
    hostname: str,
    dns_status: str,
    error: str | None,
    elapsed_seconds: float | None,
    source: str,
) -> ConnectivityCheck:
    normalized = dns_status.upper()
    if normalized in ("SUCCESS", "NXDOMAIN", "NO_ANSWER"):
        status = "success"
        detail = f"DNS response observed for {hostname} ({normalized})."
    elif normalized == "TIMEOUT":
        status = "timeout"
        detail = error or f"DNS query for {hostname} timed out."
    elif normalized in ("SERVFAIL", "DNS_ERROR", "SYSTEM_ERROR"):
        status = "failure_observed"
        detail = error or f"DNS returned {normalized} for {hostname}."
    else:
        status = "inconclusive"
        detail = error or f"DNS result for {hostname} was inconclusive ({normalized})."
    return ConnectivityCheck(
        kind="dns",
        status=status,
        target=hostname,
        detail=detail,
        elapsed_seconds=elapsed_seconds,
        source=source,
    )
