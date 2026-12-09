"""Rate calculations and traffic summaries based only on observed counters."""

from __future__ import annotations

from collections.abc import Iterable
import math

from modules.traffic.models import (
    TrafficCounters,
    TrafficEvolutionPoint,
    TrafficInterfaceStats,
    TrafficSample,
    TrafficSnapshot,
    TrafficSummary,
)


def _rate_fields(rate: float | None) -> tuple[float | None, float | None]:
    if rate is None:
        return None, None
    return rate / 1000, rate / 1_000_000


def _delta(
    previous: int | None,
    current: int | None,
) -> tuple[int | None, str | None]:
    if previous is None or current is None:
        return None, "counter value unavailable"
    if current < previous:
        return None, "counter reset observed"
    return current - previous, None


def _sample_interface(
    name: str,
    current: TrafficSnapshot,
    current_interface: TrafficInterfaceStats,
    previous_interface: TrafficInterfaceStats | None,
    interval: float | None,
) -> TrafficSample:
    counters = current_interface.counters
    previous_counters = (
        previous_interface.counters if previous_interface is not None else None
    )
    unavailable: list[str] = []
    sent_delta: int | None = None
    received_delta: int | None = None
    upload_rate: float | None = None
    download_rate: float | None = None
    reset_observed = False

    if previous_interface is None:
        status = "initial"
        unavailable.append("A previous sample for this interface is not available.")
    elif interval is None or not math.isfinite(interval) or interval <= 0:
        status = "invalid_interval"
        unavailable.append("The interval between samples must be positive and finite.")
    else:
        sent_delta, sent_issue = _delta(
            previous_counters.bytes_sent,
            counters.bytes_sent,
        )
        received_delta, received_issue = _delta(
            previous_counters.bytes_received,
            counters.bytes_received,
        )
        for direction, delta, issue in (
            ("upload", sent_delta, sent_issue),
            ("download", received_delta, received_issue),
        ):
            if issue:
                unavailable.append(f"{direction}: {issue}.")
                if issue == "counter reset observed":
                    reset_observed = True
            elif delta is not None:
                rate = delta / interval
                if direction == "upload":
                    upload_rate = rate
                else:
                    download_rate = rate
        if reset_observed:
            status = "counter_reset"
        elif sent_delta is None or received_delta is None:
            status = "partial"
        else:
            status = "measured"

    upload_kb, upload_mb = _rate_fields(upload_rate)
    download_kb, download_mb = _rate_fields(download_rate)
    return TrafficSample(
        interface=name,
        observed_at=current.observed_at,
        counters=counters,
        interface_up=current_interface.is_up,
        interval_seconds=interval if previous_interface is not None else None,
        bytes_sent_delta=sent_delta,
        bytes_received_delta=received_delta,
        upload_bytes_per_second=upload_rate,
        download_bytes_per_second=download_rate,
        upload_kb_per_second=upload_kb,
        download_kb_per_second=download_kb,
        upload_mb_per_second=upload_mb,
        download_mb_per_second=download_mb,
        status=status,
        unavailable=tuple(unavailable),
    )


def calculate_traffic_samples(
    previous: TrafficSnapshot | None,
    current: TrafficSnapshot,
) -> tuple[TrafficSample, ...]:
    """Calculate per-interface byte deltas using the real monotonic interval."""

    previous_interfaces = (
        {item.name: item for item in previous.interfaces} if previous else {}
    )
    current_interfaces = {item.name: item for item in current.interfaces}
    interval = (
        current.monotonic_seconds - previous.monotonic_seconds
        if previous is not None
        else None
    )
    samples: list[TrafficSample] = []

    for interface in current.interfaces:
        samples.append(
            _sample_interface(
                interface.name,
                current,
                interface,
                previous_interfaces.get(interface.name),
                interval,
            )
        )

    for name in previous_interfaces.keys() - current_interfaces.keys():
        status = (
            "unavailable"
            if current.status == "unavailable"
            else "not_observed"
        )
        reason = (
            "The current counter collection was unavailable."
            if status == "unavailable"
            else "The interface was not reported by the current counter collection; its state is unknown."
        )
        samples.append(
            TrafficSample(
                interface=name,
                observed_at=current.observed_at,
                counters=None,
                interface_up=None,
                interval_seconds=interval,
                bytes_sent_delta=None,
                bytes_received_delta=None,
                upload_bytes_per_second=None,
                download_bytes_per_second=None,
                upload_kb_per_second=None,
                download_kb_per_second=None,
                upload_mb_per_second=None,
                download_mb_per_second=None,
                status=status,
                unavailable=(reason,),
            )
        )
    return tuple(samples)


def _sum_available(
    items: Iterable[TrafficCounters],
    field: str,
) -> int | None:
    values = [getattr(item, field) for item in items]
    available = [value for value in values if isinstance(value, int)]
    return sum(available) if available else None


def _top_interface(
    latest: dict[str, TrafficSample],
    counter_name: str,
) -> str | None:
    candidates = [
        (sample.interface, getattr(sample.counters, counter_name))
        for sample in latest.values()
        if sample.counters is not None
        and isinstance(getattr(sample.counters, counter_name), int)
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda item: (-item[1], item[0]))[0]


def analyze_traffic(
    samples: Iterable[TrafficSample],
    current_snapshot: TrafficSnapshot | None = None,
) -> TrafficSummary:
    """Aggregate current cumulative counters and rates observed during the session."""

    sample_list = tuple(samples)
    latest: dict[str, TrafficSample] = {}
    for sample in sample_list:
        latest[sample.interface] = sample

    if current_snapshot is not None:
        counters = [item.counters for item in current_snapshot.interfaces]
        current_interfaces = len(current_snapshot.interfaces)
    else:
        current_values = [
            item for item in latest.values()
            if item.counters is not None and item.status != "not_observed"
        ]
        counters = [item.counters for item in current_values if item.counters]
        current_interfaces = len(current_values)

    totals = {
        field: _sum_available(counters, field)
        for field in (
            "bytes_sent",
            "bytes_received",
            "errors_sent",
            "errors_received",
            "drops_sent",
            "drops_received",
        )
    }

    grouped: dict[tuple[str, float], dict[str, float | int]] = {}
    for sample in sample_list:
        if sample.interval_seconds is None or sample.interval_seconds <= 0:
            continue
        if sample.bytes_sent_delta is None and sample.bytes_received_delta is None:
            continue
        key = (sample.observed_at, sample.interval_seconds)
        aggregate = grouped.setdefault(
            key,
            {
                "upload_delta": 0,
                "download_delta": 0,
                "upload_interfaces": 0,
                "download_interfaces": 0,
            },
        )
        if sample.bytes_sent_delta is not None:
            aggregate["upload_delta"] += sample.bytes_sent_delta
            aggregate["upload_interfaces"] += 1
        if sample.bytes_received_delta is not None:
            aggregate["download_delta"] += sample.bytes_received_delta
            aggregate["download_interfaces"] += 1

    evolution = tuple(
        TrafficEvolutionPoint(
            observed_at=observed_at,
            upload_bytes_per_second=(
                values["upload_delta"] / interval
                if values["upload_interfaces"]
                else None
            ),
            download_bytes_per_second=(
                values["download_delta"] / interval
                if values["download_interfaces"]
                else None
            ),
            interfaces_measured=max(
                int(values["upload_interfaces"]),
                int(values["download_interfaces"]),
            ),
        )
        for (observed_at, interval), values in sorted(grouped.items())
    )
    upload_time = sum(
        interval
        for (_, interval), values in grouped.items()
        if values["upload_interfaces"]
    )
    download_time = sum(
        interval
        for (_, interval), values in grouped.items()
        if values["download_interfaces"]
    )
    upload_delta_total = sum(
        int(values["upload_delta"])
        for values in grouped.values()
        if values["upload_interfaces"]
    )
    download_delta_total = sum(
        int(values["download_delta"])
        for values in grouped.values()
        if values["download_interfaces"]
    )
    observed_sent = upload_delta_total if upload_time else None
    observed_received = download_delta_total if download_time else None
    average_upload = upload_delta_total / upload_time if upload_time else None
    average_download = download_delta_total / download_time if download_time else None
    maximum_upload = (
        max(
            point.upload_bytes_per_second
            for point in evolution
            if point.upload_bytes_per_second is not None
        )
        if evolution and upload_time
        else None
    )
    maximum_download = (
        max(
            point.download_bytes_per_second
            for point in evolution
            if point.download_bytes_per_second is not None
        )
        if evolution and download_time
        else None
    )

    unavailable: list[str] = []
    if current_snapshot is not None:
        unavailable.extend(current_snapshot.errors)
        if current_snapshot.status == "unavailable":
            unavailable.append("Current interface counters are unavailable.")
    for sample in sample_list:
        if sample.status in (
            "counter_reset",
            "invalid_interval",
            "partial",
            "not_observed",
            "unavailable",
        ):
            details = sample.unavailable or (sample.status.replace("_", " "),)
            unavailable.extend(
                f"{sample.interface}: {detail}" for detail in details
            )
    if not sample_list:
        unavailable.append("No traffic samples are available.")
    if average_upload is None or average_download is None:
        unavailable.append("No valid interval-based rates are available yet.")
    if not current_interfaces:
        unavailable.append("No interface counters are currently available.")

    if current_snapshot is not None and current_snapshot.status == "unavailable":
        status = "unavailable"
    elif not current_interfaces:
        status = "unavailable" if not sample_list else "partial"
    elif unavailable:
        status = "partial"
    else:
        status = "complete"

    if current_snapshot is not None:
        current_by_name = {
            item.name: TrafficSample(
                interface=item.name,
                observed_at=current_snapshot.observed_at,
                counters=item.counters,
                interface_up=item.is_up,
                interval_seconds=None,
                bytes_sent_delta=None,
                bytes_received_delta=None,
                upload_bytes_per_second=None,
                download_bytes_per_second=None,
                upload_kb_per_second=None,
                download_kb_per_second=None,
                upload_mb_per_second=None,
                download_mb_per_second=None,
                status="current",
                unavailable=(),
            )
            for item in current_snapshot.interfaces
        }
    else:
        current_by_name = latest

    return TrafficSummary(
        status=status,
        sample_count=len(sample_list),
        interface_count=current_interfaces,
        total_bytes_sent=totals["bytes_sent"],
        total_bytes_received=totals["bytes_received"],
        observed_bytes_sent=observed_sent,
        observed_bytes_received=observed_received,
        top_upload_interface=_top_interface(current_by_name, "bytes_sent"),
        top_download_interface=_top_interface(current_by_name, "bytes_received"),
        average_upload_bytes_per_second=average_upload,
        average_download_bytes_per_second=average_download,
        maximum_upload_bytes_per_second=maximum_upload,
        maximum_download_bytes_per_second=maximum_download,
        total_errors_sent=totals["errors_sent"],
        total_errors_received=totals["errors_received"],
        total_drops_sent=totals["drops_sent"],
        total_drops_received=totals["drops_received"],
        snapshot_status=current_snapshot.status if current_snapshot else None,
        snapshot_errors=current_snapshot.errors if current_snapshot else (),
        evolution=evolution,
        unavailable=tuple(dict.fromkeys(unavailable)),
    )
