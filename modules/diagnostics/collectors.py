"""Windows-oriented, bounded connectivity probes and diagnostic collection."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import locale
import os
import re
import subprocess
import time
from typing import Callable

from modules.diagnostic_engine import (
    ConnectivityFacts,
    EvidenceStatus,
    correlate_connectivity,
)
from modules.diagnostics.models import (
    DNSDiagnostic,
    GatewayDiagnostic,
    PingResult,
    PingSample,
    TraceHop,
    TraceResult,
)
from modules.system import SystemNetworkInfo


@dataclass(frozen=True)
class _CommandResult:
    output: str
    return_code: int | None
    timed_out: bool = False
    cancelled: bool = False
    error: str | None = None


def _decode_output(data: bytes | None) -> str:
    if not data:
        return ""
    encodings = [locale.getpreferredencoding(False), "utf-8"]
    if os.name == "nt":
        encodings.append("mbcs")
    candidates: list[str] = []
    for encoding in dict.fromkeys(item for item in encodings if item):
        try:
            candidates.append(data.decode(encoding, errors="replace"))
        except LookupError:
            continue
    if not candidates:
        return data.decode("utf-8", errors="replace")
    return min(candidates, key=lambda text: text.count("\ufffd"))


def _execute(
    command: list[str],
    timeout_seconds: float,
) -> _CommandResult:
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=creation_flags,
        )
    except OSError as exc:
        return _CommandResult("", None, error=str(exc))

    try:
        output, _ = process.communicate(timeout=timeout_seconds)
        return _CommandResult(_decode_output(output), process.returncode)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
        return _CommandResult(
            _decode_output(output),
            process.returncode,
            timed_out=True,
            error=f"Command exceeded {timeout_seconds:.2f}s timeout.",
        )
    except KeyboardInterrupt:
        process.terminate()
        try:
            output, _ = process.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate()
        return _CommandResult(
            _decode_output(output),
            process.returncode,
            cancelled=True,
            error="Cancelled by user.",
        )


def _validate_target(target: str) -> str:
    cleaned = target.strip().rstrip(".")
    if not cleaned or cleaned.startswith("-") or len(cleaned) > 253:
        raise ValueError("Target must be a valid IP address or hostname.")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    try:
        ascii_name = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Target is not a valid hostname.") from exc
    labels = ascii_name.split(".")
    if any(
        not label
        or len(label) > 63
        or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("Target is not a valid IP address or hostname.")
    return ascii_name


def _ping_command(target: str, timeout_ms: int, ipv6: bool) -> list[str]:
    command = ["ping.exe" if os.name == "nt" else "ping"]
    command.extend(["-6" if ipv6 else "-4", "-n" if os.name == "nt" else "-c", "1"])
    if os.name == "nt":
        command.extend(["-w", str(timeout_ms)])
    else:
        command.extend(["-W", str(max(1, (timeout_ms + 999) // 1000))])
    command.append(target)
    return command


_RTT_PATTERN = re.compile(
    r"(?:time|tempo)\s*[=]\s*(\d+(?:[.,]\d+)?)\s*ms",
    re.IGNORECASE,
)
_RTT_UNDER_PATTERN = re.compile(
    r"(?:time|tempo)\s*[<]\s*(\d+(?:[.,]\d+)?)\s*ms",
    re.IGNORECASE,
)


def _parse_ping_sample(
    sequence: int,
    command_result: _CommandResult,
) -> PingSample:
    output = command_result.output
    match = _RTT_PATTERN.search(output)
    under_match = _RTT_UNDER_PATTERN.search(output)
    latency_ms: float | None = None
    latency_text: str | None = None
    if match:
        latency_text = match.group(1).replace(",", ".") + " ms"
        latency_ms = float(match.group(1).replace(",", "."))
    elif under_match:
        latency_text = f"<{under_match.group(1).replace(',', '.')} ms"

    if command_result.cancelled:
        status = "cancelled"
    elif command_result.error and command_result.return_code is None:
        status = "error"
    elif command_result.timed_out:
        status = "timeout"
    elif command_result.return_code == 0:
        status = "reply"
    else:
        status = "no_response"

    return PingSample(
        sequence=sequence,
        status=status,
        latency_ms=latency_ms,
        latency_text=latency_text,
        output=output.strip(),
    )


def ping_target(
    target: str,
    count: int = 4,
    timeout_ms: int = 1000,
    ipv6: bool | None = None,
    continuous: bool = False,
    cancel_check: Callable[[], bool] | None = None,
    command_runner: Callable[[list[str], float], _CommandResult] | None = None,
) -> PingResult:
    """Ping one target with one bounded native process per echo request."""

    target = _validate_target(target)
    if count < 1 or count > 1000:
        raise ValueError("Ping count must be between 1 and 1000.")
    if timeout_ms < 100 or timeout_ms > 10000:
        raise ValueError("Ping timeout must be between 100 and 10000 milliseconds.")

    try:
        parsed_target = ipaddress.ip_address(target)
        target_ipv6 = parsed_target.version == 6
    except ValueError:
        target_ipv6 = bool(ipv6)
    use_ipv6 = target_ipv6 if ipv6 is None else ipv6

    runner = command_runner or _execute
    started = time.perf_counter()
    samples: list[PingSample] = []
    index = 1
    cancelled = False
    while continuous or index <= count:
        if cancel_check and cancel_check():
            cancelled = True
            break
        command = _ping_command(target, timeout_ms, use_ipv6)
        command_result = runner(command, timeout_ms / 1000 + 2.0)
        sample = _parse_ping_sample(index, command_result)
        samples.append(sample)
        if sample.status == "cancelled":
            cancelled = True
            break
        index += 1

    latencies = [
        sample.latency_ms for sample in samples if sample.latency_ms is not None
    ]
    completed_samples = [
        sample for sample in samples if sample.status not in ("cancelled", "error")
    ]
    received = sum(sample.status == "reply" for sample in completed_samples)
    sent = len(completed_samples)
    jitter_values = [
        abs(latencies[index] - latencies[index - 1])
        for index in range(1, len(latencies))
    ]
    if cancelled:
        status = "cancelled"
    elif sent == 0:
        status = "inconclusive"
    elif received == sent:
        status = "success"
    elif received:
        status = "partial"
    else:
        status = "no_response"
    return PingResult(
        target=target,
        samples=tuple(samples),
        sent_count=sent,
        received_count=received,
        packet_loss_percent=round((sent - received) * 100 / sent, 2) if sent else None,
        minimum_ms=min(latencies) if latencies else None,
        maximum_ms=max(latencies) if latencies else None,
        average_ms=round(sum(latencies) / len(latencies), 3) if latencies else None,
        jitter_ms=round(sum(jitter_values) / len(jitter_values), 3)
        if jitter_values
        else None,
        elapsed_seconds=round(time.perf_counter() - started, 4),
        status=status,
        source="Windows ping.exe" if os.name == "nt" else "system ping",
    )


_HOP_LINE = re.compile(r"^\s*(\d+)\s+(.*)$")
_HOP_RTT = re.compile(
    r"(?<![\w])(?:<\s*)?\d+(?:[.,]\d+)?\s*ms|\*",
    re.IGNORECASE,
)
_IP_CANDIDATE = re.compile(
    r"\[[0-9A-Fa-f:.%]+\]|"
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|"
    r"(?<![\w:])[0-9A-Fa-f:]{2,}(?:%[A-Za-z0-9_.-]+)?"
)


def _extract_ip(text: str) -> str | None:
    for candidate in _IP_CANDIDATE.findall(text):
        candidate = candidate.strip("[]")
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


def parse_trace_output(
    output: str,
    target: str,
    address_family: int,
    exit_code: int | None,
    timed_out: bool = False,
    cancelled: bool = False,
    error: str | None = None,
) -> TraceResult:
    """Parse native Windows tracert output while preserving missing samples."""

    target = _validate_target(target)
    try:
        target_address = ipaddress.ip_address(target)
    except ValueError:
        target_address = None

    hops: list[TraceHop] = []
    for line in output.splitlines():
        match = _HOP_LINE.match(line)
        if not match:
            continue
        number = int(match.group(1))
        body = match.group(2)
        displays = tuple(
            re.sub(r"\s+", "", item).replace(",", ".")
            for item in _HOP_RTT.findall(body)
        )
        latencies: list[float | None] = []
        for display in displays:
            if display == "*" or display.startswith("<"):
                latencies.append(None)
                continue
            numeric = re.search(r"\d+(?:\.\d+)?", display)
            latencies.append(float(numeric.group(0)) if numeric else None)
        address = _extract_ip(body)
        responded = address is not None or any(value is not None for value in latencies)
        hops.append(
            TraceHop(
                number=number,
                address=address,
                latency_samples_ms=tuple(latencies),
                latency_display=displays,
                responded=responded,
            )
        )

    no_response = tuple(hop.number for hop in hops if not hop.responded)
    saw_timeout = False
    apparent_interruption = False
    for hop in hops:
        if not hop.responded:
            saw_timeout = True
        elif saw_timeout:
            apparent_interruption = True

    trace_complete = bool(
        re.search(r"\btrace\s+complete\b|\btraceroute\s+complete\b", output, re.I)
    )
    destination_reached: bool | None
    if trace_complete:
        destination_reached = True
    elif target_address is not None:
        destination_reached = any(
            hop.address is not None
            and ipaddress.ip_address(hop.address) == target_address
            for hop in hops
        )
    else:
        destination_reached = None

    if cancelled:
        status = "cancelled"
    elif timed_out:
        status = "timeout"
    elif error and not hops:
        status = "failed"
    elif not hops:
        status = "incomplete"
    else:
        status = "completed" if exit_code == 0 else "incomplete"

    return TraceResult(
        target=target,
        address_family=address_family,
        hops=tuple(hops),
        destination_reached=destination_reached,
        no_response_hops=no_response,
        apparent_interruption=apparent_interruption,
        elapsed_seconds=0.0,
        status=status,
        exit_code=exit_code,
        error=error,
        source="Windows tracert.exe" if os.name == "nt" else "system traceroute",
    )


def trace_route(
    target: str,
    max_hops: int = 20,
    timeout_ms: int = 1000,
    ipv6: bool = False,
    command_runner: Callable[[list[str], float], _CommandResult] | None = None,
) -> TraceResult:
    """Run bounded native tracert/traceroute and parse its observed hops."""

    target = _validate_target(target)
    if not 1 <= max_hops <= 30:
        raise ValueError("Maximum hop count must be between 1 and 30.")
    if not 100 <= timeout_ms <= 5000:
        raise ValueError("Per-probe timeout must be between 100 and 5000 milliseconds.")

    family = 6 if ipv6 else 4
    executable = "tracert.exe" if os.name == "nt" else "traceroute"
    if os.name == "nt":
        command = [
            executable,
            "-d",
            "-6" if ipv6 else "-4",
            "-h",
            str(max_hops),
            "-w",
            str(timeout_ms),
            target,
        ]
    else:
        command = [
            executable,
            "-6" if ipv6 else "-4",
            "-n",
            "-m",
            str(max_hops),
            "-w",
            str(max(1, timeout_ms / 1000)),
            target,
        ]

    total_timeout = min(180.0, 10.0 + max_hops * 3 * timeout_ms / 1000)
    runner = command_runner or _execute
    started = time.perf_counter()
    command_result = runner(command, total_timeout)
    result = parse_trace_output(
        output=command_result.output,
        target=target,
        address_family=family,
        exit_code=command_result.return_code,
        timed_out=command_result.timed_out,
        cancelled=command_result.cancelled,
        error=command_result.error,
    )
    return TraceResult(
        target=result.target,
        address_family=result.address_family,
        hops=result.hops,
        destination_reached=result.destination_reached,
        no_response_hops=result.no_response_hops,
        apparent_interruption=result.apparent_interruption,
        elapsed_seconds=round(time.perf_counter() - started, 4),
        status=result.status,
        exit_code=result.exit_code,
        error=result.error,
        source=result.source,
    )


def local_ip_status(network_info: SystemNetworkInfo) -> EvidenceStatus:
    for interface in network_info.interfaces:
        if not interface.operational_up:
            continue
        for address in interface.addresses:
            if address.family not in ("IPv4", "IPv6"):
                continue
            try:
                parsed = ipaddress.ip_address(address.address)
            except ValueError:
                continue
            if (
                not parsed.is_loopback
                and not parsed.is_unspecified
                and (parsed.version == 6 or not parsed.is_link_local)
            ):
                return EvidenceStatus.OBSERVED
    return EvidenceStatus.UNAVAILABLE


def diagnose_gateway(
    count: int = 3,
    timeout_ms: int = 1000,
    network_info_provider: Callable[[], object] | None = None,
    ping_function: Callable[..., PingResult] | None = None,
) -> GatewayDiagnostic:
    """Observe the configured default gateway and correlate local evidence."""

    from modules.system import get_system_network_info

    provider = network_info_provider or get_system_network_info
    network_info = provider()
    gateway = (
        network_info.gateways.get("IPv4")
        or network_info.gateways.get("AF_INET")
        or network_info.gateways.get("IPv6")
        or network_info.gateways.get("AF_INET6")
        or next(
            (
                value
                for key, value in network_info.gateways.items()
                if "inet" in str(key).lower()
            ),
            None,
        )
    )
    local_status = local_ip_status(network_info)
    ping_result: PingResult | None = None
    unavailable: list[str] = []
    if gateway:
        probe = ping_function or ping_target
        try:
            gateway_version = ipaddress.ip_address(gateway).version
        except ValueError:
            gateway_version = 4
        if gateway_version == 6 and ping_function is None:
            ping_result = probe(
                gateway,
                count=count,
                timeout_ms=timeout_ms,
                ipv6=True,
            )
        else:
            ping_result = probe(gateway, count=count, timeout_ms=timeout_ms)
        gateway_status = (
            EvidenceStatus.OBSERVED
            if ping_result.received_count
            else EvidenceStatus.UNAVAILABLE
        )
        if not ping_result.received_count:
            unavailable.append(
                "No ICMP reply observed; filtering and temporary loss remain possible."
            )
    else:
        gateway_status = EvidenceStatus.UNAVAILABLE
        unavailable.append("No default IPv4 or IPv6 gateway was available from system data.")

    facts = ConnectivityFacts(
        valid_local_ip=local_status,
        gateway_reachable=gateway_status,
        dns_reachable=EvidenceStatus.UNKNOWN,
        destination_reachable=EvidenceStatus.UNKNOWN,
        local_interface_up=(
            EvidenceStatus.OBSERVED
            if any(item.operational_up for item in network_info.interfaces)
            else EvidenceStatus.UNAVAILABLE
        ),
        route_available=(
            EvidenceStatus.OBSERVED
            if network_info.routes
            else EvidenceStatus.UNAVAILABLE
        ),
    )
    report = correlate_connectivity(facts)
    status = (
        "observed"
        if gateway and ping_result and ping_result.received_count
        else "inconclusive"
    )
    return GatewayDiagnostic(
        gateway=gateway,
        ping=ping_result,
        report=report,
        status=status,
        unavailable=tuple(unavailable),
        source="psutil/Windows route table and ICMP echo",
    )


def diagnose_dns(
    hostname: str = "example.com",
    timeout: float = 3.0,
    network_info_provider: Callable[[], object] | None = None,
    dns_lookup: Callable[..., object] | None = None,
) -> DNSDiagnostic:
    """Query DNS and correlate the result with available local interface data."""

    from modules.dns import lookup_dns
    from modules.system import get_system_network_info

    network_info = (network_info_provider or get_system_network_info)()
    result = (dns_lookup or lookup_dns)(
        hostname,
        "A",
        timeout=timeout,
        lifetime=max(timeout, timeout * 1.5),
    )
    dns_responded = result.status in ("success", "NXDOMAIN", "NO_ANSWER")
    dns_status = (
        EvidenceStatus.OBSERVED if dns_responded else EvidenceStatus.UNAVAILABLE
    )
    facts = ConnectivityFacts(
        valid_local_ip=local_ip_status(network_info),
        gateway_reachable=EvidenceStatus.UNKNOWN,
        dns_reachable=dns_status,
        destination_reachable=EvidenceStatus.UNKNOWN,
        local_interface_up=(
            EvidenceStatus.OBSERVED
            if any(item.operational_up for item in network_info.interfaces)
            else EvidenceStatus.UNAVAILABLE
        ),
        route_available=(
            EvidenceStatus.OBSERVED
            if network_info.routes
            else EvidenceStatus.UNAVAILABLE
        ),
    )
    report = correlate_connectivity(facts)
    return DNSDiagnostic(
        hostname=hostname,
        dns_status=result.status,
        dns_server=result.dns_server,
        answers=result.answers,
        elapsed_seconds=result.elapsed_seconds,
        report=report,
        error=result.error,
        source=result.source,
    )
