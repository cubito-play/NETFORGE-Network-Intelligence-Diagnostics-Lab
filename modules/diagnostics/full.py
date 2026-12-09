"""Orchestration and result models for the complete network assessment."""

from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import ipaddress
import time
from typing import Callable

from core.platform import get_machine_info
from modules.connections import (
    ConnectionInventory,
    ConnectionStatistics,
    collect_connections,
    connection_statistics,
)
from modules.diagnostic_engine import (
    ConnectivityFacts,
    DiagnosticReport,
    EvidenceStatus,
    correlate_connectivity,
)
from modules.diagnostics import (
    DNSDiagnostic,
    GatewayDiagnostic,
    PingResult,
    diagnose_dns,
    diagnose_gateway,
    local_ip_status,
    ping_target,
)
from modules.dns import DNSLookupResult, lookup_dns
from modules.router import RouterAnalysis, collect_router_analysis
from modules.system import SystemNetworkInfo, get_system_network_info


@dataclass(frozen=True)
class FullDiagnosticStage:
    name: str
    status: str
    elapsed_seconds: float
    source: str
    data: dict[str, object]
    errors: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "status": self.status,
            "elapsed_seconds": self.elapsed_seconds,
            "source": self.source,
            "data": _jsonable(self.data),
            "errors": list(self.errors),
            "unavailable": list(self.unavailable),
        }


@dataclass(frozen=True)
class FullDiagnosticReport:
    status: str
    started_at: str
    completed_at: str
    elapsed_seconds: float
    summary: dict[str, object]
    stages: tuple[FullDiagnosticStage, ...]
    diagnostic_report: DiagnosticReport | None
    limitations: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "elapsed_seconds": self.elapsed_seconds,
            "summary": _jsonable(self.summary),
            "stages": [stage.as_dict() for stage in self.stages],
            "diagnostic_engine": _jsonable(self.diagnostic_report),
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class FullDiagnosticDependencies:
    """Optional collector overrides used for isolated testing and integration."""

    system_info_provider: Callable[[], SystemNetworkInfo] | None = None
    machine_info_provider: Callable[[], object] | None = None
    gateway_provider: Callable[..., GatewayDiagnostic] | None = None
    dns_provider: Callable[..., DNSDiagnostic] | None = None
    dns_lookup_provider: Callable[..., DNSLookupResult] | None = None
    router_provider: Callable[..., RouterAnalysis] | None = None
    connections_provider: Callable[..., ConnectionInventory] | None = None
    statistics_provider: Callable[..., ConnectionStatistics] | None = None
    ping_provider: Callable[..., PingResult] | None = None


@dataclass(frozen=True)
class _Invocation:
    value: object | None
    status: str | None = None
    error: str | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _jsonable(value: object) -> object:
    if isinstance(value, Enum):
        return value.value
    as_dict = getattr(value, "as_dict", None)
    if callable(as_dict):
        return _jsonable(as_dict())
    if is_dataclass(value) and not isinstance(value, type):
        return _jsonable(asdict(value))
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_jsonable(item) for item in value]
    return value


def _invoke(operation: Callable[[], object]) -> _Invocation:
    try:
        return _Invocation(value=operation())
    except KeyboardInterrupt:
        return _Invocation(
            value=None,
            status="cancelled",
            error="Interrupted by the user; no further stages will run.",
        )
    except TimeoutError as exc:
        return _Invocation(
            value=None,
            status="timed_out",
            error=f"{type(exc).__name__}: {exc}",
        )
    except Exception as exc:
        return _Invocation(
            value=None,
            status="failed",
            error=f"{type(exc).__name__}: {exc}",
        )


def _stage(
    name: str,
    status: str,
    started: float,
    source: str,
    data: dict[str, object] | None = None,
    errors: tuple[str, ...] = (),
    unavailable: tuple[str, ...] = (),
) -> FullDiagnosticStage:
    return FullDiagnosticStage(
        name=name,
        status=status,
        elapsed_seconds=round(time.perf_counter() - started, 4),
        source=source,
        data=data or {},
        errors=errors,
        unavailable=unavailable,
    )


def _skipped_stage(name: str, reason: str) -> FullDiagnosticStage:
    return FullDiagnosticStage(
        name=name,
        status="skipped",
        elapsed_seconds=0.0,
        source="NETFORGE orchestration",
        data={},
        unavailable=(reason,),
    )


def _dns_status(result: DNSDiagnostic | DNSLookupResult | None) -> str | None:
    if result is None:
        return None
    return result.dns_status if isinstance(result, DNSDiagnostic) else result.status


def _dns_evidence(result: DNSDiagnostic | DNSLookupResult | None) -> EvidenceStatus:
    status = _dns_status(result)
    if status in ("success", "NXDOMAIN", "NO_ANSWER"):
        return EvidenceStatus.OBSERVED
    if status is None:
        return EvidenceStatus.UNAVAILABLE
    return EvidenceStatus.UNAVAILABLE


def _gateway_evidence(
    gateway: GatewayDiagnostic | None,
    router: RouterAnalysis | None,
    system_info: SystemNetworkInfo | None,
) -> EvidenceStatus:
    if gateway is not None:
        if gateway.ping is not None and gateway.ping.received_count > 0:
            return EvidenceStatus.OBSERVED
        if gateway.gateway is None:
            return EvidenceStatus.UNAVAILABLE
        return EvidenceStatus.UNAVAILABLE
    if router is not None:
        if router.profile.received_count > 0:
            return EvidenceStatus.OBSERVED
        if router.profile.selected_gateway is None:
            return EvidenceStatus.UNAVAILABLE
    if system_info is not None and not system_info.gateways:
        return EvidenceStatus.UNAVAILABLE
    return EvidenceStatus.UNKNOWN


def _summary(
    system_info: SystemNetworkInfo | None,
    gateway: GatewayDiagnostic | None,
    dns: DNSDiagnostic | DNSLookupResult | None,
    router: RouterAnalysis | None,
    inventory: ConnectionInventory | None,
    statistics: ConnectionStatistics | None,
    diagnostic_report: DiagnosticReport | None,
) -> dict[str, object]:
    addresses = (
        [
            address
            for interface in system_info.interfaces
            for address in interface.addresses
        ]
        if system_info is not None
        else []
    )
    observed_gateway = (
        gateway.gateway
        if gateway is not None
        else router.profile.selected_gateway
        if router is not None
        else None
    )
    if observed_gateway is None and system_info is not None:
        observed_gateway = (
            system_info.gateways.get("IPv4")
            or system_info.gateways.get("IPv6")
        )
    unknown_pids = (
        sum(connection.pid is None for connection in inventory.connections)
        if inventory is not None
        else None
    )
    unknown_processes = (
        sum(
            connection.process_info_status != "available"
            for connection in inventory.connections
        )
        if inventory is not None
        else None
    )
    return {
        "interfaces_observed": (
            len(system_info.interfaces) if system_info is not None else None
        ),
        "ipv4_addresses_observed": sum(
            address.family == "IPv4" for address in addresses
        ) if system_info is not None else None,
        "ipv6_addresses_observed": sum(
            address.family == "IPv6" for address in addresses
        ) if system_info is not None else None,
        "gateway": observed_gateway,
        "gateway_probe_status": (
            gateway.status if gateway is not None
            else router.profile.connectivity_status if router is not None
            else "unavailable"
        ),
        "dns_hostname": dns.hostname if dns is not None else None,
        "dns_status": _dns_status(dns),
        "dns_server": dns.dns_server if dns is not None else None,
        "router_mac": router.profile.mac_address if router is not None else None,
        "router_manufacturer": (
            router.profile.manufacturer if router is not None else None
        ),
        "connection_inventory_status": (
            inventory.status if inventory is not None else "unavailable"
        ),
        "connections_observed": (
            inventory.total_matches if inventory is not None else None
        ),
        "tcp_connections_observed": (
            statistics.protocol_counts.get("TCP", 0)
            if statistics is not None else None
        ),
        "udp_sockets_observed": (
            statistics.protocol_counts.get("UDP", 0)
            if statistics is not None else None
        ),
        "listening_tcp_sockets_observed": (
            len(statistics.listening_ports) if statistics is not None else None
        ),
        "connections_without_pid": unknown_pids,
        "connections_without_process_identity": unknown_processes,
        "diagnostic_engine_status": (
            diagnostic_report.status if diagnostic_report is not None else "not_run"
        ),
        "diagnostic_findings": (
            len(diagnostic_report.findings)
            if diagnostic_report is not None else None
        ),
    }


def run_full_diagnostics(
    dns_hostname: str = "example.com",
    *,
    dependencies: FullDiagnosticDependencies | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> FullDiagnosticReport:
    """Run bounded, isolated stages and return all available observations."""

    deps = dependencies or FullDiagnosticDependencies()
    system_provider = deps.system_info_provider or get_system_network_info
    machine_provider = deps.machine_info_provider or get_machine_info
    gateway_provider = deps.gateway_provider or diagnose_gateway
    dns_provider = deps.dns_provider or diagnose_dns
    dns_lookup_provider = deps.dns_lookup_provider or lookup_dns
    router_provider = deps.router_provider or collect_router_analysis
    connections_provider = deps.connections_provider or collect_connections
    statistics_provider = deps.statistics_provider or connection_statistics
    ping_provider = deps.ping_provider or ping_target
    cancelled = False
    all_stages: list[FullDiagnosticStage] = []
    report_started = time.perf_counter()
    started_at = _utc_now()

    def cancellation_requested() -> bool:
        if cancel_check is None:
            return False
        return cancel_check()

    def record_cancellation(name: str) -> None:
        nonlocal cancelled
        cancelled = True
        all_stages.append(
            FullDiagnosticStage(
                name=name,
                status="cancelled",
                elapsed_seconds=0.0,
                source="NETFORGE orchestration",
                data={},
                errors=("Interrupted by the user; no further stages will run.",),
            )
        )

    def should_stop(name: str) -> bool:
        try:
            if cancellation_requested():
                record_cancellation(name)
                return True
        except KeyboardInterrupt:
            record_cancellation(name)
            return True
        return False

    # 1. System Intelligence
    system_info: SystemNetworkInfo | None = None
    machine_info: object | None = None
    if should_stop("system_intelligence"):
        pass
    else:
        started = time.perf_counter()
        machine_call = _invoke(machine_provider)
        if machine_call.status == "cancelled":
            record_cancellation("system_intelligence")
        else:
            if machine_call.status is None:
                machine_info = machine_call.value
            network_call = _invoke(system_provider) if not cancelled else _Invocation(None, "cancelled")
            if network_call.status == "cancelled":
                record_cancellation("system_intelligence")
            else:
                errors = tuple(
                    item
                    for item in (machine_call.error, network_call.error)
                    if item
                )
                if isinstance(network_call.value, SystemNetworkInfo):
                    system_info = network_call.value
                    unavailable = tuple(system_info.unavailable)
                    status = (
                        "partial"
                        if unavailable or errors
                        else "complete"
                    )
                    all_stages.append(
                        _stage(
                            "system_intelligence",
                            status,
                            started,
                            "psutil, Windows system commands, and platform information",
                            {
                                "machine": machine_info,
                                "network": system_info,
                            },
                            errors=errors,
                            unavailable=unavailable,
                        )
                    )
                else:
                    status = network_call.status or "failed"
                    all_stages.append(
                        _stage(
                            "system_intelligence",
                            status,
                            started,
                            "psutil and Windows system commands",
                            {"machine": machine_info},
                            errors=errors or ("System network information was unavailable.",),
                        )
                    )

    # 2. Connectivity Diagnostics. DNS and gateway failures are isolated.
    gateway_result: GatewayDiagnostic | None = None
    dns_result: DNSDiagnostic | DNSLookupResult | None = None
    connectivity_interrupted = False
    if cancelled:
        all_stages.append(_skipped_stage("connectivity", "Execution was cancelled."))
    elif should_stop("connectivity"):
        pass
    else:
        started = time.perf_counter()
        errors: list[str] = []
        unavailable: list[str] = []
        if system_info is None:
            unavailable.append(
                "Gateway probe skipped because System Intelligence returned no network snapshot."
            )
        else:
            current_network_info = system_info
            gateway_call = _invoke(
                lambda: gateway_provider(
                    count=1,
                    timeout_ms=1000,
                    network_info_provider=lambda: current_network_info,
                )
            )
            if isinstance(gateway_call.value, GatewayDiagnostic):
                gateway_result = gateway_call.value
                if gateway_result.status != "observed":
                    unavailable.extend(gateway_result.unavailable)
                if (
                    gateway_result.ping is not None
                    and gateway_result.ping.status == "cancelled"
                ):
                    connectivity_interrupted = True
            elif gateway_call.error:
                errors.append("Gateway probe: " + gateway_call.error)
                if gateway_call.status == "timed_out":
                    unavailable.append("Gateway probe exceeded its operation timeout.")
                if gateway_call.status == "cancelled":
                    connectivity_interrupted = True
            else:
                errors.append("Gateway probe returned no usable diagnostic result.")

        if not connectivity_interrupted:
            if system_info is not None:
                dns_call = _invoke(
                    lambda: dns_provider(
                        dns_hostname,
                        timeout=2.0,
                        network_info_provider=lambda: system_info,
                        dns_lookup=dns_lookup_provider,
                    )
                )
            else:
                dns_call = _invoke(
                    lambda: dns_lookup_provider(
                        dns_hostname,
                        "A",
                        timeout=2.0,
                        lifetime=3.0,
                    )
                )
            if isinstance(dns_call.value, (DNSDiagnostic, DNSLookupResult)):
                dns_result = dns_call.value
                if _dns_evidence(dns_result) != EvidenceStatus.OBSERVED:
                    unavailable.append(
                        f"DNS result was {(_dns_status(dns_result) or 'unavailable')}."
                    )
            elif dns_call.error:
                errors.append("DNS query: " + dns_call.error)
                if dns_call.status == "timed_out":
                    unavailable.append("DNS query exceeded its operation timeout.")
                if dns_call.status == "cancelled":
                    connectivity_interrupted = True
            else:
                errors.append("DNS query returned no usable diagnostic result.")

        if connectivity_interrupted:
            status = "cancelled"
            cancelled = True
        else:
            status = "partial" if errors or unavailable else "complete"
        all_stages.append(
            _stage(
                "connectivity",
                status,
                started,
                "Connectivity Diagnostics (ICMP and dnspython)",
                {
                    "gateway": gateway_result,
                    "dns": dns_result,
                },
                errors=tuple(errors),
                unavailable=tuple(dict.fromkeys(unavailable)),
            )
        )

    # 3. Router Intelligence reuses the already collected network snapshot and
    # the gateway ping result whenever one exists.
    router_result: RouterAnalysis | None = None
    if cancelled:
        all_stages.append(_skipped_stage("router_intelligence", "Execution was cancelled."))
    elif should_stop("router_intelligence"):
        pass
    elif system_info is None:
        all_stages.append(
            _skipped_stage(
                "router_intelligence",
                "Router profiling requires the System Intelligence network snapshot.",
            )
        )
    else:
        started = time.perf_counter()
        current_network_info = system_info

        def reusable_ping(
            target: str,
            count: int = 1,
            timeout_ms: int = 1000,
        ) -> PingResult:
            if (
                gateway_result is not None
                and gateway_result.gateway == target
                and gateway_result.ping is not None
            ):
                return gateway_result.ping
            try:
                version = ipaddress.ip_address(target.split("%", 1)[0]).version
            except ValueError:
                version = 4
            return ping_provider(
                target,
                count=count,
                timeout_ms=timeout_ms,
                ipv6=version == 6,
            )

        router_call = _invoke(
            lambda: router_provider(
                count=1,
                timeout_ms=1000,
                network_info_provider=lambda: current_network_info,
                ping_provider=reusable_ping,
            )
        )
        if isinstance(router_call.value, RouterAnalysis):
            router_result = router_call.value
            profile = router_result.profile
            if profile.ping_status == "cancelled":
                status = "cancelled"
                cancelled = True
            else:
                status = "partial" if profile.status != "complete" else "complete"
            all_stages.append(
                _stage(
                    "router_intelligence",
                    status,
                    started,
                    "Router Intelligence, local neighbor cache, and cached ICMP result",
                    {"analysis": router_result},
                    unavailable=profile.information_unknown,
                )
            )
        else:
            status = router_call.status or "failed"
            if status == "cancelled":
                cancelled = True
            all_stages.append(
                _stage(
                    "router_intelligence",
                    status,
                    started,
                    "Router Intelligence",
                    errors=(router_call.error or "Router profile was unavailable.",),
                )
            )

    # 4. Connection Analyzer
    inventory: ConnectionInventory | None = None
    statistics: ConnectionStatistics | None = None
    if cancelled:
        all_stages.append(_skipped_stage("connection_analyzer", "Execution was cancelled."))
    elif should_stop("connection_analyzer"):
        pass
    else:
        started = time.perf_counter()
        connection_call = _invoke(
            lambda: connections_provider(limit=10000, offset=0)
        )
        errors: list[str] = []
        unavailable: list[str] = []
        statistics_call_status: str | None = None
        if isinstance(connection_call.value, ConnectionInventory):
            inventory = connection_call.value
            stats_call = _invoke(
                lambda: statistics_provider(
                    inventory.connections,
                    top_processes=10000,
                )
            )
            statistics_call_status = stats_call.status
            if isinstance(stats_call.value, ConnectionStatistics):
                statistics = stats_call.value
            elif stats_call.error:
                errors.append("Connection statistics: " + stats_call.error)
            elif stats_call.status is None:
                errors.append("Connection statistics returned no usable result.")
            if inventory.status != "complete":
                unavailable.extend(inventory.errors)
            if inventory.total_matches > len(inventory.connections):
                unavailable.append(
                    "Connection inventory exceeded the 10000-record collection limit."
                )
        elif connection_call.error:
            errors.append(connection_call.error)
        else:
            errors.append("Connection collector returned no usable inventory.")
        if connection_call.status in ("cancelled", "timed_out", "failed"):
            status = connection_call.status
        elif statistics_call_status == "cancelled":
            status = "cancelled"
        elif statistics_call_status == "timed_out":
            status = "timed_out"
        elif errors or unavailable or inventory is None or statistics is None:
            status = "partial"
        else:
            status = "complete"
        if status == "cancelled":
            cancelled = True
        all_stages.append(
            _stage(
                "connection_analyzer",
                status,
                started,
                "psutil.net_connections and Connection Analyzer",
                {
                    "inventory": inventory,
                    "statistics": statistics,
                },
                errors=tuple(errors),
                unavailable=tuple(dict.fromkeys(unavailable)),
            )
        )

    # 5. Correlate only facts supported by the collected results.
    diagnostic_result: DiagnosticReport | None = None
    if cancelled:
        all_stages.append(_skipped_stage("diagnostic_engine", "Execution was cancelled."))
    elif should_stop("diagnostic_engine"):
        pass
    else:
        started = time.perf_counter()
        gateway_status = _gateway_evidence(
            gateway_result,
            router_result,
            system_info,
        )
        local_status = (
            local_ip_status(system_info)
            if system_info is not None
            else EvidenceStatus.UNKNOWN
        )
        dns_status = _dns_evidence(dns_result)
        facts = ConnectivityFacts(
            valid_local_ip=local_status,
            gateway_reachable=gateway_status,
            dns_reachable=dns_status,
            destination_reachable=EvidenceStatus.UNKNOWN,
            tcp_service_reachable=EvidenceStatus.UNKNOWN,
            local_interface_up=(
                EvidenceStatus.OBSERVED
                if system_info is not None
                and any(interface.operational_up for interface in system_info.interfaces)
                else EvidenceStatus.UNAVAILABLE
            ),
            route_available=(
                EvidenceStatus.OBSERVED
                if system_info is not None and system_info.routes
                else EvidenceStatus.UNAVAILABLE
                if system_info is not None
                else EvidenceStatus.UNKNOWN
            ),
        )
        engine_call = _invoke(lambda: correlate_connectivity(facts))
        if isinstance(engine_call.value, DiagnosticReport):
            diagnostic_result = engine_call.value
            engine_status = "complete"
            engine_data: dict[str, object] = {
                "facts": facts,
                "report": diagnostic_result,
            }
            engine_errors: tuple[str, ...] = ()
        else:
            engine_status = engine_call.status or "failed"
            engine_data = {"facts": facts}
            engine_errors = (engine_call.error or "Diagnostic Engine returned no report.",)
        if engine_status == "cancelled":
            cancelled = True
        all_stages.append(
            _stage(
                "diagnostic_engine",
                engine_status,
                started,
                "NETFORGE Diagnostic Engine",
                engine_data,
                errors=engine_errors,
            )
        )

    stage_names = (
        "system_intelligence",
        "connectivity",
        "router_intelligence",
        "connection_analyzer",
        "diagnostic_engine",
    )
    known_names = {item.name for item in all_stages}
    for name in stage_names:
        if name not in known_names:
            all_stages.append(_skipped_stage(name, "A prior stage was cancelled."))
    order = {name: index for index, name in enumerate(stage_names)}
    all_stages.sort(key=lambda item: order[item.name])

    limitations = (
        "No active MTU/fragmentation probe is implemented; configured interface MTUs are reported as system data only.",
        "No destination ICMP or TCP service probe is performed; destination and TCP reachability remain unknown.",
        "System-wide socket and process metadata may be partial when Windows permissions or process lifetime restrict psutil.",
        "Router observation history uses process-local memory and is not persistent.",
    )
    status = (
        "cancelled"
        if cancelled
        else "partial"
        if any(stage.status in ("partial", "failed", "timed_out", "skipped") for stage in all_stages)
        else "complete"
    )
    completed_at = _utc_now()
    return FullDiagnosticReport(
        status=status,
        started_at=started_at,
        completed_at=completed_at,
        elapsed_seconds=round(time.perf_counter() - report_started, 4),
        summary=_summary(
            system_info,
            gateway_result,
            dns_result,
            router_result,
            inventory,
            statistics,
            diagnostic_result,
        ),
        stages=tuple(all_stages),
        diagnostic_report=diagnostic_result,
        limitations=limitations,
    )
