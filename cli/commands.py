"""Typer command groups and direct commands."""

import json
import time
import psutil
import typer
import dns.exception
from rich.panel import Panel
from rich.table import Table

from cli.banner import make_banner
from cli.formatting import console, error, machine_table, not_implemented_panel, warning
from core.engine import NetforgeEngine
from core.exceptions import ConfigurationError
from core.platform import MachineInfo
from modules.discovery import discover_network, get_local_ipv4_networks
from modules.dns import DNSLookupResult, compare_dns_servers, lookup_dns
from modules.diagnostics import (
    diagnose_dns,
    diagnose_gateway,
    ping_target,
    trace_route,
)
from modules.diagnostics.full import (
    FullDiagnosticReport,
    FullDiagnosticStage,
    run_full_diagnostics,
)
from modules.diagnostics.models import DNSDiagnostic, GatewayDiagnostic
from modules.connections import (
    ConnectionFilter,
    ConnectionInventory,
    ConnectionRecord,
    ConnectionStatistics,
    collect_connections,
    connection_statistics,
)
from modules.ip import analyze_ip, analyze_subnet, compare_subnets, ip_in_subnet
from modules.system import SystemNetworkInfo, get_system_network_info
from modules.router import (
    DEFAULT_OBSERVATION_STORE,
    RouterAnalysis,
    RouterObservation,
    RouterProfile,
    ObservationComparison,
    collect_router_analysis,
    compare_observations,
)
from modules.traffic import (
    DEFAULT_TRAFFIC_SERVICE,
    TrafficObservation,
    TrafficSummary,
    collect_traffic_snapshot,
    monitor_traffic,
)
from modules.monitor import DEFAULT_NETWORK_MONITOR, MonitorEvent, MonitorSample
from modules.alerts import (
    DEFAULT_ALERT_MANAGER,
    DEFAULT_ALERT_SERVICE,
)


system_app = typer.Typer(help="Machine and operating system intelligence.")
network_app = typer.Typer(help="Network discovery and overview.")
dns_app = typer.Typer(help="DNS analysis.")
ip_app = typer.Typer(help="IP address and subnet analysis.")
diagnostics_app = typer.Typer(help="Connectivity diagnostics.")
connections_app = typer.Typer(help="Read-only local TCP/UDP connection analysis.")
router_app = typer.Typer(help="Read-only default-gateway intelligence.")
traffic_app = typer.Typer(help="Read-only network interface traffic statistics.")
monitor_app = typer.Typer(help="Session-scoped network interface and connectivity monitor.")
alerts_app = typer.Typer(help="Evidence-based, process-local network condition alerts.")
report_app = typer.Typer(help="Report generation.")


def _render_diagnostic_report(report: object) -> None:
    console.print(
        f"[bold]Diagnostic status:[/bold] {report.status}; "
        f"incomplete: {'yes' if report.incomplete else 'no'}"
    )
    for finding in report.findings:
        console.print(f"\n[bold cyan]{finding.symptom}[/bold cyan]")
        console.print(
            f"Confidence: [bold]{finding.confidence.value}[/bold]"
        )
        if finding.facts:
            facts_table = Table(title="Observed facts")
            facts_table.add_column("Fact")
            facts_table.add_column("Status")
            facts_table.add_column("Detail")
            facts_table.add_column("Source")
            for fact in finding.facts:
                facts_table.add_row(
                    fact.symptom,
                    fact.status.value,
                    fact.detail,
                    fact.source,
                )
            console.print(facts_table)
        if finding.possible_causes:
            console.print("[bold]Possible causes (not proven):[/bold]")
            for cause in finding.possible_causes:
                console.print(f"  • {cause}")
        if finding.recommendations:
            console.print("[bold]Recommendations:[/bold]")
            for recommendation in finding.recommendations:
                console.print(f"  • {recommendation}")
        if finding.additional_tests:
            console.print("[bold]Additional tests:[/bold]")
            for test in finding.additional_tests:
                console.print(f"  • {test}")


def _format_ms(value: float | None) -> str:
    return f"{value:.3f} ms" if value is not None else "Not measured"


def _format_percent(value: float | None) -> str:
    return f"{value:.2f}%" if value is not None else "Not measured"


def _traffic_rate(value: float | None) -> str:
    if value is None:
        return "Not measured"
    return f"{value:.2f} B/s ({value / 1000:.2f} KB/s)"


def _render_traffic_observation(
    observation: TrafficObservation,
    json_output: bool,
) -> None:
    snapshot = observation.snapshot
    if json_output:
        _emit_json(observation.as_dict())
        return

    rates = {sample.interface: sample for sample in observation.samples}
    table = Table(title="Network Interface Traffic")
    table.add_column("Interface")
    table.add_column("State")
    table.add_column("Observed counters and rates")
    for interface in snapshot.interfaces:
        counters = interface.counters
        rate = rates.get(interface.name)
        measurements = [
            f"Bytes sent / received: "
            f"{counters.bytes_sent if counters.bytes_sent is not None else 'Unavailable'} / "
            f"{counters.bytes_received if counters.bytes_received is not None else 'Unavailable'}",
            f"Packets sent / received: "
            f"{counters.packets_sent if counters.packets_sent is not None else 'Unavailable'} / "
            f"{counters.packets_received if counters.packets_received is not None else 'Unavailable'}",
            f"Errors sent / received: "
            f"{counters.errors_sent if counters.errors_sent is not None else 'Unavailable'} / "
            f"{counters.errors_received if counters.errors_received is not None else 'Unavailable'}",
            f"Drops sent / received: "
            f"{counters.drops_sent if counters.drops_sent is not None else 'Unavailable'} / "
            f"{counters.drops_received if counters.drops_received is not None else 'Unavailable'}",
        ]
        if rate:
            measurements.extend(
                (
                    f"Upload: {_traffic_rate(rate.upload_bytes_per_second)}",
                    f"Download: {_traffic_rate(rate.download_bytes_per_second)}",
                    f"Rate status: {rate.status}",
                )
            )
        table.add_row(
            interface.name,
            "UP" if interface.is_up is True else "DOWN" if interface.is_up is False else "Unknown",
            "\n".join(measurements),
        )
    console.print(table)
    if not snapshot.interfaces:
        console.print("No interface counters were reported.")
    console.print(
        f"[dim]Status: {snapshot.status}; observed: {snapshot.observed_at}; "
        f"elapsed: {snapshot.elapsed_seconds:.6f}s; source: {snapshot.source}[/dim]"
    )
    if snapshot.errors:
        warning("Partial or unavailable information: " + "; ".join(snapshot.errors))


def _render_traffic_summary(
    summary: TrafficSummary,
    json_output: bool,
    version: str,
) -> None:
    if json_output:
        _emit_json(summary.as_dict())
        return

    console.print(make_banner(version))
    table = Table(title="Traffic Session Summary")
    table.add_column("Metric")
    table.add_column("Observed value")
    rows = (
        ("Analysis status", summary.status),
        ("Interfaces currently reported", str(summary.interface_count)),
        ("Cumulative OS bytes sent", str(summary.total_bytes_sent) if summary.total_bytes_sent is not None else "Unavailable"),
        ("Cumulative OS bytes received", str(summary.total_bytes_received) if summary.total_bytes_received is not None else "Unavailable"),
        ("Bytes sent during measured intervals", str(summary.observed_bytes_sent) if summary.observed_bytes_sent is not None else "Not measured"),
        ("Bytes received during measured intervals", str(summary.observed_bytes_received) if summary.observed_bytes_received is not None else "Not measured"),
        ("Top cumulative upload interface", summary.top_upload_interface or "Unavailable"),
        ("Top cumulative download interface", summary.top_download_interface or "Unavailable"),
        ("Average observed upload", _traffic_rate(summary.average_upload_bytes_per_second)),
        ("Average observed download", _traffic_rate(summary.average_download_bytes_per_second)),
        ("Maximum observed upload", _traffic_rate(summary.maximum_upload_bytes_per_second)),
        ("Maximum observed download", _traffic_rate(summary.maximum_download_bytes_per_second)),
        ("Cumulative send / receive errors", f"{summary.total_errors_sent if summary.total_errors_sent is not None else 'Unavailable'} / {summary.total_errors_received if summary.total_errors_received is not None else 'Unavailable'}"),
        ("Cumulative send / receive drops", f"{summary.total_drops_sent if summary.total_drops_sent is not None else 'Unavailable'} / {summary.total_drops_received if summary.total_drops_received is not None else 'Unavailable'}"),
    )
    for label, value in rows:
        table.add_row(label, value)
    console.print(table)

    if summary.evolution:
        evolution = Table(title="Observed Traffic Evolution")
        evolution.add_column("Timestamp")
        evolution.add_column("Upload")
        evolution.add_column("Download")
        evolution.add_column("Interfaces measured")
        for point in summary.evolution[-20:]:
            evolution.add_row(
                point.observed_at,
                _traffic_rate(point.upload_bytes_per_second),
                _traffic_rate(point.download_bytes_per_second),
                str(point.interfaces_measured),
            )
        console.print(evolution)
    if summary.unavailable:
        warning("Unavailable or incomplete: " + "; ".join(summary.unavailable))


def _monitor_sample_payload(
    sample: MonitorSample,
    interface: str | None,
) -> dict[str, object]:
    payload = sample.as_dict()
    if interface is not None and payload["traffic"] is not None:
        traffic = payload["traffic"]
        traffic["snapshot"]["interfaces"] = [
            item
            for item in traffic["snapshot"]["interfaces"]
            if item["name"] == interface
        ]
        traffic["samples"] = [
            item for item in traffic["samples"]
            if item["interface"] == interface
        ]
    return payload


def _render_monitor_update(
    sample: MonitorSample,
    events: tuple[MonitorEvent, ...],
    interface: str | None,
) -> None:
    observation = sample.traffic
    title = f"Monitor sample — {sample.timestamp}"
    if observation is None:
        warning("Traffic collection unavailable: " + "; ".join(sample.errors))
    else:
        interfaces = {
            item.name: item for item in observation.snapshot.interfaces
        }
        rates = {
            item.interface: item for item in observation.samples
        }
        names = set(rates) | set(interfaces)
        if interface is not None:
            names &= {interface}
        table = Table(title=title)
        table.add_column("Interface")
        table.add_column("State")
        table.add_column("Upload")
        table.add_column("Download")
        table.add_column("Packets sent / received")
        table.add_column("Errors sent / received")
        table.add_column("Drops sent / received")
        for name in sorted(names):
            current = interfaces.get(name)
            rate = rates.get(name)
            counters = current.counters if current else (rate.counters if rate else None)
            table.add_row(
                name,
                (
                    "UP" if rate and rate.interface_up is True
                    else "DOWN" if rate and rate.interface_up is False
                    else "Unknown"
                ),
                _traffic_rate(rate.upload_bytes_per_second) if rate else "Not measured",
                _traffic_rate(rate.download_bytes_per_second) if rate else "Not measured",
                (
                    f"{counters.packets_sent if counters.packets_sent is not None else 'Unavailable'} / "
                    f"{counters.packets_received if counters.packets_received is not None else 'Unavailable'}"
                    if counters else "Unavailable"
                ),
                (
                    f"{counters.errors_sent if counters.errors_sent is not None else 'Unavailable'} / "
                    f"{counters.errors_received if counters.errors_received is not None else 'Unavailable'}"
                    if counters else "Unavailable"
                ),
                (
                    f"{counters.drops_sent if counters.drops_sent is not None else 'Unavailable'} / "
                    f"{counters.drops_received if counters.drops_received is not None else 'Unavailable'}"
                    if counters else "Unavailable"
                ),
            )
        console.print(table)
        if not names:
            console.print(
                f"No counters were reported for {interface}."
                if interface
                else "No interface counters were reported."
            )

    console.print(
        f"Connectivity: {sample.connectivity_status}; "
        f"sample: {sample.status}; collection: {sample.elapsed_seconds:.3f}s"
    )
    if sample.connectivity_checks:
        checks_table = Table(title="Connectivity Checks")
        checks_table.add_column("Check")
        checks_table.add_column("Status")
        checks_table.add_column("Target")
        checks_table.add_column("Detail")
        for check in sample.connectivity_checks:
            checks_table.add_row(
                check.kind,
                check.status,
                check.target or "Unavailable",
                check.detail,
            )
        console.print(checks_table)
    if sample.errors:
        warning("Collection details: " + "; ".join(sample.errors))
    for event in events:
        if interface is None or event.interface is None or event.interface == interface:
            console.print(
                f"[bold cyan]EVENT {event.category}[/bold cyan] "
                f"{event.description} "
                f"({' ; '.join(event.evidence)})"
            )


def _connection_filters(
    local_ip: str | None = None,
    remote_ip: str | None = None,
    local_port: int | None = None,
    remote_port: int | None = None,
    pid: int | None = None,
    process_name: str | None = None,
    protocol: str | None = None,
    state: str | None = None,
) -> ConnectionFilter:
    return ConnectionFilter(
        local_ip=local_ip,
        remote_ip=remote_ip,
        local_port=local_port,
        remote_port=remote_port,
        pid=pid,
        process_name=process_name,
        protocol=protocol,
        state=state,
    )


def _connection_endpoint(
    address: str | None,
    port: int | None,
    unavailable_status: str,
) -> str:
    if address is not None:
        formatted_address = f"[{address}]" if ":" in address else address
        return f"{formatted_address}:{port}" if port is not None else formatted_address
    labels = {
        "not_connected": "Unconnected",
        "not_applicable": "Not applicable",
        "unavailable": "Unavailable",
        "partial": "Partially available",
    }
    return labels.get(unavailable_status, "Unavailable")


def _connection_state(connection: ConnectionRecord) -> str:
    if connection.state is not None:
        return connection.state
    if connection.protocol == "UDP":
        return "N/A (UDP)"
    return "Unavailable"


def _render_connection_inventory(
    inventory: ConnectionInventory,
    json_output: bool,
) -> None:
    if json_output:
        console.print(
            json.dumps(inventory.as_dict(), ensure_ascii=False, indent=2),
            markup=False,
            soft_wrap=True,
        )
        return

    table = Table(title="Local Network Connections")
    table.add_column("Local")
    table.add_column("Remote")
    table.add_column("Protocol")
    table.add_column("State")
    table.add_column("PID")
    table.add_column("Process")
    table.add_column("Information status")
    for connection in inventory.connections:
        table.add_row(
            _connection_endpoint(
                connection.local_address,
                connection.local_port,
                connection.local_endpoint_status,
            ),
            _connection_endpoint(
                connection.remote_address,
                connection.remote_port,
                connection.remote_endpoint_status,
            ),
            connection.protocol,
            _connection_state(connection),
            str(connection.pid) if connection.pid is not None else "Unavailable",
            connection.process_name or "Unavailable",
            connection.process_info_status,
        )
    console.print(table)
    if inventory.status == "unavailable":
        console.print("Connection inventory unavailable; no result can be asserted.")
    elif inventory.total_matches:
        if inventory.connections:
            first = inventory.offset + 1
            last = min(
                inventory.offset + len(inventory.connections),
                inventory.total_matches,
            )
            console.print(
                f"Showing {first}-{last} of {inventory.total_matches} "
                f"matching connection(s)."
            )
        else:
            console.print(
                f"No records on this page; total matches: {inventory.total_matches}."
            )
    else:
        console.print("No matching connections were observed.")
    console.print(
        f"[dim]Status: {inventory.status}; elapsed: "
        f"{inventory.elapsed_seconds:.4f}s; source: {inventory.source}[/dim]"
    )
    if inventory.total_matches > len(inventory.connections):
        warning(
            f"Inventory page shows {len(inventory.connections)} of "
            f"{inventory.total_matches} observed connection records."
        )
    if inventory.errors:
        warning("Partial or unavailable information: " + "; ".join(inventory.errors))


def _render_connection_statistics(
    statistics: ConnectionStatistics,
    inventory: ConnectionInventory,
    json_output: bool,
) -> None:
    if json_output:
        payload = {
            "statistics": statistics.as_dict(),
            "total_matches": inventory.total_matches,
            "analysis_complete": inventory.total_matches
            == len(inventory.connections),
            "status": inventory.status,
            "errors": list(inventory.errors),
            "elapsed_seconds": inventory.elapsed_seconds,
            "source": inventory.source,
        }
        console.print(
            json.dumps(payload, ensure_ascii=False, indent=2),
            markup=False,
            soft_wrap=True,
        )
        return

    summary = Table(title="Connection Statistics")
    summary.add_column("Metric")
    summary.add_column("Value")
    summary.add_row("Total observed", str(statistics.total_connections))
    summary.add_row("TCP", str(statistics.protocol_counts.get("TCP", 0)))
    summary.add_row("UDP", str(statistics.protocol_counts.get("UDP", 0)))
    summary.add_row("Listening TCP sockets", str(len(statistics.listening_ports)))
    console.print(summary)

    states = Table(title="Connections by State")
    states.add_column("State")
    states.add_column("Count")
    for state, count in statistics.state_counts.items():
        states.add_row(state, str(count))
    console.print(states)

    processes = Table(title="Top Processes by Connection Count")
    processes.add_column("PID")
    processes.add_column("Process")
    processes.add_column("Connections")
    processes.add_column("Information status")
    for process in statistics.process_counts:
        processes.add_row(
            str(process.pid) if process.pid is not None else "Unavailable",
            process.process_name or "Unavailable",
            str(process.connection_count),
            process.process_info_status,
        )
    console.print(processes)

    listening = Table(title="Listening TCP Endpoints")
    listening.add_column("Local endpoint")
    listening.add_column("PID")
    listening.add_column("Process")
    listening.add_column("Information status")
    for connection in statistics.listening_ports:
        listening.add_row(
            _connection_endpoint(
                connection.local_address,
                connection.local_port,
                connection.local_endpoint_status,
            ),
            str(connection.pid) if connection.pid is not None else "Unavailable",
            connection.process_name or "Unavailable",
            connection.process_info_status,
        )
    console.print(listening)
    console.print(
        f"[dim]Status: {inventory.status}; elapsed: "
        f"{inventory.elapsed_seconds:.4f}s; source: {inventory.source}[/dim]"
    )
    if inventory.total_matches > len(inventory.connections):
        warning(
            f"Statistics cover {len(inventory.connections)} of "
            f"{inventory.total_matches} observed connection records."
        )
    if inventory.errors:
        warning("Partial or unavailable information: " + "; ".join(inventory.errors))


def _connection_error(message: str, json_output: bool) -> None:
    if json_output:
        console.print(
            json.dumps({"status": "error", "error": message}),
            markup=False,
            soft_wrap=True,
        )
    else:
        error(message)


def _emit_json(payload: object) -> None:
    console.print(
        json.dumps(payload, ensure_ascii=False, indent=2),
        markup=False,
        soft_wrap=True,
    )


def _router_manufacturer(profile: RouterProfile) -> str:
    if profile.manufacturer_status == "identified":
        return profile.manufacturer or "Unavailable"
    if profile.manufacturer_status == "unknown":
        return "Unknown (MAC observed)"
    return "Unavailable"


def _render_router_profile(
    profile: RouterProfile,
    json_output: bool,
    version: str,
) -> None:
    if json_output:
        _emit_json(profile.as_dict())
        return

    console.print(make_banner(version))
    table = Table(title="Router / Default Gateway Profile")
    table.add_column("Property")
    table.add_column("Observed value")
    rows = (
        ("Collection status", profile.status),
        ("Collection time", f"{profile.elapsed_seconds:.4f}s"),
        ("Selected gateway", profile.selected_gateway or "Unavailable"),
        ("IPv4 gateway", profile.ipv4_gateway or "Unavailable"),
        ("IPv6 gateway", profile.ipv6_gateway or "Unavailable"),
        ("MAC observed", profile.mac_address or "Unavailable"),
        ("MAC status", profile.mac_status),
        ("Manufacturer", _router_manufacturer(profile)),
        ("Manufacturer status", profile.manufacturer_status),
        ("Interface", profile.interface_name or "Unavailable"),
        ("Interface identifier", profile.interface_identifier or "Unavailable"),
        ("Interface status", profile.interface_status),
        (
            "Interface state",
            "UP" if profile.interface_up is True
            else "DOWN" if profile.interface_up is False
            else "Unavailable",
        ),
        ("Local interface address", profile.interface_address or "Unavailable"),
        ("Subnet mask", profile.subnet_mask or "Unavailable"),
        ("ICMP observation", profile.connectivity_status),
        ("Ping status", profile.ping_status),
        ("ICMP replies", f"{profile.received_count}/{profile.sent_count}"),
        ("Packet loss", _format_percent(profile.packet_loss_percent)),
        ("Latency min / avg / max", " / ".join(
            _format_ms(value)
            for value in (
                profile.minimum_latency_ms,
                profile.average_latency_ms,
                profile.maximum_latency_ms,
            )
        )),
        ("Jitter estimate", _format_ms(profile.jitter_ms)),
        ("Last observed", profile.last_observed_at),
        ("In-memory observations", str(profile.history_count)),
    )
    for label, value in rows:
        table.add_row(label, value)
    console.print(table)

    if profile.related_routes:
        routes = Table(title="Related Default Routes")
        for column in ("destination", "netmask", "gateway", "interface", "metric"):
            routes.add_column(column.title())
        for route in profile.related_routes:
            routes.add_row(*(str(route.get(column) or "Unavailable") for column in (
                "destination", "netmask", "gateway", "interface", "metric"
            )))
        console.print(routes)
    else:
        warning("No matching default route details were available.")

    evidence_table = Table(title="Evidence and Sources")
    evidence_table.add_column("Evidence")
    for item in profile.evidence:
        evidence_table.add_row(item)
    evidence_table.add_row("Sources: " + "; ".join(profile.sources))
    console.print(evidence_table)
    if profile.information_unknown:
        warning("Information unavailable: " + "; ".join(profile.information_unknown))


def _render_router_history(
    observations: tuple[RouterObservation, ...],
    json_output: bool,
    version: str,
) -> None:
    if json_output:
        _emit_json(
            {
                "status": "available" if observations else "empty",
                "storage": "in_memory",
                "observations": [item.as_dict() for item in observations],
                "count": len(observations),
            }
        )
        return

    console.print(make_banner(version))
    if not observations:
        warning(
            "No observations exist in this process's memory. "
            "Run profile/diagnose in a long-lived session; persistent history "
            "is not implemented yet."
        )
        return
    table = Table(title="Gateway Observation History (In Memory)")
    for column in (
        "Observed at",
        "Gateway",
        "MAC",
        "Manufacturer",
        "Interface",
        "ICMP",
        "Average latency",
    ):
        table.add_column(column)
    for item in observations:
        table.add_row(
            item.observed_at,
            item.gateway_address or "Unavailable",
            item.mac_address or "Unavailable",
            item.manufacturer or item.manufacturer_status,
            item.interface_name or "Unavailable",
            item.connectivity_status,
            _format_ms(item.average_latency_ms),
        )
    console.print(table)
    console.print("[dim]Storage: process-local memory; source: recorded observations[/dim]")


def _render_router_comparison(
    comparison: ObservationComparison,
    json_output: bool,
    version: str,
) -> None:
    if json_output:
        _emit_json(comparison.as_dict())
        return
    console.print(make_banner(version))
    console.print(
        f"[bold]Comparison status:[/bold] {comparison.status}\n"
        f"Previous: {comparison.previous_observed_at or 'Unavailable'}\n"
        f"Current: {comparison.current_observed_at or 'Unavailable'}"
    )
    table = Table(title="Observed Changes")
    table.add_column("Field")
    table.add_column("Previous")
    table.add_column("Current")
    table.add_column("Interpretation")
    for change in comparison.changes:
        table.add_row(
            change.field,
            change.previous_value,
            change.current_value,
            change.interpretation,
        )
    console.print(table)
    if comparison.unknown_fields:
        warning("Cannot compare unavailable fields: " + ", ".join(comparison.unknown_fields))
    console.print(f"[dim]{comparison.note}[/dim]")


def _full_stage(
    report: FullDiagnosticReport,
    name: str,
) -> FullDiagnosticStage | None:
    return next((stage for stage in report.stages if stage.name == name), None)


def _render_full_diagnostics(
    report: FullDiagnosticReport,
    json_output: bool,
    version: str,
) -> None:
    if json_output:
        _emit_json(report.as_dict())
        return

    console.print(make_banner(version))
    console.print(
        Panel(
            f"Overall status: [bold]{report.status}[/bold]\n"
            f"Elapsed: {report.elapsed_seconds:.3f}s\n"
            f"Diagnostic Engine: {report.summary.get('diagnostic_engine_status', 'not_run')}",
            title="Full Network Assessment",
            border_style="cyan",
        )
    )

    summary = Table(title="Network Summary")
    summary.add_column("Observation")
    summary.add_column("Value")
    for key, label in (
        ("interfaces_observed", "Interfaces observed"),
        ("ipv4_addresses_observed", "IPv4 addresses"),
        ("ipv6_addresses_observed", "IPv6 addresses"),
        ("gateway", "Default gateway"),
        ("gateway_probe_status", "Gateway probe"),
        ("dns_hostname", "DNS name tested"),
        ("dns_status", "DNS status"),
        ("dns_server", "DNS server"),
        ("router_mac", "Gateway MAC"),
        ("router_manufacturer", "Manufacturer (local OUI)"),
        ("connection_inventory_status", "Connection inventory"),
        ("connections_observed", "Connections observed"),
        ("tcp_connections_observed", "TCP sockets"),
        ("udp_sockets_observed", "UDP sockets"),
        ("listening_tcp_sockets_observed", "TCP listeners"),
        ("connections_without_pid", "Connections without PID"),
        ("connections_without_process_identity", "Connections without process identity"),
    ):
        value = report.summary.get(key)
        summary.add_row(label, str(value) if value is not None else "Unavailable")
    console.print(summary)

    system_stage = _full_stage(report, "system_intelligence")
    system_data = (
        system_stage.data if system_stage is not None else {}
    )
    network_value = system_data.get("network")
    network_info = (
        network_value if isinstance(network_value, SystemNetworkInfo) else None
    )
    machine_value = system_data.get("machine")
    machine_info = (
        machine_value if isinstance(machine_value, MachineInfo) else None
    )
    if machine_info is not None:
        machine_table = Table(title="System Information")
        machine_table.add_column("Property")
        machine_table.add_column("Value")
        for key, value in (
            ("Operating system", f"{machine_info.os_name} {machine_info.os_release}"),
            ("Architecture", machine_info.architecture),
            ("Hostname", machine_info.hostname),
            ("Administrator", str(machine_info.administrator)),
        ):
            machine_table.add_row(key, value)
        console.print(machine_table)

    if network_info is not None:
        interfaces = Table(title="Interfaces and Addresses")
        interfaces.add_column("Interface")
        interfaces.add_column("State")
        interfaces.add_column("IPv4 / IPv6")
        interfaces.add_column("MAC")
        interfaces.add_column("MTU")
        for interface in network_info.interfaces:
            addresses = "\n".join(
                f"{address.family}: {address.address}"
                + (f"/{address.netmask}" if address.netmask else "")
                for address in interface.addresses
            ) or "Unavailable"
            interfaces.add_row(
                interface.name,
                "UP" if interface.operational_up else "DOWN",
                addresses,
                interface.mac_address or "Unavailable",
                str(interface.mtu) if interface.mtu is not None else "Unavailable",
            )
        console.print(interfaces)

        if network_info.gateways or network_info.dns_servers:
            network_table = Table(title="Gateway and Name Server Configuration")
            network_table.add_column("Type")
            network_table.add_column("Address")
            for family, address in network_info.gateways.items():
                network_table.add_row(f"{family} gateway", address)
            for address in network_info.dns_servers:
                network_table.add_row("DNS server", address)
            console.print(network_table)
        if network_info.routes:
            route_table = Table(title="Configured Routes (first 50)")
            route_table.add_column("Destination")
            route_table.add_column("Mask")
            route_table.add_column("Gateway")
            route_table.add_column("Interface")
            route_table.add_column("Metric")
            for route in network_info.routes[:50]:
                route_table.add_row(
                    route.destination,
                    route.netmask or "Unavailable",
                    route.gateway,
                    route.interface,
                    str(route.metric) if route.metric is not None else "Unavailable",
                )
            console.print(route_table)
            if len(network_info.routes) > 50:
                warning(
                    f"Route table display limited to 50 of {len(network_info.routes)} "
                    "observed routes."
                )

    connectivity_stage = _full_stage(report, "connectivity")
    connectivity_data = (
        connectivity_stage.data if connectivity_stage is not None else {}
    )
    gateway_result = connectivity_data.get("gateway")
    dns_result = connectivity_data.get("dns")
    connectivity_table = Table(title="Connectivity Checks")
    connectivity_table.add_column("Check")
    connectivity_table.add_column("Status")
    connectivity_table.add_column("Observed detail")
    if isinstance(gateway_result, GatewayDiagnostic):
        ping = gateway_result.ping
        gateway_detail = (
            f"{ping.received_count}/{ping.sent_count} replies; "
            f"loss {_format_percent(ping.packet_loss_percent)}; "
            f"avg {_format_ms(ping.average_ms)}"
            if ping is not None
            else "No gateway probe was possible"
        )
        connectivity_table.add_row(
            f"Gateway {gateway_result.gateway or 'unavailable'}",
            gateway_result.status,
            gateway_detail,
        )
    else:
        connectivity_table.add_row("Gateway ICMP", "unavailable", "No result")
    if isinstance(dns_result, (DNSDiagnostic, DNSLookupResult)):
        status = (
            dns_result.dns_status
            if isinstance(dns_result, DNSDiagnostic)
            else dns_result.status
        )
        dns_server = dns_result.dns_server
        answers = ", ".join(dns_result.answers) or "No answers"
        connectivity_table.add_row(
            f"DNS {dns_result.hostname}",
            status,
            f"server {dns_server}; {answers}",
        )
    else:
        connectivity_table.add_row("DNS", "unavailable", "No result")
    console.print(connectivity_table)

    router_stage = _full_stage(report, "router_intelligence")
    router_data = router_stage.data if router_stage is not None else {}
    router_value = router_data.get("analysis")
    if isinstance(router_value, RouterAnalysis):
        profile = router_value.profile
        router_table = Table(title="Router Intelligence")
        router_table.add_column("Property")
        router_table.add_column("Observed value")
        router_table.add_row("Gateway", profile.selected_gateway or "Unavailable")
        router_table.add_row("Interface", profile.interface_name or "Unavailable")
        router_table.add_row("MAC", profile.mac_address or "Unavailable")
        router_table.add_row(
            "Manufacturer",
            profile.manufacturer or profile.manufacturer_status,
        )
        router_table.add_row("ICMP status", profile.connectivity_status)
        router_table.add_row("Average latency", _format_ms(profile.average_latency_ms))
        console.print(router_table)

    connection_stage = _full_stage(report, "connection_analyzer")
    connection_data = (
        connection_stage.data if connection_stage is not None else {}
    )
    connection_stats_value = connection_data.get("statistics")
    connection_stats = (
        connection_stats_value
        if isinstance(connection_stats_value, ConnectionStatistics)
        else None
    )
    if connection_stats is not None:
        states_table = Table(title="Connections by State")
        states_table.add_column("State")
        states_table.add_column("Count")
        for state, count in connection_stats.state_counts.items():
            states_table.add_row(state, str(count))
        console.print(states_table)

        process_table = Table(title="Top Processes by Connection Count")
        process_table.add_column("PID")
        process_table.add_column("Process")
        process_table.add_column("Connections")
        process_table.add_column("Process information")
        for item in connection_stats.process_counts[:10]:
            process_table.add_row(
                str(item.pid) if item.pid is not None else "Unavailable",
                item.process_name or "Unavailable",
                str(item.connection_count),
                item.process_info_status,
            )
        console.print(process_table)

    stages = Table(title="Collection Stages")
    stages.add_column("Stage")
    stages.add_column("Status")
    stages.add_column("Elapsed")
    stages.add_column("Source")
    for stage in report.stages:
        stages.add_row(
            stage.name.replace("_", " ").title(),
            stage.status,
            f"{stage.elapsed_seconds:.4f}s",
            stage.source,
        )
    console.print(stages)

    for stage in report.stages:
        if stage.errors:
            warning(f"{stage.name}: " + "; ".join(stage.errors))
        if stage.unavailable:
            warning(f"{stage.name} unavailable/inconclusive: " + "; ".join(stage.unavailable))

    if report.diagnostic_report is not None:
        _render_diagnostic_report(report.diagnostic_report)
    if report.limitations:
        limitations = Table(title="Analysis Limitations")
        limitations.add_column("Limitation")
        for item in report.limitations:
            limitations.add_row(item)
        console.print(limitations)


def register_commands(app: typer.Typer, engine: NetforgeEngine) -> None:
    @app.callback(invoke_without_command=True)
    def main(ctx: typer.Context) -> None:
        """Show NETFORGE information when no subcommand is supplied."""
        if ctx.invoked_subcommand is None:
            console.print(make_banner(engine.config.version))
            console.print(
                Panel(
                    "Use [bold cyan]netforge --help[/bold cyan] to list commands.",
                    title="NETFORGE Ready",
                    border_style="cyan",
                )
            )

    @app.command("interactive")
    def interactive(ctx: typer.Context) -> None:
        """Open the interactive Phase 1 menu."""
        from cli.menus import choose_action

        console.print(make_banner(engine.config.version))
        while True:
            choice = choose_action()
            if choice == "1":
                console.print(machine_table(engine.machine_info()))
            elif choice == "2":
                console.print(app.get_help(ctx))
            else:
                console.print("[bold cyan]NETFORGE closed[/bold cyan]")
                break

    @system_app.command("info")
    def system_info() -> None:
        """Display read-only operating system and machine information."""
        console.print(make_banner(engine.config.version))
        console.print(machine_table(engine.machine_info()))

    @system_app.command("interfaces")
    def system_interfaces() -> None:
        """Display real network interfaces, addresses, gateways, DNS and routes."""
        console.print(make_banner(engine.config.version))
        started = get_system_network_info()

        table = Table(title="Network Interfaces")
        table.add_column("Interface", style="cyan")
        table.add_column("State")
        table.add_column("MTU")
        table.add_column("Speed")
        table.add_column("MAC")
        table.add_column("Addresses")
        for interface in started.interfaces:
            addresses = "\n".join(
                f"{item.family}: {item.address}"
                + (f"/{item.netmask}" if item.netmask else "")
                for item in interface.addresses
            ) or "Unavailable"
            table.add_row(
                interface.name,
                "UP" if interface.operational_up else "DOWN",
                str(interface.mtu) if interface.mtu is not None else "Unavailable",
                f"{interface.speed_mbps} Mbps" if interface.speed_mbps is not None else "Unavailable",
                interface.mac_address or "Unavailable",
                addresses,
            )
        console.print(table)

        gateway_table = Table(title="Gateways")
        gateway_table.add_column("Family")
        gateway_table.add_column("Gateway")
        for family, gateway in started.gateways.items():
            gateway_table.add_row(str(family), gateway)
        console.print(gateway_table)

        dns_table = Table(title="DNS and DHCP")
        dns_table.add_column("Service")
        dns_table.add_column("Servers")
        dns_table.add_row(
            "DNS",
            "\n".join(started.dns_servers) if started.dns_servers else "Unavailable",
        )
        dns_table.add_row(
            "DHCP",
            "\n".join(started.dhcp_servers) if started.dhcp_servers else "Unavailable",
        )
        console.print(dns_table)

        route_table = Table(title="Network Routes")
        route_table.add_column("Destination")
        route_table.add_column("Netmask")
        route_table.add_column("Gateway")
        route_table.add_column("Interface")
        route_table.add_column("Metric")
        for route in started.routes:
            route_table.add_row(
                route.destination,
                route.netmask or "Unavailable",
                route.gateway,
                route.interface,
                str(route.metric) if route.metric is not None else "Unavailable",
            )
        console.print(route_table)
        if started.unavailable:
            warning("Unavailable: " + "; ".join(started.unavailable))
        console.print(f"[dim]Source: psutil / Windows system commands; elapsed: {started.elapsed_seconds:.4f}s[/dim]")

    @network_app.command("overview")
    def network_overview() -> None:
        """Display local IPv4 networks derived from real interface addresses."""
        console.print(make_banner(engine.config.version))
        networks = get_local_ipv4_networks()
        if not networks:
            warning("No usable private IPv4 interface network was found.")
            return
        table = Table(title="Local IPv4 Networks")
        table.add_column("Interface")
        table.add_column("CIDR")
        table.add_column("Addresses")
        table.add_column("Source")
        for network in networks:
            table.add_row("Detected interface", str(network), str(network.num_addresses), "psutil")
        console.print(table)

    @network_app.command("discover")
    def network_discover(
        cidr: str = typer.Option(None, "--cidr", help="Authorized local CIDR, for example 192.168.1.0/24."),
        timeout: float = typer.Option(0.5, "--timeout", help="ICMP probe timeout in seconds."),
        workers: int = typer.Option(32, "--workers", help="Maximum concurrent probes."),
    ) -> None:
        """Discover responding hosts in an authorized local IPv4 subnet."""
        console.print(make_banner(engine.config.version))
        if not cidr:
            networks = get_local_ipv4_networks()
            if not networks:
                warning("No local IPv4 network could be detected.")
                return
            cidr = str(networks[0])
        try:
            result = discover_network(cidr, timeout_seconds=timeout, max_workers=workers)
        except (ValueError, OSError) as exc:
            error(str(exc))
            return

        table = Table(title=f"Discovery Inventory: {result.cidr}")
        table.add_column("IP")
        table.add_column("MAC")
        table.add_column("Hostname")
        table.add_column("Manufacturer")
        table.add_column("Observed")
        table.add_column("Source")
        for device in result.devices:
            table.add_row(
                device.ip_address,
                device.mac_address or "Unknown",
                device.hostname or "Unknown",
                device.manufacturer or "Unknown",
                device.observation,
                device.source,
            )
        console.print(table)
        console.print(
            f"[bold]Observed:[/bold] {result.observed_count}  "
            f"[bold]Not observed:[/bold] {result.not_observed_count}"
        )
        console.print(
            f"[dim]Status: {'cancelled' if result.cancelled else 'completed'}; "
            f"elapsed: {result.elapsed_seconds:.4f}s; source: ARP + ICMP[/dim]"
        )
        if result.unavailable:
            warning("Unavailable: " + "; ".join(result.unavailable))

    @dns_app.command("analyze")
    def dns_analyze(hostname: str) -> None:
        """Analyze common DNS records for an authorized hostname."""
        console.print(make_banner(engine.config.version))
        table = Table(title=f"DNS Analysis: {hostname}")
        table.add_column("Type")
        table.add_column("Status")
        table.add_column("Answers")
        table.add_column("DNS Server")
        table.add_column("Latency")
        for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"):
            result = lookup_dns(hostname, record_type)
            answers = "\n".join(result.answers) if result.answers else "Unavailable"
            table.add_row(
                record_type,
                result.status,
                answers,
                result.dns_server,
                f"{result.elapsed_seconds:.4f}s",
            )
        console.print(table)
        console.print("[dim]Source: dnspython; observed time varies per record[/dim]")

    @dns_app.command("lookup")
    def dns_lookup(
        hostname: str,
        record_type: str,
        nameserver: str = typer.Option(None, "--server", help="DNS server IP for this lookup."),
        timeout: float = typer.Option(3.0, "--timeout", help="DNS response timeout."),
    ) -> None:
        """Look up one supported DNS record type."""
        console.print(make_banner(engine.config.version))
        try:
            result = lookup_dns(
                hostname,
                record_type.upper(),
                nameserver=nameserver,
                timeout=timeout,
            )
        except ValueError as exc:
            error(str(exc))
            return
        table = Table(title=f"DNS Lookup: {hostname} {record_type.upper()}")
        table.add_column("Status")
        table.add_column("Answers")
        table.add_column("DNS Server")
        table.add_column("Latency")
        table.add_column("Observed At")
        table.add_row(
            result.status,
            "\n".join(result.answers) if result.answers else "Unavailable",
            result.dns_server,
            f"{result.elapsed_seconds:.4f}s",
            result.observed_at,
        )
        console.print(table)
        if result.error:
            warning(result.error)
        console.print(f"[dim]Source: {result.source}[/dim]")

    @dns_app.command("compare")
    def dns_compare(
        hostname: str,
        record_type: str,
        servers: str = typer.Option(..., "--servers", help="Comma-separated DNS server IPs."),
    ) -> None:
        """Compare a DNS answer across multiple explicitly selected servers."""
        console.print(make_banner(engine.config.version))
        nameservers = tuple(item.strip() for item in servers.split(",") if item.strip())
        try:
            results = compare_dns_servers(hostname, record_type.upper(), nameservers)
        except (ValueError, dns.exception.DNSException) as exc:
            error(str(exc))
            return
        table = Table(title=f"DNS Comparison: {hostname} {record_type.upper()}")
        table.add_column("DNS Server")
        table.add_column("Status")
        table.add_column("Answers")
        table.add_column("Latency")
        for result in results:
            table.add_row(
                result.dns_server,
                result.status,
                "\n".join(result.answers) if result.answers else "Unavailable",
                f"{result.elapsed_seconds:.4f}s",
            )
        console.print(table)

    @ip_app.command("analyze")
    def ip_analyze(address: str) -> None:
        """Analyze an IPv4 or IPv6 address."""
        console.print(make_banner(engine.config.version))
        try:
            result = analyze_ip(address)
        except ValueError as exc:
            error(str(exc))
            return
        table = Table(title=f"IP Analysis: {address}")
        table.add_column("Property")
        table.add_column("Value")
        rows = [
            ("Version", str(result.version)),
            ("Compressed", result.compressed),
            ("Exploded", result.exploded),
            ("Reverse pointer", result.reverse_pointer),
            ("Private", str(result.private)),
            ("Global", str(result.global_address)),
            ("Loopback", str(result.loopback)),
            ("Link-local", str(result.link_local)),
            ("Multicast", str(result.multicast)),
            ("Reserved", str(result.reserved)),
            ("Unspecified", str(result.unspecified)),
            ("Classification", ", ".join(result.classification)),
        ]
        for name, value in rows:
            table.add_row(name, value)
        console.print(table)
        console.print(f"[dim]Source: {result.source}; status: completed[/dim]")

    @ip_app.command("subnet")
    def ip_subnet(cidr: str) -> None:
        """Calculate IPv4 or IPv6 subnet values."""
        console.print(make_banner(engine.config.version))
        try:
            result = analyze_subnet(cidr)
        except ValueError as exc:
            error(str(exc))
            return
        table = Table(title=f"Subnet Analysis: {result.cidr}")
        table.add_column("Property")
        table.add_column("Value")
        rows = [
            ("Version", str(result.version)),
            ("Network address", result.network_address),
            ("Broadcast address", result.broadcast_address or "Not applicable"),
            ("Netmask", result.netmask),
            ("Hostmask", result.hostmask),
            ("Prefix length", str(result.prefix_length)),
            ("Total addresses", str(result.total_addresses)),
            ("Usable addresses", str(result.usable_addresses)),
            ("First host", result.first_host or "Unavailable"),
            ("Last host", result.last_host or "Unavailable"),
            ("Private", str(result.is_private)),
        ]
        for name, value in rows:
            table.add_row(name, value)
        console.print(table)
        console.print(f"[dim]Source: {result.source}; status: completed[/dim]")

    @ip_app.command("compare")
    def ip_compare(first: str, second: str) -> None:
        """Compare two IPv4 or IPv6 networks."""
        console.print(make_banner(engine.config.version))
        try:
            result = compare_subnets(first, second)
        except ValueError as exc:
            error(str(exc))
            return
        table = Table(title="Subnet Comparison")
        table.add_column("Property")
        table.add_column("Value")
        table.add_row("First", result.first)
        table.add_row("Second", result.second)
        table.add_row("Overlap", str(result.overlap))
        table.add_row("First contained in second", str(result.contains_first_in_second))
        table.add_row("Second contained in first", str(result.contains_second_in_first))
        table.add_row("Adjacent", str(result.adjacent))
        console.print(table)
        console.print("[dim]Source: Python ipaddress; status: completed[/dim]")

    @ip_app.command("contains")
    def ip_contains(address: str, cidr: str) -> None:
        """Check whether an address belongs to a subnet."""
        console.print(make_banner(engine.config.version))
        try:
            result = ip_in_subnet(address, cidr)
        except ValueError as exc:
            error(str(exc))
            return
        console.print(
            f"[bold]{address}[/bold] "
            f"{'belongs to' if result else 'does not belong to'} "
            f"[bold]{cidr}[/bold]"
        )
        console.print("[dim]Source: Python ipaddress; status: completed[/dim]")

    @diagnostics_app.command("full")
    def diagnostics_full(
        dns_hostname: str = typer.Option(
            "example.com",
            "--dns-name",
            help="Hostname for the bounded DNS A-record check.",
        ),
        json_output: bool = typer.Option(
            False,
            "--json",
            help="Emit structured JSON without a Rich banner.",
        ),
    ) -> None:
        """Run the full staged network assessment and correlate its evidence."""
        try:
            if json_output:
                report = run_full_diagnostics(dns_hostname=dns_hostname)
            else:
                with console.status("Collecting network diagnostics..."):
                    report = run_full_diagnostics(dns_hostname=dns_hostname)
        except ValueError as exc:
            if json_output:
                _connection_error(str(exc), json_output=True)
            else:
                error(str(exc))
            raise typer.Exit(code=2) from exc
        _render_full_diagnostics(report, json_output, engine.config.version)

    @diagnostics_app.command("ping")
    def diagnostics_ping(
        target: str,
        count: int = typer.Option(4, "--count", "-c", min=1, max=1000),
        timeout_ms: int = typer.Option(1000, "--timeout-ms", min=100, max=10000),
        continuous: bool = typer.Option(
            False, "--continuous", help="Continue until Ctrl+C."
        ),
        ipv6: bool = typer.Option(False, "--ipv6", help="Force IPv6 for hostnames."),
    ) -> None:
        """Send controlled ICMP echo requests and summarize observed replies."""
        console.print(make_banner(engine.config.version))
        try:
            with console.status(f"Pinging {target}..."):
                result = ping_target(
                    target,
                    count=count,
                    timeout_ms=timeout_ms,
                    ipv6=True if ipv6 else None,
                    continuous=continuous,
                )
        except ValueError as exc:
            error(str(exc))
            raise typer.Exit(code=2) from exc

        table = Table(title=f"Ping: {result.target}")
        table.add_column("#")
        table.add_column("Status")
        table.add_column("Latency")
        for sample in result.samples:
            table.add_row(
                str(sample.sequence),
                sample.status,
                sample.latency_text or "Not measured",
            )
        console.print(table)
        summary = Table(title="Ping Summary")
        summary.add_column("Metric")
        summary.add_column("Value")
        summary.add_row("Status", result.status)
        summary.add_row("Sent", str(result.sent_count))
        summary.add_row("Replies", str(result.received_count))
        summary.add_row(
            "Loss",
            f"{result.packet_loss_percent:.2f}%"
            if result.packet_loss_percent is not None
            else "Not measured",
        )
        summary.add_row("Minimum", _format_ms(result.minimum_ms))
        summary.add_row("Maximum", _format_ms(result.maximum_ms))
        summary.add_row("Average", _format_ms(result.average_ms))
        summary.add_row("Jitter estimate", _format_ms(result.jitter_ms))
        summary.add_row("Elapsed", f"{result.elapsed_seconds:.3f}s")
        console.print(summary)
        console.print(f"[dim]Source: {result.source}[/dim]")
        if result.status == "no_response":
            warning(
                "No ICMP reply was observed; filtering, loss or target behavior "
                "may explain this result."
            )

    @diagnostics_app.command("trace")
    def diagnostics_trace(
        target: str,
        max_hops: int = typer.Option(20, "--max-hops", min=1, max=30),
        timeout_ms: int = typer.Option(1000, "--timeout-ms", min=100, max=5000),
        ipv6: bool = typer.Option(False, "--ipv6", help="Use IPv6 traceroute."),
    ) -> None:
        """Trace the route to a host with bounded hop and timeout limits."""
        console.print(make_banner(engine.config.version))
        try:
            with console.status(f"Tracing route to {target}..."):
                result = trace_route(
                    target,
                    max_hops=max_hops,
                    timeout_ms=timeout_ms,
                    ipv6=ipv6,
                )
        except ValueError as exc:
            error(str(exc))
            raise typer.Exit(code=2) from exc

        table = Table(title=f"Route Trace: {result.target}")
        table.add_column("Hop")
        table.add_column("Address")
        table.add_column("Probe latencies")
        table.add_column("Observation")
        for hop in result.hops:
            table.add_row(
                str(hop.number),
                hop.address or "No address observed",
                " / ".join(hop.latency_display) or "No timing samples",
                "Responded" if hop.responded else "No response observed",
            )
        console.print(table)
        console.print(
            f"[bold]Status:[/bold] {result.status}; "
            f"destination reached: {result.destination_reached}; "
            f"elapsed: {result.elapsed_seconds:.3f}s"
        )
        if result.no_response_hops:
            warning(
                "No response observed at hop(s): "
                + ", ".join(map(str, result.no_response_hops))
            )
        if result.apparent_interruption:
            warning(
                "A later hop responded after one or more missing hops; "
                "this is an apparent gap, not proof of a route failure."
            )
        if result.error:
            warning(result.error)
        console.print(f"[dim]Source: {result.source}[/dim]")

    @diagnostics_app.command("gateway")
    def diagnostics_gateway(
        count: int = typer.Option(3, "--count", "-c", min=1, max=20),
        timeout_ms: int = typer.Option(1000, "--timeout-ms", min=100, max=10000),
    ) -> None:
        """Test the configured IPv4 gateway and report observed evidence."""
        console.print(make_banner(engine.config.version))
        result = diagnose_gateway(count=count, timeout_ms=timeout_ms)
        console.print(f"[bold]Gateway:[/bold] {result.gateway or 'Unavailable'}")
        console.print(f"[bold]Status:[/bold] {result.status}")
        if result.ping:
            console.print(
                f"ICMP replies: {result.ping.received_count}/{result.ping.sent_count}; "
                f"loss: {_format_percent(result.ping.packet_loss_percent)}; "
                f"average: {_format_ms(result.ping.average_ms)}"
            )
        if result.unavailable:
            warning("Unavailable or inconclusive: " + "; ".join(result.unavailable))
        _render_diagnostic_report(result.report)
        console.print(f"[dim]Source: {result.source}[/dim]")

    @diagnostics_app.command("dns")
    def diagnostics_dns(
        hostname: str = typer.Argument("example.com"),
        timeout: float = typer.Option(3.0, "--timeout", min=0.1, max=15.0),
    ) -> None:
        """Test DNS resolution and correlate the result with local observations."""
        console.print(make_banner(engine.config.version))
        result = diagnose_dns(hostname=hostname, timeout=timeout)
        console.print(
            f"[bold]DNS status:[/bold] {result.dns_status}; "
            f"server: {result.dns_server}; latency: {result.elapsed_seconds:.4f}s"
        )
        if result.answers:
            console.print("[bold]Answers:[/bold] " + ", ".join(result.answers))
        if result.error:
            warning(result.error)
        _render_diagnostic_report(result.report)
        console.print(f"[dim]Source: {result.source}[/dim]")

    @diagnostics_app.command("connectivity")
    def connectivity(target: str) -> None:
        """Run a bounded reachability probe to a destination."""
        console.print(make_banner(engine.config.version))
        try:
            result = ping_target(target, count=3, timeout_ms=1000)
        except ValueError as exc:
            error(str(exc))
            raise typer.Exit(code=2) from exc
        console.print(
            f"ICMP status: [bold]{result.status}[/bold]; "
            f"observed replies: {result.received_count}/{result.sent_count}; "
            f"loss: {_format_percent(result.packet_loss_percent)}; "
            f"average latency: {_format_ms(result.average_ms)}"
        )
        if result.status != "success":
            warning(
                "This probe alone cannot establish the cause or prove the "
                "destination is unavailable."
            )
        console.print(f"[dim]Source: {result.source}[/dim]")

    @connections_app.command("list")
    def connections_list(
        local_ip: str = typer.Option(None, "--local-ip"),
        remote_ip: str = typer.Option(None, "--remote-ip"),
        local_port: int = typer.Option(None, "--local-port"),
        remote_port: int = typer.Option(None, "--remote-port"),
        pid: int = typer.Option(None, "--pid"),
        process_name: str = typer.Option(None, "--process"),
        protocol: str = typer.Option(None, "--protocol", help="TCP or UDP."),
        state: str = typer.Option(None, "--state", help="TCP state, e.g. ESTABLISHED."),
        limit: int = typer.Option(100, "--limit", min=1, max=10000),
        offset: int = typer.Option(0, "--offset", min=0),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """List local TCP connections and UDP sockets with optional filters."""
        try:
            filters = _connection_filters(
                local_ip=local_ip,
                remote_ip=remote_ip,
                local_port=local_port,
                remote_port=remote_port,
                pid=pid,
                process_name=process_name,
                protocol=protocol,
                state=state,
            )
            inventory = collect_connections(
                filters=filters,
                limit=limit,
                offset=offset,
            )
        except ValueError as exc:
            _connection_error(str(exc), json_output)
            raise typer.Exit(code=2) from exc
        if not json_output:
            console.print(make_banner(engine.config.version))
        _render_connection_inventory(inventory, json_output)

    @connections_app.command("listening")
    def connections_listening(
        local_ip: str = typer.Option(None, "--local-ip"),
        local_port: int = typer.Option(None, "--local-port"),
        pid: int = typer.Option(None, "--pid"),
        process_name: str = typer.Option(None, "--process"),
        limit: int = typer.Option(100, "--limit", min=1, max=10000),
        offset: int = typer.Option(0, "--offset", min=0),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """List TCP sockets observed in the LISTEN state."""
        try:
            filters = _connection_filters(
                local_ip=local_ip,
                local_port=local_port,
                pid=pid,
                process_name=process_name,
                protocol="TCP",
                state="LISTEN",
            )
            inventory = collect_connections(
                filters=filters,
                limit=limit,
                offset=offset,
            )
        except ValueError as exc:
            _connection_error(str(exc), json_output)
            raise typer.Exit(code=2) from exc
        if not json_output:
            console.print(make_banner(engine.config.version))
        _render_connection_inventory(inventory, json_output)

    @connections_app.command("process")
    def connections_process(
        pid: int = typer.Option(None, "--pid", min=0),
        process_name: str = typer.Option(None, "--name"),
        protocol: str = typer.Option(None, "--protocol", help="TCP or UDP."),
        state: str = typer.Option(None, "--state"),
        limit: int = typer.Option(100, "--limit", min=1, max=10000),
        offset: int = typer.Option(0, "--offset", min=0),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Show per-process connection counts or connections for a PID/name."""
        has_process_filters = any(
            value is not None
            for value in (pid, process_name, protocol, state)
        )
        try:
            filters = _connection_filters(
                pid=pid,
                process_name=process_name,
                protocol=protocol,
                state=state,
            )
            inventory = collect_connections(
                filters=filters if has_process_filters else None,
                limit=10000 if not has_process_filters else limit,
                offset=0 if not has_process_filters else offset,
            )
        except ValueError as exc:
            _connection_error(str(exc), json_output)
            raise typer.Exit(code=2) from exc

        if not has_process_filters:
            statistics = connection_statistics(
                inventory.connections,
                top_processes=10000,
            )
            process_page = statistics.process_counts[offset : offset + limit]
            if json_output:
                console.print(
                    json.dumps(
                        {
                            "processes": [item.as_dict() for item in process_page],
                            "total_processes": len(statistics.process_counts),
                            "limit": limit,
                            "offset": offset,
                            "total_matches": inventory.total_matches,
                            "analysis_complete": inventory.total_matches
                            == len(inventory.connections),
                            "status": inventory.status,
                            "errors": list(inventory.errors),
                            "elapsed_seconds": inventory.elapsed_seconds,
                            "source": inventory.source,
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    markup=False,
                )
            else:
                console.print(make_banner(engine.config.version))
                process_table = Table(title="Connections by Process")
                process_table.add_column("PID")
                process_table.add_column("Process")
                process_table.add_column("Connections")
                process_table.add_column("Information status")
                for item in process_page:
                    process_table.add_row(
                        str(item.pid) if item.pid is not None else "Unavailable",
                        item.process_name or "Unavailable",
                        str(item.connection_count),
                        item.process_info_status,
                    )
                console.print(process_table)
                if process_page:
                    first = offset + 1
                    last = min(offset + len(process_page), len(statistics.process_counts))
                    console.print(
                        f"Showing process groups {first}-{last} of "
                        f"{len(statistics.process_counts)}."
                    )
                else:
                    console.print("No process groups in this page.")
                console.print(
                    f"[dim]Status: {inventory.status}; elapsed: "
                    f"{inventory.elapsed_seconds:.4f}s; source: {inventory.source}[/dim]"
                )
                if inventory.errors:
                    warning(
                        "Partial or unavailable information: "
                        + "; ".join(inventory.errors)
                    )
            return

        if not json_output:
            console.print(make_banner(engine.config.version))
        _render_connection_inventory(inventory, json_output)

    @connections_app.command("stats")
    def connections_stats(
        top: int = typer.Option(10, "--top", min=1, max=1000),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Summarize local connections by protocol, state and process."""
        inventory = collect_connections(limit=10000, offset=0)
        statistics = connection_statistics(
            inventory.connections,
            top_processes=top,
        )
        if not json_output:
            console.print(make_banner(engine.config.version))
        _render_connection_statistics(statistics, inventory, json_output)

    @traffic_app.command("interfaces")
    def traffic_interfaces(
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """List real per-interface traffic counters reported by the OS."""
        try:
            snapshot = collect_traffic_snapshot()
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            _connection_error(f"Traffic counter collection failed: {exc}", json_output)
            raise typer.Exit(code=2) from exc
        if not json_output:
            console.print(make_banner(engine.config.version))
        _render_traffic_observation(
            TrafficObservation(snapshot=snapshot, samples=()),
            json_output,
        )

    @traffic_app.command("stats")
    def traffic_stats(
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Show current cumulative counters and rates since the prior sample."""
        try:
            observation = DEFAULT_TRAFFIC_SERVICE.sample()
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            _connection_error(f"Traffic statistics collection failed: {exc}", json_output)
            raise typer.Exit(code=2) from exc
        if not json_output:
            console.print(make_banner(engine.config.version))
        _render_traffic_observation(observation, json_output)

    @traffic_app.command("speed")
    def traffic_speed(
        interval: float = typer.Option(
            1.0,
            "--interval",
            min=0.1,
            max=60.0,
            help="Seconds between samples.",
        ),
        count: int = typer.Option(
            5,
            "--count",
            min=1,
            max=100,
            help="Number of samples; total monitoring is capped at five minutes.",
        ),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Monitor OS traffic counters for a bounded interval; Ctrl+C stops safely."""
        if not json_output:
            console.print(make_banner(engine.config.version))

        def display_observation(observation: TrafficObservation) -> None:
            if not observation.samples:
                console.print(
                    f"{observation.snapshot.observed_at}: no interface counters "
                    "were reported.",
                    markup=False,
                )
                return
            table = Table(title=f"Traffic Rates — {observation.snapshot.observed_at}")
            table.add_column("Interface")
            table.add_column("Upload")
            table.add_column("Download")
            table.add_column("Sample status")
            for sample in observation.samples:
                table.add_row(
                    sample.interface,
                    (
                        f"{sample.upload_bytes_per_second / 1000:.2f} KB/s"
                        if sample.upload_bytes_per_second is not None
                        else "Not measured"
                    ),
                    (
                        f"{sample.download_bytes_per_second / 1000:.2f} KB/s"
                        if sample.download_bytes_per_second is not None
                        else "Not measured"
                    ),
                    sample.status,
                )
            console.print(table)

        try:
            result = monitor_traffic(
                DEFAULT_TRAFFIC_SERVICE,
                sample_count=count,
                interval_seconds=interval,
                on_observation=None if json_output else display_observation,
            )
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            _connection_error(f"Traffic speed monitoring failed: {exc}", json_output)
            raise typer.Exit(code=2) from exc

        if json_output:
            _emit_json(
                {
                    "monitor": result.as_dict(),
                    "summary": DEFAULT_TRAFFIC_SERVICE.summary().as_dict(),
                }
            )
        else:
            console.print(
                f"Monitoring {result.status}; "
                f"{len(result.observations)} sample(s) in "
                f"{result.elapsed_seconds:.3f}s."
            )
            summary = DEFAULT_TRAFFIC_SERVICE.summary()
            if summary.unavailable:
                warning("Unavailable or incomplete: " + "; ".join(summary.unavailable))
        if result.status == "cancelled":
            raise typer.Exit(code=130)

    @traffic_app.command("history")
    def traffic_history(
        limit: int = typer.Option(100, "--limit", min=1, max=10000),
        interface: str | None = typer.Option(None, "--interface"),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Show recent in-memory samples, optionally for one interface."""
        samples = DEFAULT_TRAFFIC_SERVICE.history(
            limit=limit,
            interface=interface,
        )
        payload = {
            "status": "complete" if samples else "empty",
            "count": len(samples),
            "limit": limit,
            "interface": interface,
            "samples": [sample.as_dict() for sample in samples],
            "source": "NETFORGE bounded in-memory history",
        }
        if json_output:
            _emit_json(payload)
            return

        console.print(make_banner(engine.config.version))
        table = Table(title="Recent Traffic Samples")
        table.add_column("Timestamp")
        table.add_column("Interface")
        table.add_column("Observed data")
        for sample in samples:
            counters = sample.counters
            table.add_row(
                sample.observed_at,
                sample.interface,
                (
                    f"Bytes sent / received: "
                    f"{counters.bytes_sent if counters and counters.bytes_sent is not None else 'Unavailable'} / "
                    f"{counters.bytes_received if counters and counters.bytes_received is not None else 'Unavailable'}\n"
                    f"Upload: {_traffic_rate(sample.upload_bytes_per_second)}\n"
                    f"Download: {_traffic_rate(sample.download_bytes_per_second)}\n"
                    f"Status: {sample.status}"
                ),
            )
        console.print(table)
        if not samples:
            console.print("No traffic samples are stored in this process.")

    @traffic_app.command("summary")
    def traffic_summary(
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Summarize current counters and rates observed during this process."""
        try:
            DEFAULT_TRAFFIC_SERVICE.sample()
            summary = DEFAULT_TRAFFIC_SERVICE.summary()
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            _connection_error(f"Traffic summary collection failed: {exc}", json_output)
            raise typer.Exit(code=2) from exc
        _render_traffic_summary(summary, json_output, engine.config.version)

    @monitor_app.command("start")
    def monitor_start(
        interval: float = typer.Option(
            1.0,
            "--interval",
            min=0.1,
            max=60.0,
            help="Seconds between interface samples.",
        ),
        duration: float | None = typer.Option(
            None,
            "--duration",
            min=0.1,
            max=86400.0,
            help="Stop after this many seconds; omit to run until Ctrl+C.",
        ),
        interface: str | None = typer.Option(
            None,
            "--interface",
            help="Restrict displayed events and interface rows to this exact name.",
        ),
        connectivity: bool = typer.Option(
            False,
            "--connectivity",
            help="Also run bounded gateway ICMP and DNS checks at a low cadence.",
        ),
        connectivity_interval: float = typer.Option(
            30.0,
            "--connectivity-interval",
            min=5.0,
            max=3600.0,
            help="Minimum seconds between optional connectivity checks.",
        ),
        dns_name: str = typer.Option(
            "example.com",
            "--dns-name",
            help="Hostname for optional DNS connectivity checks.",
        ),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Start a foreground monitor; without duration, run until Ctrl+C."""
        alert_processing: list[dict[str, object]] = []

        if not json_output:
            console.print(make_banner(engine.config.version))
            console.print(
                "[dim]Foreground, process-local session. Press Ctrl+C to stop; "
                "no background service is created.[/dim]"
            )

        def process_update(sample: MonitorSample, events: tuple[MonitorEvent, ...]) -> None:
            alert_result = DEFAULT_ALERT_SERVICE.process_monitor_update(
                sample,
                events,
                expected_interval_seconds=interval,
                interface=interface,
            )
            alert_processing.append(alert_result.as_dict())
            if json_output:
                return
            _render_monitor_update(sample, events, interface)
            for alert in alert_result.new_alerts:
                console.print(
                    f"[bold yellow]Alert:[/bold yellow] {alert.title} "
                    f"({alert.severity}) — {alert.description}"
                )
            if alert_result.errors:
                warning("Alert processing issue: " + "; ".join(alert_result.errors))

        try:
            result = DEFAULT_NETWORK_MONITOR.start(
                interval_seconds=interval,
                duration_seconds=duration,
                interface=interface,
                connectivity_enabled=connectivity,
                connectivity_interval_seconds=connectivity_interval,
                connectivity_hostname=dns_name,
                on_update=process_update,
            )
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            _connection_error(f"Network Monitor could not start: {exc}", json_output)
            raise typer.Exit(code=2) from exc

        final_alert_result = DEFAULT_ALERT_SERVICE.process_monitor_result(result)
        alert_processing.append(final_alert_result.as_dict())
        if not json_output:
            for alert in final_alert_result.new_alerts:
                console.print(
                    f"[bold yellow]Alert:[/bold yellow] {alert.title} "
                    f"({alert.severity}) — {alert.description}"
                )
            if final_alert_result.errors:
                warning(
                    "Alert processing issue: "
                    + "; ".join(final_alert_result.errors)
                )

        samples, events = DEFAULT_NETWORK_MONITOR.history(
            sample_limit=1000,
            event_limit=2000,
        )
        selected_samples = tuple(
            sample
            for sample in samples
            if interface is None
            or (
                sample.traffic is not None
                and any(
                    item.name == interface
                    for item in sample.traffic.snapshot.interfaces
                )
            )
        )
        selected_events = tuple(
            event
            for event in events
            if interface is None or event.interface in (None, interface)
        )
        if json_output:
            _emit_json(
                {
                    "result": result.as_dict(),
                    "samples": [
                        _monitor_sample_payload(sample, interface)
                        for sample in selected_samples
                    ],
                    "events": [event.as_dict() for event in selected_events],
                    "alert_processing": alert_processing,
                    "history_truncated_to": 1000,
                }
            )
        else:
            console.print(
                f"Monitor {result.status}: {result.sample_count} sample(s), "
                f"{result.event_count} event(s), {result.elapsed_seconds:.3f}s."
            )
            if result.errors:
                warning("Monitor collection issues: " + "; ".join(result.errors))
        if result.status == "cancelled":
            raise typer.Exit(code=130)

    @alerts_app.command("list")
    def alerts_list(
        limit: int = typer.Option(100, "--limit", min=1, max=10000),
        category: str | None = typer.Option(None, "--category"),
        severity: str | None = typer.Option(None, "--severity"),
        status: str | None = typer.Option(None, "--status"),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """List alerts held in the current process's bounded history."""
        try:
            alerts = DEFAULT_ALERT_MANAGER.list_alerts(
                limit=limit,
                category=category,
                severity=severity,
                status=status,
            )
        except ValueError as exc:
            _connection_error(str(exc), json_output)
            raise typer.Exit(code=2) from exc
        payload = {
            "status": "complete" if alerts else "empty",
            "count": len(alerts),
            "alerts": [item.as_dict() for item in alerts],
            "source": "NETFORGE process-local alert history",
        }
        if json_output:
            _emit_json(payload)
            return
        console.print(make_banner(engine.config.version))
        table = Table(title="Recent Alerts (Current Process)")
        table.add_column("Timestamp")
        table.add_column("Severity")
        table.add_column("Category")
        table.add_column("Status")
        table.add_column("Occurrences")
        table.add_column("Title")
        for alert in alerts:
            table.add_row(
                alert.timestamp,
                alert.severity,
                alert.category,
                alert.status,
                str(alert.occurrence_count),
                alert.title,
            )
        console.print(table)
        if not alerts:
            console.print("No alerts are available in this process.")

    @alerts_app.command("summary")
    def alerts_summary(
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Summarize current-process alert history."""
        summary = DEFAULT_ALERT_MANAGER.summary()
        if json_output:
            _emit_json(summary.as_dict())
            return
        console.print(make_banner(engine.config.version))
        table = Table(title="Alert Summary (Current Process)")
        table.add_column("Measure")
        table.add_column("Count")
        for label, value in (
            ("Total retained", summary.total),
            ("Active", summary.active),
            ("Acknowledged", summary.acknowledged),
            ("Resolved", summary.resolved),
        ):
            table.add_row(label, str(value))
        console.print(table)
        console.print(f"[dim]Source: {summary.source}[/dim]")

    @alerts_app.command("show")
    def alerts_show(
        alert_id: str,
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Show the evidence and current state for one retained alert."""
        try:
            alert = DEFAULT_ALERT_MANAGER.get_alert(alert_id)
        except KeyError as exc:
            _connection_error(str(exc), json_output)
            raise typer.Exit(code=2) from exc
        if json_output:
            _emit_json(alert.as_dict())
            return
        console.print(make_banner(engine.config.version))
        table = Table(title=alert.title)
        table.add_column("Property")
        table.add_column("Value")
        for label, value in (
            ("ID", alert.alert_id),
            ("Timestamp", alert.timestamp),
            ("Category / severity", f"{alert.category} / {alert.severity}"),
            ("Rule", alert.rule_id),
            ("Status", alert.status),
            ("Occurrences", str(alert.occurrence_count)),
            ("Description", alert.description),
        ):
            table.add_row(label, value)
        console.print(table)
        evidence = Table(title="Observed Evidence")
        evidence.add_column("Evidence")
        for item in alert.evidence:
            evidence.add_row(item)
        console.print(evidence)

    @alerts_app.command("acknowledge")
    def alerts_acknowledge(
        alert_id: str,
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Acknowledge an alert without resolving its underlying condition."""
        try:
            alert = DEFAULT_ALERT_MANAGER.acknowledge(alert_id)
        except (KeyError, ValueError) as exc:
            _connection_error(str(exc), json_output)
            raise typer.Exit(code=2) from exc
        if json_output:
            _emit_json(alert.as_dict())
            return
        console.print(
            f"Alert {alert.alert_id} acknowledged. The condition remains "
            f"{'active' if alert.status == 'acknowledged' else alert.status}."
        )

    @alerts_app.command("rules")
    def alerts_rules(
        rule_id: str | None = typer.Argument(None),
        enable: bool = typer.Option(False, "--enable", help="Enable the selected rule."),
        disable: bool = typer.Option(False, "--disable", help="Disable the selected rule."),
        threshold: float | None = typer.Option(None, "--threshold", min=0.000001),
        consecutive: int | None = typer.Option(
            None,
            "--consecutive",
            min=1,
            max=100,
            help="Required consecutive observations.",
        ),
        cooldown: float | None = typer.Option(
            None,
            "--cooldown",
            min=0,
            max=86400,
            help="Cooldown in seconds.",
        ),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """List rules or update one rule's persistent preferences."""
        if enable and disable:
            _connection_error("--enable and --disable cannot be used together.", json_output)
            raise typer.Exit(code=2)
        has_updates = (
            enable
            or disable
            or threshold is not None
            or consecutive is not None
            or cooldown is not None
        )
        try:
            if has_updates and rule_id is None:
                raise ValueError("Select a rule ID before changing rule settings.")
            if rule_id is None:
                rules = DEFAULT_ALERT_MANAGER.list_rules()
            elif has_updates:
                updated = DEFAULT_ALERT_MANAGER.set_rule(
                    rule_id,
                    enabled=True if enable else False if disable else None,
                    threshold=threshold,
                    consecutive_occurrences=consecutive,
                    cooldown_seconds=cooldown,
                )
                rules = (updated,)
            else:
                rules = (DEFAULT_ALERT_MANAGER.get_rule(rule_id),)
        except (KeyError, ValueError, OSError, ConfigurationError) as exc:
            _connection_error(str(exc), json_output)
            raise typer.Exit(code=2) from exc
        if json_output:
            _emit_json(
                {
                    "rules": [item.as_dict() for item in rules],
                    "source": "NETFORGE persistent local configuration",
                }
            )
            return
        console.print(make_banner(engine.config.version))
        table = Table(title="Alert Rules")
        table.add_column("Rule ID")
        table.add_column("Enabled")
        table.add_column("Category")
        table.add_column("Severity")
        table.add_column("Threshold")
        table.add_column("Consecutive")
        table.add_column("Cooldown")
        for rule in rules:
            table.add_row(
                rule.rule_id,
                "Yes" if rule.enabled else "No",
                rule.category,
                rule.severity,
                str(rule.threshold) if rule.threshold is not None else "N/A",
                str(rule.consecutive_occurrences),
                f"{rule.cooldown_seconds:g}s",
            )
        console.print(table)

    @alerts_app.command("history")
    def alerts_history(
        limit: int = typer.Option(100, "--limit", min=1, max=10000),
        category: str | None = typer.Option(None, "--category"),
        severity: str | None = typer.Option(None, "--severity"),
        status: str | None = typer.Option(None, "--status"),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Show bounded current-process alert history, including resolved alerts."""
        try:
            alerts = DEFAULT_ALERT_MANAGER.list_alerts(
                limit=limit,
                category=category,
                severity=severity,
                status=status,
            )
        except ValueError as exc:
            _connection_error(str(exc), json_output)
            raise typer.Exit(code=2) from exc
        payload = {
            "status": "complete" if alerts else "empty",
            "count": len(alerts),
            "alerts": [item.as_dict() for item in alerts],
            "source": "NETFORGE process-local bounded alert history",
        }
        if json_output:
            _emit_json(payload)
            return
        console.print(make_banner(engine.config.version))
        for alert in alerts:
            console.print(
                f"{alert.timestamp} [{alert.severity}] {alert.status} "
                f"x{alert.occurrence_count} {alert.title} — {alert.description}"
            )
        if not alerts:
            console.print("Alert history is empty in this process.")

    @monitor_app.command("status")
    def monitor_status(
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Show Network Monitor state in this process only."""
        status = DEFAULT_NETWORK_MONITOR.status()
        if json_output:
            _emit_json(status.as_dict())
            return
        console.print(make_banner(engine.config.version))
        table = Table(title="Network Monitor Status (Current Process)")
        table.add_column("Property")
        table.add_column("Value")
        for label, value in (
            ("Running", "Yes" if status.running else "No"),
            ("Session", status.session_id or "None"),
            ("Status", status.status),
            ("Started", status.started_at or "Not started"),
            ("Ended", status.ended_at or "Not ended"),
            ("Sample interval", f"{status.interval_seconds}s" if status.interval_seconds is not None else "Unavailable"),
            ("Duration limit", f"{status.duration_seconds}s" if status.duration_seconds is not None else "Continuous / not configured"),
            ("Connectivity checks", "Enabled" if status.connectivity_enabled else "Not run"),
            ("Samples / events", f"{status.sample_count} / {status.event_count}"),
            ("Latest sample", status.latest_sample_at or "Unavailable"),
        ):
            table.add_row(label, value)
        console.print(table)
        console.print(
            "[dim]State is process-local. A standalone `monitor status` invocation "
            "does not attach to another CLI process.[/dim]"
        )
        if status.errors:
            warning("Monitor issues: " + "; ".join(status.errors))

    @monitor_app.command("history")
    def monitor_history(
        limit: int = typer.Option(100, "--limit", min=1, max=1000),
        category: str | None = typer.Option(None, "--category"),
        interface: str | None = typer.Option(None, "--interface"),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Show bounded samples and events from this process's monitor history."""
        samples, events = DEFAULT_NETWORK_MONITOR.history(
            sample_limit=limit,
            event_limit=limit,
            category=category,
        )
        if interface is not None:
            samples = tuple(
                sample
                for sample in samples
                if sample.traffic is not None
                and any(
                    item.name == interface
                    for item in sample.traffic.snapshot.interfaces
                )
            )
            events = tuple(
                event
                for event in events
                if event.interface in (None, interface)
            )
        payload = {
            "status": "complete" if samples or events else "empty",
            "sample_count": len(samples),
            "event_count": len(events),
            "limit": limit,
            "interface": interface,
            "category": category,
            "samples": [
                _monitor_sample_payload(sample, interface) for sample in samples
            ],
            "events": [event.as_dict() for event in events],
            "source": "NETFORGE process-local bounded monitor history",
        }
        if json_output:
            _emit_json(payload)
            return
        console.print(make_banner(engine.config.version))
        console.print(
            f"Monitor history: {len(samples)} sample(s), {len(events)} event(s)."
        )
        if not samples and not events:
            console.print(
                "No monitor history is available in this process. "
                "Start a foreground session to collect observations."
            )
        for sample in samples:
            selected = (
                sample.traffic.samples if sample.traffic is not None else ()
            )
            if interface is not None:
                selected = tuple(
                    item for item in selected if item.interface == interface
                )
            rows = Table(title=f"Sample {sample.timestamp}")
            rows.add_column("Interface")
            rows.add_column("State")
            rows.add_column("Upload")
            rows.add_column("Download")
            for item in selected:
                rows.add_row(
                    item.interface,
                    "UP" if item.interface_up is True
                    else "DOWN" if item.interface_up is False
                    else "Unknown",
                    _traffic_rate(item.upload_bytes_per_second),
                    _traffic_rate(item.download_bytes_per_second),
                )
            console.print(rows)
        if events:
            event_table = Table(title="Monitor Events")
            event_table.add_column("Timestamp")
            event_table.add_column("Category")
            event_table.add_column("Interface")
            event_table.add_column("Description")
            for event in events:
                event_table.add_row(
                    event.timestamp,
                    event.category,
                    event.interface or "N/A",
                    event.description,
                )
            console.print(event_table)

    @router_app.command("profile")
    def router_profile(
        count: int = typer.Option(3, "--count", "-c", min=1, max=20),
        timeout_ms: int = typer.Option(1000, "--timeout-ms", min=100, max=10000),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Collect a read-only profile of the currently configured gateway."""
        try:
            analysis = collect_router_analysis(count=count, timeout_ms=timeout_ms)
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            _connection_error(f"Router profile collection failed: {exc}", json_output)
            raise typer.Exit(code=2) from exc
        _render_router_profile(
            analysis.profile,
            json_output,
            engine.config.version,
        )

    @router_app.command("diagnose")
    def router_diagnose(
        count: int = typer.Option(3, "--count", "-c", min=1, max=20),
        timeout_ms: int = typer.Option(1000, "--timeout-ms", min=100, max=10000),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Probe the default gateway and present evidence-based diagnostics."""
        try:
            analysis = collect_router_analysis(count=count, timeout_ms=timeout_ms)
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            _connection_error(f"Router diagnosis failed: {exc}", json_output)
            raise typer.Exit(code=2) from exc
        if json_output:
            _emit_json(analysis.as_dict())
            return
        _render_router_profile(
            analysis.profile,
            json_output=False,
            version=engine.config.version,
        )
        _render_diagnostic_report(analysis.diagnostic_report)

    @router_app.command("history")
    def router_history(
        limit: int = typer.Option(100, "--limit", min=1, max=1000),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Show gateway observations recorded in this process's memory."""
        observations = DEFAULT_OBSERVATION_STORE.get_all(limit=limit)
        _render_router_history(observations, json_output, engine.config.version)

    @router_app.command("compare")
    def router_compare(
        interval: float = typer.Option(
            1.0,
            "--interval",
            min=0.0,
            max=60.0,
            help="Seconds between observations (used when history is empty too).",
        ),
        timeout_ms: int = typer.Option(1000, "--timeout-ms", min=100, max=10000),
        json_output: bool = typer.Option(False, "--json", help="Emit JSON only."),
    ) -> None:
        """Compare two real observations without inferring malicious intent."""
        try:
            previous_observations = DEFAULT_OBSERVATION_STORE.get_all(limit=1)
            if previous_observations:
                previous = previous_observations[-1]
                if interval:
                    time.sleep(interval)
                current_analysis = collect_router_analysis(count=1, timeout_ms=timeout_ms)
                current = current_analysis.profile.history[-1]
            else:
                first_analysis = collect_router_analysis(count=1, timeout_ms=timeout_ms)
                previous = first_analysis.profile.history[-1]
                if interval:
                    time.sleep(interval)
                current_analysis = collect_router_analysis(count=1, timeout_ms=timeout_ms)
                current = current_analysis.profile.history[-1]
            comparison = compare_observations(previous, current)
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            _connection_error(f"Router comparison failed: {exc}", json_output)
            raise typer.Exit(code=2) from exc
        _render_router_comparison(comparison, json_output, engine.config.version)

    @report_app.command("generate")
    def report_generate() -> None:
        """Generate a report (implemented in Phase 6)."""
        console.print(make_banner(engine.config.version))
        console.print(not_implemented_panel("Report generation"))
