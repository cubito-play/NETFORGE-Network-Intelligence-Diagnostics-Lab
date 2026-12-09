import json

from typer.testing import CliRunner

import cli.commands as commands
from cli.app import app
from core.platform import MachineInfo
from modules.connections import (
    ConnectionInventory,
    ConnectionRecord,
)
from modules.diagnostic_engine import (
    ConnectivityFacts,
    EvidenceStatus,
    correlate_connectivity,
)
from modules.diagnostics.full import (
    FullDiagnosticDependencies,
    run_full_diagnostics,
)
from modules.diagnostics.models import (
    DNSDiagnostic,
    GatewayDiagnostic,
    PingResult,
    PingSample,
)
from modules.dns import DNSLookupResult
from modules.router import InMemoryObservationStore, collect_router_analysis
from modules.system import (
    AddressInfo,
    InterfaceInfo,
    RouteInfo,
    SystemNetworkInfo,
)


runner = CliRunner()
STAGE_NAMES = (
    "system_intelligence",
    "connectivity",
    "router_intelligence",
    "connection_analyzer",
    "diagnostic_engine",
)


def _system_info(gateway: bool = True) -> SystemNetworkInfo:
    interface = InterfaceInfo(
        name="Ethernet",
        description="Ethernet",
        mac_address="00:11:22:33:44:55",
        mtu=1500,
        speed_mbps=1000,
        operational_up=True,
        addresses=(
            AddressInfo("IPv4", "192.0.2.10", "255.255.255.0", "192.0.2.255"),
            AddressInfo("IPv6", "fe80::10", "ffff:ffff:ffff:ffff::", None),
        ),
    )
    routes = (
        RouteInfo(
            "0.0.0.0", "0.0.0.0", "192.0.2.1", "192.0.2.10", 5
        ),
        RouteInfo("::/0", "::", "fe80::1%12", "Ethernet", 10),
    ) if gateway else ()
    gateways = (
        {"IPv4": "192.0.2.1", "IPv6": "fe80::1%12"} if gateway else {}
    )
    return SystemNetworkInfo(
        interfaces=(interface,),
        gateways=gateways,
        dns_servers=("192.0.2.53",),
        routes=routes,
        dhcp_servers=("192.0.2.2",),
        elapsed_seconds=0.01,
        unavailable=(),
    )


def _ping(status: str = "reply") -> PingResult:
    replied = status == "reply"
    return PingResult(
        target="192.0.2.1",
        samples=(
            PingSample(
                sequence=1,
                status=status,
                latency_ms=3.0 if replied else None,
                latency_text="3 ms" if replied else None,
                output="reply" if replied else "Request timed out.",
            ),
        ),
        sent_count=1,
        received_count=1 if replied else 0,
        packet_loss_percent=0.0 if replied else 100.0,
        minimum_ms=3.0 if replied else None,
        maximum_ms=3.0 if replied else None,
        average_ms=3.0 if replied else None,
        jitter_ms=None,
        elapsed_seconds=0.01,
        status="success" if replied else "no_response",
        source="controlled test ping",
    )


def _engine_report():
    return correlate_connectivity(
        ConnectivityFacts(
            valid_local_ip=EvidenceStatus.OBSERVED,
            gateway_reachable=EvidenceStatus.OBSERVED,
            dns_reachable=EvidenceStatus.OBSERVED,
            destination_reachable=EvidenceStatus.UNKNOWN,
        )
    )


def _gateway_result(
    gateway: str | None = "192.0.2.1",
    ping: PingResult | None = None,
) -> GatewayDiagnostic:
    observed_ping = ping if ping is not None else _ping()
    return GatewayDiagnostic(
        gateway=gateway,
        ping=observed_ping if gateway else None,
        report=_engine_report(),
        status="observed" if gateway and observed_ping.received_count else "inconclusive",
        unavailable=() if gateway and observed_ping.received_count else (
            "No ICMP reply observed; filtering and temporary loss remain possible.",
        ),
        source="controlled test gateway probe",
    )


def _dns_result(status: str = "success") -> DNSDiagnostic:
    return DNSDiagnostic(
        hostname="example.test",
        dns_status=status,
        dns_server="192.0.2.53",
        answers=("192.0.2.80",) if status == "success" else (),
        elapsed_seconds=0.02,
        report=_engine_report(),
        error=None if status == "success" else "No DNS response observed.",
        source="controlled test DNS query",
    )


def _dns_lookup_result(status: str = "success") -> DNSLookupResult:
    return DNSLookupResult(
        hostname="example.test",
        record_type="A",
        answers=("192.0.2.80",) if status == "success" else (),
        dns_server="192.0.2.53",
        elapsed_seconds=0.02,
        status=status,
        error=None if status == "success" else "No DNS response observed.",
        observed_at="2026-01-01T00:00:00+00:00",
        source="controlled test DNS query",
    )


def _inventory(with_missing_pid: bool = True) -> ConnectionInventory:
    connections = (
        ConnectionRecord(
            protocol="TCP",
            local_address="192.0.2.10",
            local_port=50000,
            remote_address="192.0.2.80",
            remote_port=443,
            state="ESTABLISHED",
            pid=None if with_missing_pid else 123,
            process_name=None if with_missing_pid else "test-process",
            local_endpoint_status="observed",
            remote_endpoint_status="observed",
            state_status="observed",
            process_info_status="unavailable" if with_missing_pid else "available",
            process_error="PID unavailable" if with_missing_pid else None,
        ),
        ConnectionRecord(
            protocol="UDP",
            local_address="0.0.0.0",
            local_port=5353,
            remote_address=None,
            remote_port=None,
            state=None,
            pid=123,
            process_name="test-process",
            local_endpoint_status="observed",
            remote_endpoint_status="not_connected",
            state_status="not_applicable",
            process_info_status="available",
            process_error=None,
        ),
    )
    return ConnectionInventory(
        connections=connections,
        total_matches=len(connections),
        limit=10000,
        offset=0,
        status="complete",
        errors=(),
        elapsed_seconds=0.01,
    )


def _machine_info() -> MachineInfo:
    return MachineInfo(
        os_name="Windows",
        os_release="Test",
        os_version="10.0",
        architecture="AMD64",
        hostname="test-host",
        python_version="3.13",
        cpu_count=8,
        memory_gib=16.0,
        administrator=False,
    )


def _router_provider(**kwargs):
    return collect_router_analysis(
        **kwargs,
        arp_provider=lambda: {"192.0.2.1": "00:15:5D:01:02:03"},
        store=InMemoryObservationStore(),
    )


def _dependencies(
    *,
    network: SystemNetworkInfo | None = None,
    gateway_provider=None,
    dns_provider=None,
    dns_lookup_provider=None,
    connections_provider=None,
    machine_info_provider=None,
    router_provider=None,
    ping_provider=None,
) -> FullDiagnosticDependencies:
    return FullDiagnosticDependencies(
        system_info_provider=lambda: network or _system_info(),
        machine_info_provider=machine_info_provider or _machine_info,
        gateway_provider=gateway_provider or (
            lambda **kwargs: _gateway_result(ping=_ping())
        ),
        dns_provider=dns_provider or (
            lambda *args, **kwargs: _dns_result()
        ),
        dns_lookup_provider=dns_lookup_provider or (
            lambda *args, **kwargs: _dns_lookup_result()
        ),
        router_provider=router_provider or _router_provider,
        connections_provider=connections_provider or (
            lambda **kwargs: _inventory()
        ),
        ping_provider=ping_provider or (lambda *args, **kwargs: _ping()),
    )


def _stage(report, name: str):
    return next(stage for stage in report.stages if stage.name == name)


def test_full_assessment_completes_every_stage_and_serializes_json() -> None:
    report = run_full_diagnostics(dependencies=_dependencies())

    assert tuple(stage.name for stage in report.stages) == STAGE_NAMES
    assert all(stage.status == "complete" for stage in report.stages)
    assert report.status == "complete"
    assert report.summary["gateway"] == "192.0.2.1"
    assert report.summary["dns_status"] == "success"
    assert report.summary["tcp_connections_observed"] == 1
    assert report.summary["udp_sockets_observed"] == 1
    assert report.summary["connections_without_pid"] == 1
    assert report.diagnostic_report is not None
    assert report.diagnostic_report.incomplete
    assert any("MTU" in item for item in report.limitations)

    encoded = json.dumps(report.as_dict())
    payload = json.loads(encoded)
    assert [stage["name"] for stage in payload["stages"]] == list(STAGE_NAMES)
    assert payload["diagnostic_engine"]["incomplete"] is True


def test_gateway_and_connection_failures_are_isolated() -> None:
    def fail_gateway(**kwargs):
        raise RuntimeError("controlled gateway collector failure")

    def fail_connections(**kwargs):
        raise OSError("controlled connection collector failure")

    report = run_full_diagnostics(
        dependencies=_dependencies(
            gateway_provider=fail_gateway,
            connections_provider=fail_connections,
        )
    )

    assert _stage(report, "connectivity").status == "partial"
    assert "controlled gateway collector failure" in " ".join(
        _stage(report, "connectivity").errors
    )
    assert _stage(report, "connection_analyzer").status == "failed"
    assert _stage(report, "diagnostic_engine").status == "complete"
    assert report.diagnostic_report is not None


def test_system_timeout_is_recorded_and_later_stages_continue() -> None:
    def timeout_system():
        raise TimeoutError("system collection exceeded its deadline")

    dependencies = FullDiagnosticDependencies(
        system_info_provider=timeout_system,
        machine_info_provider=_machine_info,
        dns_lookup_provider=lambda *args, **kwargs: _dns_lookup_result(),
        connections_provider=lambda **kwargs: _inventory(),
        ping_provider=lambda *args, **kwargs: _ping(),
    )
    report = run_full_diagnostics(dependencies=dependencies)

    assert _stage(report, "system_intelligence").status == "timed_out"
    assert _stage(report, "connectivity").status == "partial"
    assert _stage(report, "router_intelligence").status == "skipped"
    assert _stage(report, "connection_analyzer").status == "complete"
    assert _stage(report, "diagnostic_engine").status == "complete"
    assert report.status == "partial"


def test_absent_gateway_and_dns_timeout_are_reported_as_inconclusive() -> None:
    dependencies = _dependencies(
        network=_system_info(gateway=False),
        gateway_provider=lambda **kwargs: _gateway_result(gateway=None, ping=None),
        dns_provider=lambda *args, **kwargs: _dns_result(status="TIMEOUT"),
    )
    report = run_full_diagnostics(dependencies=dependencies)

    assert report.summary["gateway"] is None
    assert report.summary["dns_status"] == "TIMEOUT"
    assert _stage(report, "connectivity").status == "partial"
    assert report.diagnostic_report is not None
    assert report.diagnostic_report.incomplete
    assert any(
        "DNS query did not produce" in finding.symptom
        for finding in report.diagnostic_report.findings
    )


def test_cancellation_marks_remaining_stages_skipped() -> None:
    calls = 0

    def cancel_after_system() -> bool:
        nonlocal calls
        calls += 1
        return calls > 1

    report = run_full_diagnostics(
        dependencies=_dependencies(),
        cancel_check=cancel_after_system,
    )

    assert report.status == "cancelled"
    assert tuple(stage.name for stage in report.stages) == STAGE_NAMES
    assert _stage(report, "system_intelligence").status == "complete"
    assert _stage(report, "connectivity").status == "cancelled"
    assert all(
        _stage(report, name).status == "skipped"
        for name in STAGE_NAMES[2:]
    )


def test_keyboard_interrupt_cancels_the_active_stage_and_stops_later_work() -> None:
    def interrupt_gateway(**kwargs):
        raise KeyboardInterrupt

    def unexpected_dns(*args, **kwargs):
        raise AssertionError("DNS must not start after user interruption")

    report = run_full_diagnostics(
        dependencies=_dependencies(
            gateway_provider=interrupt_gateway,
            dns_provider=unexpected_dns,
        )
    )

    assert report.status == "cancelled"
    assert _stage(report, "connectivity").status == "cancelled"
    assert all(
        _stage(report, name).status == "skipped"
        for name in STAGE_NAMES[2:]
    )


def test_full_cli_renders_report_and_emits_valid_json(monkeypatch) -> None:
    report = run_full_diagnostics(dependencies=_dependencies())
    monkeypatch.setattr(commands, "run_full_diagnostics", lambda **kwargs: report)

    rich_result = runner.invoke(app, ["diagnostics", "full"])
    assert rich_result.exit_code == 0
    assert "Full Network Assessment" in rich_result.stdout
    assert "Interfaces and Addresses" in rich_result.stdout
    assert "Analysis Limitations" in rich_result.stdout

    json_result = runner.invoke(app, ["diagnostics", "full", "--json"])
    assert json_result.exit_code == 0
    payload = json.loads(json_result.stdout)
    assert payload["status"] == "complete"
    assert [stage["name"] for stage in payload["stages"]] == list(STAGE_NAMES)
    assert json_result.stdout.lstrip().startswith("{")


def test_full_command_is_listed_without_removing_individual_diagnostics() -> None:
    result = runner.invoke(app, ["diagnostics", "--help"])

    assert result.exit_code == 0
    for command in ("full", "ping", "trace", "gateway", "dns", "connectivity"):
        assert command in result.stdout
