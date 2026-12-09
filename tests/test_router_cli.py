import json
from types import SimpleNamespace

from typer.testing import CliRunner

import cli.commands as commands
from cli.app import app
from modules.diagnostics.models import PingResult, PingSample
from modules.router import InMemoryObservationStore, collect_router_analysis
from modules.system import AddressInfo, InterfaceInfo, RouteInfo, SystemNetworkInfo


runner = CliRunner()


def _analysis(store=None):
    interface = InterfaceInfo(
        name="Ethernet",
        description="Ethernet",
        mac_address=None,
        mtu=1500,
        speed_mbps=1000,
        operational_up=True,
        addresses=(
            AddressInfo("IPv4", "192.168.77.10", "255.255.255.0", None),
        ),
    )
    info = SystemNetworkInfo(
        interfaces=(interface,),
        gateways={"IPv4": "192.168.77.1"},
        dns_servers=(),
        routes=(
            RouteInfo(
                "0.0.0.0",
                "0.0.0.0",
                "192.168.77.1",
                "192.168.77.10",
                5,
            ),
        ),
        dhcp_servers=(),
        elapsed_seconds=0.01,
        unavailable=(),
    )
    ping = PingResult(
        target="192.168.77.1",
        samples=(PingSample(1, "reply", 2.0, "2 ms", "reply"),),
        sent_count=1,
        received_count=1,
        packet_loss_percent=0.0,
        minimum_ms=2.0,
        maximum_ms=2.0,
        average_ms=2.0,
        jitter_ms=None,
        elapsed_seconds=0.01,
        status="success",
        source="mocked ping collector",
    )
    return collect_router_analysis(
        count=1,
        network_info_provider=lambda: info,
        arp_provider=lambda: {"192.168.77.1": "00:15:5D:01:02:03"},
        ping_provider=lambda *args, **kwargs: ping,
        store=store or InMemoryObservationStore(),
    )


def test_router_commands_are_registered() -> None:
    result = runner.invoke(app, ["router", "--help"])
    assert result.exit_code == 0
    for command in ("profile", "diagnose", "history", "compare"):
        assert command in result.stdout


def test_router_profile_json_is_valid_and_has_no_rich_banner(monkeypatch) -> None:
    analysis = _analysis()
    monkeypatch.setattr(commands, "collect_router_analysis", lambda **kwargs: analysis)

    result = runner.invoke(app, ["router", "profile", "--json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["selected_gateway"] == "192.168.77.1"
    assert payload["manufacturer_status"] == "identified"
    assert result.stdout.lstrip().startswith("{")


def test_router_diagnose_json_includes_diagnostic_report(monkeypatch) -> None:
    analysis = _analysis()
    monkeypatch.setattr(commands, "collect_router_analysis", lambda **kwargs: analysis)

    result = runner.invoke(app, ["router", "diagnose", "--json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["profile"]["connectivity_status"] == "reachable"
    assert "diagnostic_report" in payload


def test_router_history_json_explicitly_reports_empty_memory(monkeypatch) -> None:
    monkeypatch.setattr(commands, "DEFAULT_OBSERVATION_STORE", InMemoryObservationStore())

    result = runner.invoke(app, ["router", "history", "--json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload == {
        "status": "empty",
        "storage": "in_memory",
        "observations": [],
        "count": 0,
    }


def test_router_compare_json_compares_two_observations(monkeypatch) -> None:
    current_analysis = _analysis()
    current = current_analysis.profile.history[-1]
    previous_store = InMemoryObservationStore()
    previous_store.add(current)
    monkeypatch.setattr(commands, "DEFAULT_OBSERVATION_STORE", previous_store)
    monkeypatch.setattr(
        commands,
        "collect_router_analysis",
        lambda **kwargs: SimpleNamespace(
            profile=SimpleNamespace(history=(current,))
        ),
    )

    result = runner.invoke(app, ["router", "compare", "--interval", "0", "--json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["status"] == "no_changes_observed"
    assert payload["previous_observed_at"] == current.observed_at
    assert payload["current_observed_at"] == current.observed_at
