from dataclasses import replace

import modules.system as system
from modules.diagnostics.models import PingResult, PingSample
from modules.router import (
    InMemoryObservationStore,
    collect_router_analysis,
    compare_latest_observations,
)
from modules.system import AddressInfo, InterfaceInfo, RouteInfo, SystemNetworkInfo


def _network_info(gateway: str | None = "192.168.50.1") -> SystemNetworkInfo:
    interfaces = (
        InterfaceInfo(
            name="Ethernet",
            description="Ethernet",
            mac_address="00:11:22:33:44:55",
            mtu=1500,
            speed_mbps=1000,
            operational_up=True,
            addresses=(
                AddressInfo(
                    family="IPv4",
                    address="192.168.50.10",
                    netmask="255.255.255.0",
                    broadcast="192.168.50.255",
                ),
            ),
        ),
    ) if gateway else ()
    routes = (
        RouteInfo(
            destination="0.0.0.0",
            netmask="0.0.0.0",
            gateway=gateway,
            interface="192.168.50.10",
            metric=10,
        ),
    ) if gateway else ()
    return SystemNetworkInfo(
        interfaces=interfaces,
        gateways={"IPv4": gateway} if gateway else {},
        dns_servers=(),
        routes=routes,
        dhcp_servers=(),
        elapsed_seconds=0.01,
        unavailable=(),
    )


def _ping_result(status: str = "reply") -> PingResult:
    sample_status = status
    received = 1 if sample_status == "reply" else 0
    sample = PingSample(
        sequence=1,
        status=sample_status,
        latency_ms=12.5 if received else None,
        latency_text="12.5 ms" if received else None,
        output="reply observed" if received else "Request timed out.",
    )
    return PingResult(
        target="192.168.50.1",
        samples=(sample,),
        sent_count=1,
        received_count=received,
        packet_loss_percent=0.0 if received else 100.0,
        minimum_ms=12.5 if received else None,
        maximum_ms=12.5 if received else None,
        average_ms=12.5 if received else None,
        jitter_ms=None,
        elapsed_seconds=0.02,
        status="success" if received else "no_response",
        source="mocked ping collector",
    )


def test_profile_uses_observed_gateway_mac_manufacturer_and_interface() -> None:
    result = collect_router_analysis(
        count=1,
        network_info_provider=_network_info,
        arp_provider=lambda: {"192.168.50.1": "00-15-5D-01-02-03"},
        ping_provider=lambda *args, **kwargs: _ping_result(),
        store=InMemoryObservationStore(),
    )

    profile = result.profile
    assert profile.selected_gateway == "192.168.50.1"
    assert profile.mac_address == "00:15:5D:01:02:03"
    assert profile.mac_status == "observed"
    assert profile.manufacturer == "Microsoft"
    assert profile.manufacturer_status == "identified"
    assert profile.interface_name == "Ethernet"
    assert profile.interface_address == "192.168.50.10"
    assert profile.connectivity_status == "reachable"
    assert profile.average_latency_ms == 12.5


def test_missing_gateway_is_unavailable_and_does_not_probe() -> None:
    def unexpected_ping(*args, **kwargs):
        raise AssertionError("ping must not run without an observed gateway")

    result = collect_router_analysis(
        network_info_provider=lambda: _network_info(None),
        ping_provider=unexpected_ping,
        store=InMemoryObservationStore(),
    )

    assert result.profile.selected_gateway is None
    assert result.profile.mac_status == "unavailable"
    assert result.profile.connectivity_status == "inconclusive"
    assert "IPv4 default gateway" in result.profile.information_unknown
    assert result.profile.history_count == 1


def test_missing_interface_does_not_hide_observed_gateway() -> None:
    info = replace(_network_info(), interfaces=())
    result = collect_router_analysis(
        network_info_provider=lambda: info,
        arp_provider=lambda: {},
        ping_provider=lambda *args, **kwargs: _ping_result(),
        store=InMemoryObservationStore(),
    )

    assert result.profile.selected_gateway == "192.168.50.1"
    assert result.profile.interface_name is None
    assert result.profile.interface_status == "unavailable"
    assert "Interface name/state" in result.profile.information_unknown


def test_observed_mac_without_oui_match_is_unknown_not_unavailable() -> None:
    result = collect_router_analysis(
        network_info_provider=_network_info,
        arp_provider=lambda: {"192.168.50.1": "02:AA:BB:01:02:03"},
        ping_provider=lambda *args, **kwargs: _ping_result(),
        store=InMemoryObservationStore(),
    )

    assert result.profile.mac_status == "observed"
    assert result.profile.manufacturer is None
    assert result.profile.manufacturer_status == "unknown"


def test_mac_absence_is_not_reported_as_manufacturer_unknown() -> None:
    result = collect_router_analysis(
        network_info_provider=_network_info,
        arp_provider=lambda: {},
        ping_provider=lambda *args, **kwargs: _ping_result(),
        store=InMemoryObservationStore(),
    )

    assert result.profile.mac_address is None
    assert result.profile.mac_status == "unavailable"
    assert result.profile.manufacturer_status == "unavailable"


def test_ipv6_gateway_uses_ipv6_route_and_neighbor_provider() -> None:
    interface = InterfaceInfo(
        name="Ethernet",
        description="Ethernet",
        mac_address=None,
        mtu=1500,
        speed_mbps=1000,
        operational_up=True,
        addresses=(
            AddressInfo("IPv6", "fe80::10", "ffff:ffff:ffff:ffff::", None),
        ),
    )
    info = SystemNetworkInfo(
        interfaces=(interface,),
        gateways={"IPv6": "fe80::1%12"},
        dns_servers=(),
        routes=(
            RouteInfo(
                "::/0",
                "::",
                "fe80::1%12",
                "Ethernet",
                10,
            ),
        ),
        dhcp_servers=(),
        elapsed_seconds=0.01,
        unavailable=(),
    )
    observed_gateways: list[str] = []
    result = collect_router_analysis(
        network_info_provider=lambda: info,
        arp_provider=lambda: {},
        ping_provider=lambda *args, **kwargs: _ping_result(),
        ipv6_neighbor_provider=lambda gateway: (
            observed_gateways.append(gateway) or "00:15:5D:01:02:03"
        ),
        store=InMemoryObservationStore(),
    )

    assert result.profile.selected_gateway == "fe80::1%12"
    assert result.profile.interface_name == "Ethernet"
    assert result.profile.mac_address == "00:15:5D:01:02:03"
    assert observed_gateways == ["fe80::1%12"]


def test_timeout_is_preserved_without_claiming_gateway_is_down() -> None:
    result = collect_router_analysis(
        network_info_provider=_network_info,
        arp_provider=lambda: {},
        ping_provider=lambda *args, **kwargs: _ping_result("timeout"),
        store=InMemoryObservationStore(),
    )

    assert result.profile.connectivity_status == "timeout"
    assert result.profile.ping_status == "timeout"
    assert result.diagnostic_report.incomplete


def test_history_and_comparison_report_mac_change_as_observation() -> None:
    store = InMemoryObservationStore()
    mac_addresses = iter(
        ("00:15:5D:01:02:03", "00:1B:21:01:02:03")
    )
    for _ in range(2):
        collect_router_analysis(
            network_info_provider=_network_info,
            arp_provider=lambda: {"192.168.50.1": next(mac_addresses)},
            ping_provider=lambda *args, **kwargs: _ping_result(),
            store=store,
        )

    comparison = compare_latest_observations(store)
    assert len(store.get_all()) == 2
    assert comparison.status == "changes_observed"
    mac_change = next(item for item in comparison.changes if item.field == "mac_address")
    assert "does not establish cause" not in mac_change.interpretation
    assert "normal failover" in mac_change.interpretation
    assert "no attack is inferred" in comparison.note


def test_empty_history_comparison_is_inconclusive() -> None:
    comparison = compare_latest_observations(InMemoryObservationStore())
    assert comparison.status == "insufficient_history"
    assert comparison.changes == ()
    assert "two in-memory observations" in comparison.note


def test_ipv6_default_route_parser_preserves_interface_scope(monkeypatch) -> None:
    class ProcessResult:
        returncode = 0
        stdout = "12  5  ::/0  fe80::1\n"
        stderr = ""

    monkeypatch.setattr(system.os, "name", "nt")
    monkeypatch.setattr(system.subprocess, "run", lambda *args, **kwargs: ProcessResult())
    monkeypatch.setattr(system.socket, "if_nameindex", lambda: [(12, "Ethernet")])

    routes, error = system._windows_ipv6_routes()

    assert error is None
    assert len(routes) == 1
    assert routes[0].destination == "::/0"
    assert routes[0].gateway == "fe80::1%12"
    assert routes[0].interface == "Ethernet"
