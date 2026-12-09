"""Router profile assembly, local neighbor lookup and observation comparison."""

from dataclasses import asdict
from datetime import datetime, timezone
import ipaddress
import os
import subprocess
import time
from typing import Callable

from modules.diagnostics import diagnose_gateway
from modules.diagnostics.models import PingResult
from modules.discovery import get_arp_table, manufacturer_for_mac
from modules.router.models import (
    ObservationChange,
    ObservationComparison,
    RouterAnalysis,
    RouterObservation,
    RouterProfile,
)
from modules.router.store import InMemoryObservationStore, ObservationStore
from modules.system import (
    InterfaceInfo,
    RouteInfo,
    SystemNetworkInfo,
    get_system_network_info,
)


DEFAULT_OBSERVATION_STORE = InMemoryObservationStore()
NetworkInfoProvider = Callable[[], SystemNetworkInfo]
ARPProvider = Callable[[], dict[str, str]]
PingProvider = Callable[..., PingResult]
IPv6NeighborProvider = Callable[[str], str | None]


def _family_gateways(info: SystemNetworkInfo) -> tuple[str | None, str | None]:
    ipv4 = info.gateways.get("IPv4") or info.gateways.get("AF_INET")
    ipv6 = info.gateways.get("IPv6") or info.gateways.get("AF_INET6")
    if not ipv4:
        ipv4 = next(
            (
                route.gateway
                for route in info.routes
                if route.destination == "0.0.0.0"
                and route.netmask == "0.0.0.0"
                and route.gateway != "0.0.0.0"
            ),
            None,
        )
    if not ipv6:
        ipv6 = next(
            (
                route.gateway
                for route in info.routes
                if route.destination == "::/0" and route.gateway != "::"
            ),
            None,
        )
    return ipv4, ipv6


def _normalize_mac(mac_address: str | None) -> str | None:
    if not mac_address:
        return None
    compact = "".join(character for character in mac_address if character.isalnum())
    if len(compact) != 12 or any(
        character not in "0123456789abcdefABCDEF" for character in compact
    ):
        return None
    compact = compact.upper()
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


def _ipv6_neighbor_mac(gateway: str) -> str | None:
    if os.name != "nt":
        return None
    try:
        address = ipaddress.IPv6Address(gateway.split("%", 1)[0])
    except ipaddress.AddressValueError:
        return None
    safe_address = str(address)
    interface_index = None
    if "%" in gateway:
        try:
            interface_index = int(gateway.rsplit("%", 1)[1])
        except ValueError:
            interface_index = None
    interface_filter = (
        f"-InterfaceIndex {interface_index} "
        if interface_index is not None and interface_index > 0
        else ""
    )
    script = (
        f"Get-NetNeighbor -AddressFamily IPv6 -IPAddress '{safe_address}' "
        f"{interface_filter}"
        "-ErrorAction SilentlyContinue | "
        "Select-Object -ExpandProperty LinkLayerAddress"
    )
    command = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        normalized = _normalize_mac(line.strip())
        if normalized:
            return normalized
    return None


def _lookup_mac(
    gateway: str | None,
    arp_provider: ARPProvider,
    ipv6_neighbor_provider: IPv6NeighborProvider,
) -> tuple[str | None, str]:
    if not gateway:
        return None, "unavailable"
    try:
        parsed = ipaddress.ip_address(gateway.split("%", 1)[0])
    except ValueError:
        return None, "unavailable"
    try:
        if parsed.version == 4:
            raw_mac = arp_provider().get(str(parsed))
            source = "Windows ARP neighbor cache"
        else:
            raw_mac = ipv6_neighbor_provider(gateway)
            source = "Windows IPv6 neighbor cache"
    except (OSError, PermissionError):
        return None, "unavailable"
    normalized = _normalize_mac(raw_mac)
    return (normalized, source) if normalized else (None, "unavailable")


def _route_to_dict(route: RouteInfo) -> dict[str, object]:
    return asdict(route)


def _route_address(route: RouteInfo) -> str:
    return route.gateway.split("%", 1)[0]


def _default_route(route: RouteInfo, family: int) -> bool:
    try:
        network = ipaddress.ip_network(
            f"{route.destination}/{route.netmask}",
            strict=False,
        ) if "/" not in route.destination else ipaddress.ip_network(
            route.destination,
            strict=False,
        )
    except ValueError:
        return False
    return network.version == family and network.prefixlen == 0


def _related_routes(
    info: SystemNetworkInfo,
    gateway: str | None,
    family: int | None,
) -> tuple[RouteInfo, ...]:
    if not gateway or family is None:
        return ()
    try:
        normalized_gateway = str(ipaddress.ip_address(gateway.split("%", 1)[0]))
    except ValueError:
        return ()
    return tuple(
        route
        for route in info.routes
        if (
            _route_address(route) == normalized_gateway
            and _default_route(route, family)
        )
    )


def _interface_for_route(
    info: SystemNetworkInfo,
    route: RouteInfo | None,
    family: int | None,
) -> tuple[InterfaceInfo | None, str | None, str | None]:
    if route is None or family is None:
        return None, None, None
    for interface in info.interfaces:
        if route.interface == interface.name:
            match = next(
                (address for address in interface.addresses
                 if address.family == f"IPv{family}"),
                None,
            )
            return interface, match.address if match else None, match.netmask if match else None
        for address in interface.addresses:
            if address.address == route.interface and address.family == f"IPv{family}":
                return interface, address.address, address.netmask
    return None, None, None


def _connectivity_status(ping: PingResult | None) -> str:
    if ping is None or ping.status in ("inconclusive", "error"):
        return "inconclusive"
    if ping.status == "cancelled":
        return "cancelled"
    if ping.status == "timeout" or (
        ping.sent_count > 0
        and ping.samples
        and all(sample.status == "timeout" for sample in ping.samples)
    ):
        return "timeout"
    if ping.received_count == ping.sent_count and ping.received_count > 0:
        return "reachable"
    if ping.received_count > 0:
        return "partial_response"
    return "no_response"


def _ping_status(ping: PingResult | None) -> str:
    if (
        ping is not None
        and ping.sent_count > 0
        and ping.samples
        and all(sample.status == "timeout" for sample in ping.samples)
    ):
        return "timeout"
    return ping.status if ping else "not_run"


def _observation(
    gateway: str | None,
    mac_address: str | None,
    mac_source: str,
    manufacturer: str | None,
    manufacturer_status: str,
    interface_name: str | None,
    interface_status: str,
    ping: PingResult | None,
) -> RouterObservation:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    connectivity = _connectivity_status(ping)
    evidence: list[str] = []
    sources = ["System Intelligence"]
    if gateway:
        evidence.append(f"Default gateway observed: {gateway}.")
    else:
        evidence.append("No default gateway was available from System Intelligence.")
    if mac_address:
        evidence.append(f"MAC observed in neighbor cache: {mac_address}.")
        sources.append(mac_source)
    else:
        evidence.append("Gateway MAC was not available in the neighbor cache.")
    if manufacturer_status == "identified":
        sources.append("NETFORGE local OUI table")
        evidence.append(f"Manufacturer OUI match: {manufacturer}.")
    elif manufacturer_status == "unknown":
        evidence.append("MAC was observed, but its OUI was not in the local table.")
    if interface_name:
        evidence.append(f"Route associated with interface: {interface_name}.")
    else:
        evidence.append("No interface name could be associated with the default route.")
    if ping:
        sources.append(ping.source)
        evidence.append(
            f"ICMP {ping.status}: {ping.received_count}/{ping.sent_count} replies."
        )
    else:
        evidence.append("No ICMP probe was performed because the gateway was unavailable.")
    return RouterObservation(
        observed_at=now,
        gateway_address=gateway,
        mac_address=mac_address,
        mac_status="observed" if mac_address else "unavailable",
        manufacturer=manufacturer,
        manufacturer_status=manufacturer_status,
        interface_name=interface_name,
        interface_status=interface_status,
        connectivity_status=connectivity,
        ping_status=_ping_status(ping),
        minimum_latency_ms=ping.minimum_ms if ping else None,
        maximum_latency_ms=ping.maximum_ms if ping else None,
        average_latency_ms=ping.average_ms if ping else None,
        jitter_ms=ping.jitter_ms if ping else None,
        packet_loss_percent=ping.packet_loss_percent if ping else None,
        evidence=tuple(evidence),
        sources=tuple(dict.fromkeys(sources)),
    )


def collect_router_analysis(
    count: int = 3,
    timeout_ms: int = 1000,
    network_info_provider: NetworkInfoProvider | None = None,
    arp_provider: ARPProvider | None = None,
    ping_provider: PingProvider | None = None,
    ipv6_neighbor_provider: IPv6NeighborProvider | None = None,
    store: ObservationStore | None = None,
) -> RouterAnalysis:
    """Collect one real gateway snapshot and record it in the chosen store."""

    if not 1 <= count <= 20:
        raise ValueError("Router probe count must be between 1 and 20.")
    if not 100 <= timeout_ms <= 10000:
        raise ValueError("Router probe timeout must be between 100 and 10000 ms.")

    started = time.perf_counter()
    info = (network_info_provider or get_system_network_info)()
    observation_store = (
        store if store is not None else DEFAULT_OBSERVATION_STORE
    )
    mac_reader = arp_provider or get_arp_table
    ipv6_mac_reader = ipv6_neighbor_provider or _ipv6_neighbor_mac

    diagnostic = diagnose_gateway(
        count=count,
        timeout_ms=timeout_ms,
        network_info_provider=lambda: info,
        ping_function=ping_provider,
    )
    ipv4_gateway, ipv6_gateway = _family_gateways(info)
    selected_gateway = diagnostic.gateway
    if not selected_gateway:
        selected_gateway = ipv4_gateway or ipv6_gateway
    try:
        family = ipaddress.ip_address(
            selected_gateway.split("%", 1)[0]
        ).version if selected_gateway else None
    except ValueError:
        family = None

    mac_address, mac_source = _lookup_mac(
        selected_gateway,
        mac_reader,
        ipv6_mac_reader,
    )
    manufacturer = manufacturer_for_mac(mac_address)
    if mac_address is None:
        manufacturer_status = "unavailable"
    elif manufacturer:
        manufacturer_status = "identified"
    else:
        manufacturer_status = "unknown"

    routes = _related_routes(info, selected_gateway, family)
    chosen_route = min(
        routes,
        key=lambda route: route.metric if route.metric is not None else 2**31,
        default=None,
    )
    interface, local_address, subnet_mask = _interface_for_route(
        info,
        chosen_route,
        family,
    )
    interface_name = interface.name if interface else None
    interface_identifier = chosen_route.interface if chosen_route else None
    interface_status = "identified" if interface else "unavailable"

    ping = diagnostic.ping
    current = _observation(
        gateway=selected_gateway,
        mac_address=mac_address,
        mac_source=mac_source,
        manufacturer=manufacturer,
        manufacturer_status=manufacturer_status,
        interface_name=interface_name,
        interface_status=interface_status,
        ping=ping,
    )
    observation_store.add(current)
    history = observation_store.get_all()

    unknown: list[str] = []
    if not ipv4_gateway:
        unknown.append("IPv4 default gateway")
    if not ipv6_gateway:
        unknown.append("IPv6 default gateway")
    if not mac_address:
        unknown.append("Gateway MAC address")
    if not interface:
        unknown.append("Interface name/state")
    if not local_address:
        unknown.append("Interface address")
    if not subnet_mask:
        unknown.append("Interface subnet mask")
    if ping is None:
        unknown.append("Gateway ICMP result")
    if not info.routes:
        unknown.append("Related route details")

    status = (
        "inconclusive"
        if selected_gateway is None
        else "partial"
        if unknown
        else "complete"
    )
    profile = RouterProfile(
        status=status,
        elapsed_seconds=round(time.perf_counter() - started, 4),
        ipv4_gateway=ipv4_gateway,
        ipv6_gateway=ipv6_gateway,
        selected_gateway=selected_gateway,
        mac_address=mac_address,
        mac_status=current.mac_status,
        manufacturer=manufacturer,
        manufacturer_status=manufacturer_status,
        interface_name=interface_name,
        interface_identifier=interface_identifier,
        interface_status=interface_status,
        interface_up=interface.operational_up if interface else None,
        interface_address=local_address,
        subnet_mask=subnet_mask,
        related_routes=tuple(_route_to_dict(route) for route in routes),
        connectivity_status=current.connectivity_status,
        ping_status=current.ping_status,
        sent_count=ping.sent_count if ping else 0,
        received_count=ping.received_count if ping else 0,
        packet_loss_percent=ping.packet_loss_percent if ping else None,
        minimum_latency_ms=ping.minimum_ms if ping else None,
        maximum_latency_ms=ping.maximum_ms if ping else None,
        average_latency_ms=ping.average_ms if ping else None,
        jitter_ms=ping.jitter_ms if ping else None,
        last_observed_at=current.observed_at,
        history_count=len(history),
        history=history,
        evidence=current.evidence,
        information_unknown=tuple(unknown),
        sources=current.sources,
    )
    return RouterAnalysis(profile=profile, diagnostic_report=diagnostic.report)


def compare_observations(
    previous: RouterObservation,
    current: RouterObservation,
) -> ObservationComparison:
    """Report observed field changes without assigning malicious intent."""

    changes: list[ObservationChange] = []
    unknown_fields: list[str] = []

    for field, previous_value, current_value in (
        ("gateway_address", previous.gateway_address, current.gateway_address),
        ("interface_name", previous.interface_name, current.interface_name),
    ):
        if previous_value is None or current_value is None:
            unknown_fields.append(field)
        elif previous_value != current_value:
            changes.append(
                ObservationChange(
                    field=field,
                    previous_value=previous_value,
                    current_value=current_value,
                    interpretation="Observed value changed; this alone does not establish cause.",
                )
            )

    if previous.mac_status != "observed" or current.mac_status != "observed":
        unknown_fields.append("mac_address")
    elif previous.mac_address != current.mac_address:
        changes.append(
            ObservationChange(
                field="mac_address",
                previous_value=previous.mac_address or "Unavailable",
                current_value=current.mac_address or "Unavailable",
                interpretation=(
                    "Observed MAC changed; normal failover, replacement, cache "
                    "refresh or other causes are possible."
                ),
            )
        )

    if previous.connectivity_status != current.connectivity_status:
        changes.append(
            ObservationChange(
                field="connectivity_status",
                previous_value=previous.connectivity_status,
                current_value=current.connectivity_status,
                interpretation=(
                    "ICMP observation status changed; this does not prove "
                    "gateway availability or outage."
                ),
            )
        )

    if changes:
        status = "changes_observed"
        note = "Differences are observations only; no attack is inferred."
    elif unknown_fields:
        status = "inconclusive"
        note = "No change can be asserted for fields without two usable observations."
    else:
        status = "no_changes_observed"
        note = "Compared fields were equal in both observations."

    return ObservationComparison(
        status=status,
        previous_observed_at=previous.observed_at,
        current_observed_at=current.observed_at,
        changes=tuple(changes),
        unknown_fields=tuple(dict.fromkeys(unknown_fields)),
        note=note,
    )


def compare_latest_observations(
    store: ObservationStore | None = None,
) -> ObservationComparison:
    observation_store = store if store is not None else DEFAULT_OBSERVATION_STORE
    history = observation_store.get_all(limit=2)
    if len(history) < 2:
        return ObservationComparison(
            status="insufficient_history",
            previous_observed_at=history[0].observed_at if history else None,
            current_observed_at=None,
            changes=(),
            unknown_fields=("previous observation", "current observation"),
            note="At least two in-memory observations are required for comparison.",
        )
    return compare_observations(history[-2], history[-1])
