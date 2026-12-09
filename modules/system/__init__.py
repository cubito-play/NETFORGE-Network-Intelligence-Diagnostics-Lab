"""Real system network interface intelligence."""

from dataclasses import asdict, dataclass
import ipaddress
import os
import socket
import subprocess
import time
from typing import Iterable

import psutil


@dataclass(frozen=True)
class AddressInfo:
    family: str
    address: str
    netmask: str | None
    broadcast: str | None

    def as_dict(self) -> dict[str, str | None]:
        return asdict(self)


@dataclass(frozen=True)
class InterfaceInfo:
    name: str
    description: str
    mac_address: str | None
    mtu: int | None
    speed_mbps: int | None
    operational_up: bool
    addresses: tuple[AddressInfo, ...]
    source: str = "psutil"


@dataclass(frozen=True)
class RouteInfo:
    destination: str
    netmask: str | None
    gateway: str
    interface: str
    metric: int | None


@dataclass(frozen=True)
class SystemNetworkInfo:
    interfaces: tuple[InterfaceInfo, ...]
    gateways: dict[str, str]
    dns_servers: tuple[str, ...]
    routes: tuple[RouteInfo, ...]
    dhcp_servers: tuple[str, ...]
    elapsed_seconds: float
    unavailable: tuple[str, ...]


def _safe_text(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _windows_dns_servers() -> tuple[str, ...]:
    if os.name != "nt":
        return ()
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive",
             "-Command", "Get-DnsClientServerAddress | "
             "Where-Object {$_.ServerAddresses.Count -gt 0} | "
             "Select-Object -ExpandProperty ServerAddresses"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ()
    values = []
    for line in result.stdout.splitlines():
        value = line.strip()
        if value:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                continue
            if value not in values:
                values.append(value)
    return tuple(values)


def _windows_dhcp_servers() -> tuple[str, ...]:
    if os.name != "nt":
        return ()
    try:
        result = subprocess.run(
            ["ipconfig", "/all"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ()
    values = []
    for line in result.stdout.splitlines():
        if "DHCP Server" not in line:
            continue
        value = line.split(":", 1)[-1].strip()
        if value:
            cleaned = value.split()[0]
            try:
                ipaddress.ip_address(cleaned)
            except ValueError:
                continue
            if cleaned not in values:
                values.append(cleaned)
    return tuple(values)


def _gateway_mapping() -> dict[str, str]:
    gateway_function = getattr(psutil, "net_if_gateways", None)
    if callable(gateway_function):
        try:
            gateway_data = gateway_function()
            gateways: dict[str, str] = {}
            for family_name, entries in gateway_data.items():
                if entries:
                    gateways[family_name] = entries[0].gateway
            return gateways
        except (OSError, RuntimeError):
            pass

    gateways = {}
    if os.name != "nt":
        return gateways
    try:
        result = subprocess.run(
            ["route", "print", "-4"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return gateways
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) >= 3 and columns[0] == "0.0.0.0":
            try:
                ipaddress.IPv4Address(columns[2])
            except ValueError:
                continue
            gateways["IPv4"] = columns[2]
            break
    return gateways


def get_system_network_info() -> SystemNetworkInfo:
    started = time.perf_counter()
    unavailable: list[str] = []

    addresses = psutil.net_if_addrs()
    if_stats = psutil.net_if_stats()

    interfaces: list[InterfaceInfo] = []
    for name, interface_addresses in addresses.items():
        parsed_addresses: list[AddressInfo] = []
        for address in interface_addresses:
            if address.family == psutil.AF_LINK:
                family_name = "MAC"
            elif address.family == socket.AF_INET:
                family_name = "IPv4"
            elif address.family == socket.AF_INET6:
                family_name = "IPv6"
            else:
                continue
            parsed_addresses.append(
                AddressInfo(
                    family=family_name,
                    address=address.address,
                    netmask=_safe_text(address.netmask),
                    broadcast=_safe_text(address.broadcast),
                )
            )

        stat = if_stats.get(name)
        interfaces.append(
            InterfaceInfo(
                name=name,
                description=name,
                mac_address=next(
                    (item.address for item in parsed_addresses if item.family == "MAC"),
                    None,
                ),
                mtu=stat.mtu if stat else None,
                speed_mbps=stat.speed if stat else None,
                operational_up=bool(stat.isup) if stat else False,
                addresses=tuple(
                    item for item in parsed_addresses if item.family != "MAC"
                ),
            )
        )

    gateways = _gateway_mapping()

    dns_servers = _windows_dns_servers()
    dhcp_servers = _windows_dhcp_servers()
    if not dns_servers:
        unavailable.append("DNS servers")
    if not dhcp_servers:
        unavailable.append("DHCP servers")

    routes: list[RouteInfo] = []
    if os.name == "nt":
        try:
            result = subprocess.run(
                ["route", "print", "-4"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            for line in result.stdout.splitlines():
                columns = line.split()
                if len(columns) >= 5 and all(
                    _is_ipv4_token(columns[index]) for index in (0, 1, 2)
                ):
                    try:
                        metric = int(columns[4])
                    except ValueError:
                        metric = None
                    routes.append(
                        RouteInfo(
                            destination=columns[0],
                            netmask=columns[1],
                            gateway=columns[2],
                            interface=columns[3],
                            metric=metric,
                        )
                    )
        except (OSError, subprocess.TimeoutExpired) as exc:
            unavailable.append(f"routes: {exc}")

        ipv6_routes, route_error = _windows_ipv6_routes()
        routes.extend(ipv6_routes)
        if route_error:
            unavailable.append(f"IPv6 routes: {route_error}")
    else:
        try:
            route_rows = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            route_rows = []
        if not route_rows:
            unavailable.append("IPv4 routes")

    if "IPv4" not in gateways:
        default_ipv4 = next(
            (
                route.gateway
                for route in routes
                if route.destination == "0.0.0.0"
                and route.netmask == "0.0.0.0"
                and route.gateway != "0.0.0.0"
            ),
            None,
        )
        if default_ipv4:
            gateways["IPv4"] = default_ipv4
    if "IPv6" not in gateways:
        default_ipv6 = next(
            (
                route.gateway
                for route in routes
                if route.destination == "::/0"
                and route.gateway != "::"
            ),
            None,
        )
        if default_ipv6:
            gateways["IPv6"] = default_ipv6

    if not gateways:
        unavailable.append("default gateway")
    if not interfaces:
        unavailable.append("network interfaces")

    return SystemNetworkInfo(
        interfaces=tuple(interfaces),
        gateways=gateways,
        dns_servers=dns_servers,
        routes=tuple(routes),
        dhcp_servers=dhcp_servers,
        elapsed_seconds=round(time.perf_counter() - started, 4),
        unavailable=tuple(unavailable),
    )


def _is_ipv4_token(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def _windows_ipv6_routes() -> tuple[tuple[RouteInfo, ...], str | None]:
    if os.name != "nt":
        return (), None
    try:
        result = subprocess.run(
            ["route", "print", "-6"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (), str(exc)
    if result.returncode != 0:
        return (), result.stderr.strip() or "route print -6 returned a failure."

    try:
        interface_names = {
            index: name for index, name in socket.if_nameindex()
        }
    except (AttributeError, OSError):
        interface_names = {}

    routes: list[RouteInfo] = []
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) < 4:
            continue
        try:
            interface_index = int(columns[0])
            metric = int(columns[1])
        except ValueError:
            continue

        network_position: int | None = None
        network: ipaddress.IPv6Network | None = None
        for index, value in enumerate(columns[2:], start=2):
            try:
                parsed_network = ipaddress.IPv6Network(value, strict=False)
            except ValueError:
                continue
            network_position = index
            network = parsed_network
            break
        if network_position is None or network is None:
            continue

        gateway: str | None = None
        for candidate in columns[network_position + 1 :]:
            try:
                parsed_gateway = ipaddress.IPv6Address(candidate)
            except ipaddress.AddressValueError:
                continue
            gateway = str(parsed_gateway)
            if parsed_gateway.is_link_local and parsed_gateway.scope_id is None:
                gateway = f"{gateway}%{interface_index}"
            break
        if gateway is None:
            continue

        interface = interface_names.get(
            interface_index,
            f"ifIndex:{interface_index}",
        )
        routes.append(
            RouteInfo(
                destination=str(network),
                netmask=str(network.netmask),
                gateway=gateway,
                interface=interface,
                metric=metric,
            )
        )
    return tuple(routes), None
