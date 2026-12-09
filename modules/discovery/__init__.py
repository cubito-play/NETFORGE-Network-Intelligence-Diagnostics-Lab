"""Controlled discovery of devices on authorized local networks."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import ipaddress
import os
from datetime import datetime, timezone
import socket
import subprocess
import time
from typing import Callable, Iterable

import psutil


@dataclass(frozen=True)
class DiscoveredDevice:
    ip_address: str
    mac_address: str | None
    hostname: str | None
    manufacturer: str | None
    observation: str
    observed_at: str
    source: str


@dataclass(frozen=True)
class DiscoveryResult:
    cidr: str
    devices: tuple[DiscoveredDevice, ...]
    observed_count: int
    not_observed_count: int
    elapsed_seconds: float
    unavailable: tuple[str, ...]
    cancelled: bool = False


OUI_PREFIXES = {
    "00155D": "Microsoft",
    "001B21": "Intel",
    "005056": "VMware",
    "001C42": "Parallels",
    "000C29": "VMware",
    "001E58": "D-Link",
    "18E829": "Ubiquiti",
    "FCE33C": "Huawei",
    "DCA632": "Raspberry Pi",
    "B827EB": "Raspberry Pi",
    "3C22FB": "Apple",
    "F0F61C": "Apple",
}


def manufacturer_for_mac(mac_address: str | None) -> str | None:
    if not mac_address:
        return None
    prefix = mac_address.upper().replace("-", "").replace(":", "").replace(".", "")[:6]
    return OUI_PREFIXES.get(prefix)


def get_local_ipv4_networks(
    interface_name: str | None = None,
) -> tuple[ipaddress.IPv4Network, ...]:
    networks: list[ipaddress.IPv4Network] = []
    for name, addresses in psutil.net_if_addrs().items():
        if interface_name and name != interface_name:
            continue
        for address in addresses:
            if address.family == 2 and address.address and address.netmask:
                try:
                    network = ipaddress.IPv4Network(
                        f"{address.address}/{address.netmask}",
                        strict=False,
                    )
                    if not network.is_loopback and network not in networks:
                        networks.append(network)
                except ipaddress.AddressValueError:
                    continue
    return tuple(networks)


def get_arp_table() -> dict[str, str]:
    if os.name != "nt":
        return {}
    try:
        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}

    entries: dict[str, str] = {}
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) >= 2:
            ip_candidate, mac_candidate = columns[0], columns[1]
            try:
                ipaddress.IPv4Address(ip_candidate)
            except ipaddress.AddressValueError:
                continue
            mac = mac_candidate.strip()
            compact = mac.replace("-", "").replace(":", "")
            if len(compact) != 12:
                continue
            entries[ip_candidate] = mac.lower()
    return entries


def _ping_host(ip_address: str, timeout_seconds: float) -> bool:
    if os.name == "nt":
        command = ["ping", "-n", "1", "-w", str(int(timeout_seconds * 1000)), ip_address]
    else:
        command = ["ping", "-c", "1", "-W", str(max(1, int(timeout_seconds))), ip_address]
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds + 2,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def discover_network(
    cidr: str,
    timeout_seconds: float = 0.5,
    max_workers: int = 32,
    cancel_check: Callable[[], bool] | None = None,
) -> DiscoveryResult:
    started = time.perf_counter()
    unavailable: list[str] = []
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid local IPv4 CIDR: {exc}") from exc

    if network.prefixlen < 22:
        raise ValueError(
            "NETFORGE limits discovery to at most 1024 addresses (/22 or smaller)."
        )
    if network.is_private is False:
        raise ValueError("External/public discovery is not allowed.")
    if timeout_seconds <= 0 or timeout_seconds > 5:
        raise ValueError("Timeout must be between 0 and 5 seconds.")
    if max_workers < 1 or max_workers > 64:
        raise ValueError("Concurrency must be between 1 and 64.")

    arp_entries = get_arp_table()
    hosts = tuple(network.hosts())
    devices: list[DiscoveredDevice] = []
    observed_count = 0
    cancelled = False

    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="netforge") as pool:
        futures = {
            pool.submit(_ping_host, str(ip), timeout_seconds): str(ip)
            for ip in hosts
        }
        for future in as_completed(futures):
            if cancel_check and cancel_check():
                cancelled = True
                for pending in futures:
                    pending.cancel()
                break
            ip_address = futures[future]
            try:
                observed = future.result()
            except Exception:
                observed = False
                unavailable.append(f"probe failed: {ip_address}")

            if observed:
                observed_count += 1
                mac_address = arp_entries.get(ip_address)
                if mac_address:
                    mac_address = mac_address.lower()
                hostname = None
                try:
                    hostname = socket.gethostbyaddr(ip_address)[0]
                except (socket.herror, socket.gaierror, OSError, TimeoutError):
                    pass
                observed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
                devices.append(
                    DiscoveredDevice(
                        ip_address=ip_address,
                        mac_address=mac_address,
                        hostname=hostname,
                        manufacturer=manufacturer_for_mac(mac_address),
                        observation="observed",
                        observed_at=observed_at,
                        source="ARP table + ICMP echo" if mac_address else "ICMP echo",
                    )
                )

    devices.sort(key=lambda item: ipaddress.IPv4Address(item.ip_address))
    not_observed_count = len(hosts) - observed_count
    if not devices:
        unavailable.append("No responding hosts were observed")

    return DiscoveryResult(
        cidr=str(network),
        devices=tuple(devices),
        observed_count=observed_count,
        not_observed_count=max(0, not_observed_count),
        elapsed_seconds=round(time.perf_counter() - started, 4),
        unavailable=tuple(dict.fromkeys(unavailable)),
        cancelled=cancelled,
    )
