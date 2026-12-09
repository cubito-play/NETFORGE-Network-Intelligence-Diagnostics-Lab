"""IP address and subnet analysis using the standard library."""

from dataclasses import dataclass
import ipaddress
from typing import Literal


@dataclass(frozen=True)
class IPAnalysis:
    value: str
    version: int
    compressed: str
    exploded: str
    reverse_pointer: str
    private: bool
    global_address: bool
    loopback: bool
    link_local: bool
    multicast: bool
    reserved: bool
    unspecified: bool
    classification: tuple[str, ...]
    source: str = "Python ipaddress"


@dataclass(frozen=True)
class SubnetAnalysis:
    cidr: str
    version: int
    network_address: str
    broadcast_address: str | None
    netmask: str
    hostmask: str
    prefix_length: int
    total_addresses: int
    usable_addresses: int
    first_host: str | None
    last_host: str | None
    is_private: bool
    source: str = "Python ipaddress"


@dataclass(frozen=True)
class SubnetComparison:
    first: str
    second: str
    overlap: bool
    contains_first_in_second: bool
    contains_second_in_first: bool
    adjacent: bool


def analyze_ip(value: str) -> IPAnalysis:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {value}") from exc

    properties: list[str] = []
    checks = {
        "private": address.is_private,
        "global": address.is_global,
        "loopback": address.is_loopback,
        "link-local": address.is_link_local,
        "multicast": address.is_multicast,
        "reserved": address.is_reserved,
        "unspecified": address.is_unspecified,
    }
    properties.extend(name for name, active in checks.items() if active)
    if not properties:
        properties.append("public-or-unclassified")

    exploded = address.exploded
    reverse_pointer = address.reverse_pointer
    return IPAnalysis(
        value=value,
        version=address.version,
        compressed=address.compressed,
        exploded=exploded,
        reverse_pointer=reverse_pointer,
        private=address.is_private,
        global_address=address.is_global,
        loopback=address.is_loopback,
        link_local=address.is_link_local,
        multicast=address.is_multicast,
        reserved=address.is_reserved,
        unspecified=address.is_unspecified,
        classification=tuple(properties),
    )


def analyze_subnet(cidr: str) -> SubnetAnalysis:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid network CIDR: {cidr}") from exc

    if network.version == 4:
        usable = max(0, network.num_addresses - 2)
        first_host = str(network[1]) if usable else None
        last_host = str(network[-2]) if usable else None
        broadcast = str(network.broadcast_address)
    else:
        usable = network.num_addresses
        first_host = str(network[0]) if usable else None
        last_host = str(network[-1]) if usable else None
        broadcast = None

    return SubnetAnalysis(
        cidr=str(network),
        version=network.version,
        network_address=str(network.network_address),
        broadcast_address=broadcast,
        netmask=str(network.netmask),
        hostmask=str(network.hostmask),
        prefix_length=network.prefixlen,
        total_addresses=network.num_addresses,
        usable_addresses=usable,
        first_host=first_host,
        last_host=last_host,
        is_private=network.is_private,
    )


def ip_in_subnet(address: str, cidr: str) -> bool:
    try:
        parsed_address = ipaddress.ip_address(address)
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid address or network: {exc}") from exc
    if parsed_address.version != network.version:
        return False
    return parsed_address in network


def compare_subnets(first: str, second: str) -> SubnetComparison:
    try:
        first_network = ipaddress.ip_network(first, strict=False)
        second_network = ipaddress.ip_network(second, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid network CIDR: {exc}") from exc

    if first_network.version != second_network.version:
        return SubnetComparison(
            first=str(first_network),
            second=str(second_network),
            overlap=False,
            contains_first_in_second=False,
            contains_second_in_first=False,
            adjacent=False,
        )

    overlap = first_network.overlaps(second_network)
    adjacent = (
        first_network.broadcast_address + 1 == second_network.network_address
        if overlap is False
        else False
    )
    try:
        adjacent = adjacent or (
            second_network.broadcast_address + 1
            == first_network.network_address
        )
    except OverflowError:
        pass

    return SubnetComparison(
        first=str(first_network),
        second=str(second_network),
        overlap=overlap,
        contains_first_in_second=second_network.supernet_of(first_network),
        contains_second_in_first=first_network.supernet_of(second_network),
        adjacent=adjacent,
    )
