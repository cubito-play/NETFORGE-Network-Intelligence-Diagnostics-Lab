import pytest

from modules.ip import analyze_ip, analyze_subnet, compare_subnets, ip_in_subnet


def test_analyze_ipv4() -> None:
    result = analyze_ip("192.168.1.10")
    assert result.version == 4
    assert result.private
    assert not result.loopback
    assert "private" in result.classification


def test_analyze_ipv6_loopback() -> None:
    result = analyze_ip("::1")
    assert result.version == 6
    assert result.loopback
    assert result.exploded == "0000:0000:0000:0000:0000:0000:0000:0001"


def test_subnet_calculation() -> None:
    result = analyze_subnet("192.168.1.129/24")
    assert result.cidr == "192.168.1.0/24"
    assert result.netmask == "255.255.255.0"
    assert result.broadcast_address == "192.168.1.255"
    assert result.total_addresses == 256
    assert result.usable_addresses == 254


def test_subnet_contains_address() -> None:
    assert ip_in_subnet("192.168.1.200", "192.168.1.0/24")
    assert not ip_in_subnet("192.168.2.1", "192.168.1.0/24")


def test_subnet_comparison_overlap_and_separation() -> None:
    overlapping = compare_subnets("10.0.0.0/16", "10.0.1.0/24")
    separate = compare_subnets("192.168.1.0/24", "192.168.2.0/24")
    assert overlapping.overlap
    assert overlapping.contains_second_in_first
    assert not separate.overlap
    assert separate.adjacent


def test_invalid_address_and_subnet() -> None:
    with pytest.raises(ValueError, match="Invalid IP"):
        analyze_ip("999.1.1.1")
    with pytest.raises(ValueError, match="Invalid network"):
        analyze_subnet("not-a-cidr")
