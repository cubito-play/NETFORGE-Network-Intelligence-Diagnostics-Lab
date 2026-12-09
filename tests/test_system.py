import modules.system as system


def test_interfaces_without_addresses(monkeypatch) -> None:
    monkeypatch.setattr(system.psutil, "net_if_addrs", lambda: {})
    monkeypatch.setattr(system.psutil, "net_if_stats", lambda: {})
    monkeypatch.setattr(system, "_windows_dns_servers", lambda: ())
    monkeypatch.setattr(system, "_windows_dhcp_servers", lambda: ())
    result = system.get_system_network_info()
    assert result.interfaces == ()
    assert "network interfaces" in result.unavailable
