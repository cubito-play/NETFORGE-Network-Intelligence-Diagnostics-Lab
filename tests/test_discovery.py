import modules.discovery as discovery


def test_discovery_without_devices(monkeypatch) -> None:
    monkeypatch.setattr(discovery, "get_arp_table", lambda: {})
    monkeypatch.setattr(discovery, "_ping_host", lambda *args: False)
    result = discovery.discover_network("192.0.2.0/30", timeout_seconds=0.1)
    assert result.observed_count == 0
    assert result.devices == ()
    assert "No responding hosts" in " ".join(result.unavailable)


def test_discovery_partial_realistic_result(monkeypatch) -> None:
    monkeypatch.setattr(
        discovery,
        "get_arp_table",
        lambda: {"192.0.2.1": "dca632112233"},
    )
    monkeypatch.setattr(
        discovery,
        "_ping_host",
        lambda ip, timeout: ip == "192.0.2.1",
    )
    result = discovery.discover_network("192.0.2.0/30", timeout_seconds=0.1)
    assert result.observed_count == 1
    assert len(result.devices) == 1
    assert result.devices[0].manufacturer == "Raspberry Pi"


def test_discovery_rejects_external_network() -> None:
    try:
        discovery.discover_network("8.8.8.0/30")
        assert False
    except ValueError as exc:
        assert "External/public" in str(exc)


def test_discovery_can_cancel(monkeypatch) -> None:
    monkeypatch.setattr(discovery, "get_arp_table", lambda: {})
    monkeypatch.setattr(discovery, "_ping_host", lambda *args: False)
    result = discovery.discover_network(
        "192.0.2.0/30",
        timeout_seconds=0.1,
        cancel_check=lambda: True,
    )
    assert result.cancelled
