import json

from typer.testing import CliRunner

import cli.commands as commands
from cli.app import app
from modules.connections import (
    ConnectionInventory,
    ConnectionRecord,
)


runner = CliRunner()


def _inventory() -> ConnectionInventory:
    record = ConnectionRecord(
        protocol="TCP",
        local_address="127.0.0.1",
        local_port=50000,
        remote_address="127.0.0.1",
        remote_port=443,
        state="ESTABLISHED",
        pid=123,
        process_name="test-process",
        local_endpoint_status="observed",
        remote_endpoint_status="observed",
        state_status="observed",
        process_info_status="available",
        process_error=None,
    )
    return ConnectionInventory(
        connections=(record,),
        total_matches=1,
        limit=100,
        offset=0,
        status="complete",
        errors=(),
        elapsed_seconds=0.01,
    )


def test_connections_group_is_registered() -> None:
    result = runner.invoke(app, ["connections", "--help"])
    assert result.exit_code == 0
    for command in ("list", "listening", "process", "stats"):
        assert command in result.stdout


def test_connections_list_json_is_valid_json_without_banner(monkeypatch) -> None:
    monkeypatch.setattr(commands, "collect_connections", lambda **kwargs: _inventory())
    result = runner.invoke(app, ["connections", "list", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["status"] == "complete"
    assert payload["connections"][0]["process_name"] == "test-process"
    assert payload["filters"] is None


def test_process_json_outputs_grouped_processes(monkeypatch) -> None:
    monkeypatch.setattr(commands, "collect_connections", lambda **kwargs: _inventory())
    result = runner.invoke(app, ["connections", "process", "--json", "--limit", "1"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["processes"][0]["process_name"] == "test-process"
    assert payload["total_processes"] == 1
    assert payload["limit"] == 1


def test_stats_json_includes_observed_statistics(monkeypatch) -> None:
    monkeypatch.setattr(commands, "collect_connections", lambda **kwargs: _inventory())
    result = runner.invoke(app, ["connections", "stats", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["statistics"]["total_connections"] == 1
    assert payload["statistics"]["protocol_counts"] == {"TCP": 1}
    assert payload["analysis_complete"] is True


def test_connections_list_combines_filter_parameters(monkeypatch) -> None:
    observed = {}

    def collect(**kwargs):
        observed.update(kwargs)
        return _inventory()

    monkeypatch.setattr(commands, "collect_connections", collect)
    result = runner.invoke(
        app,
        [
            "connections",
            "list",
            "--local-ip",
            "127.0.0.1",
            "--remote-ip",
            "127.0.0.1",
            "--local-port",
            "50000",
            "--remote-port",
            "443",
            "--pid",
            "123",
            "--protocol",
            "tcp",
            "--state",
            "established",
        ],
    )
    assert result.exit_code == 0
    filter_values = observed["filters"]
    assert filter_values.local_ip == "127.0.0.1"
    assert filter_values.remote_ip == "127.0.0.1"
    assert filter_values.local_port == 50000
    assert filter_values.remote_port == 443
    assert filter_values.pid == 123
    assert filter_values.protocol == "tcp"
    assert filter_values.state == "established"


def test_connections_listening_forces_tcp_listen_filter(monkeypatch) -> None:
    observed = {}

    def collect(**kwargs):
        observed.update(kwargs)
        return _inventory()

    monkeypatch.setattr(commands, "collect_connections", collect)
    result = runner.invoke(app, ["connections", "listening", "--json"])
    assert result.exit_code == 0
    assert observed["filters"].protocol == "TCP"
    assert observed["filters"].state == "LISTEN"


def test_invalid_filter_returns_json_error(monkeypatch) -> None:
    result = runner.invoke(
        app,
        ["connections", "list", "--local-ip", "invalid", "--json"],
    )
    assert result.exit_code == 2
    payload = json.loads(result.stdout)
    assert payload["status"] == "error"
    assert "local_ip" in payload["error"]
