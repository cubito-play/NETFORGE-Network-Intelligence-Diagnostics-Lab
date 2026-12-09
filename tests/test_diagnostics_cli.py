from typer.testing import CliRunner

import cli.commands as commands
from cli.app import app
from modules.diagnostics.models import PingResult, PingSample


runner = CliRunner()


def test_ping_cli_renders_measured_result(monkeypatch) -> None:
    monkeypatch.setattr(
        commands,
        "ping_target",
        lambda *args, **kwargs: PingResult(
            target="192.0.2.1",
            samples=(PingSample(1, "reply", 12.0, "12 ms", ""),),
            sent_count=1,
            received_count=1,
            packet_loss_percent=0.0,
            minimum_ms=12.0,
            maximum_ms=12.0,
            average_ms=12.0,
            jitter_ms=None,
            elapsed_seconds=0.01,
            status="success",
            source="controlled test result",
        ),
    )
    result = runner.invoke(app, ["diagnostics", "ping", "192.0.2.1", "--count", "1"])
    assert result.exit_code == 0
    assert "Ping Summary" in result.stdout
    assert "controlled test result" in result.stdout


def test_diagnostics_help_lists_implemented_commands() -> None:
    result = runner.invoke(app, ["diagnostics", "--help"])
    assert result.exit_code == 0
    assert "ping" in result.stdout
    assert "trace" in result.stdout
    assert "gateway" in result.stdout
    assert "dns" in result.stdout
