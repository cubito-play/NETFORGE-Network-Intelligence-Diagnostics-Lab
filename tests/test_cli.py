from typer.testing import CliRunner

from cli.app import app


runner = CliRunner()


def test_root_command() -> None:
    result = runner.invoke(app)
    assert result.exit_code == 0
    assert "NETFORGE" in result.stdout


def test_system_info_command() -> None:
    result = runner.invoke(app, ["system", "info"])
    assert result.exit_code == 0
    assert "Machine Summary" in result.stdout


def test_future_module_is_clearly_marked() -> None:
    result = runner.invoke(app, ["network", "overview"])
    assert result.exit_code == 0
    assert "Local IPv4 Networks" in result.stdout or "No usable private" in result.stdout
