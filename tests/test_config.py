from pathlib import Path

from core.config import ConfigManager, NetforgeConfig


def test_config_uses_defaults(tmp_path: Path) -> None:
    manager = ConfigManager(tmp_path)
    config = manager.load()

    assert isinstance(config, NetforgeConfig)
    assert config.app_name == "NETFORGE"
    assert config.data_dir == tmp_path


def test_config_round_trip(tmp_path: Path) -> None:
    manager = ConfigManager(tmp_path)
    original = NetforgeConfig(data_dir=tmp_path, log_level="DEBUG")

    manager.save(original)
    loaded = manager.load()

    assert loaded == original
