"""Application engine coordinating configuration and shared services."""

from pathlib import Path
from typing import Any

from core.config import ConfigManager, NetforgeConfig
from core.logger import configure_logging
from core.platform import get_machine_info


class NetforgeEngine:
    def __init__(self, data_dir: Path | None = None) -> None:
        self.config_manager = ConfigManager(data_dir)
        self.config = self.config_manager.load()
        self.logger = configure_logging(
            self.config.data_dir,
            self.config.log_level,
        )

    def machine_info(self) -> dict[str, Any]:
        return get_machine_info().as_dict()
