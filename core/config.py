"""Persistent and runtime configuration for NETFORGE."""

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any

from core.exceptions import ConfigurationError


@dataclass(frozen=True)
class NetforgeConfig:
    app_name: str = "NETFORGE"
    version: str = "0.1.0"
    log_level: str = "INFO"
    data_dir: Path = Path.home() / ".netforge"
    alert_rules: dict[str, dict[str, object]] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        values = asdict(self)
        values["data_dir"] = str(self.data_dir)
        return values


class ConfigManager:
    """Load and save the user configuration without storing credentials."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = data_dir or Path.home() / ".netforge"
        self.config_path = self.data_dir / "config.json"

    def load(self) -> NetforgeConfig:
        if not self.config_path.exists():
            return NetforgeConfig(data_dir=self.data_dir)

        try:
            values = json.loads(self.config_path.read_text(encoding="utf-8"))
            if not isinstance(values, dict):
                raise ValueError("configuration root must be a JSON object")
            alert_rules = values.get("alert_rules", {})
            if not isinstance(alert_rules, dict) or any(
                not isinstance(rule_id, str) or not isinstance(settings, dict)
                for rule_id, settings in alert_rules.items()
            ):
                raise ValueError("alert_rules must map rule IDs to JSON objects")
            return NetforgeConfig(
                app_name=str(values.get("app_name", "NETFORGE")),
                version=str(values.get("version", "0.1.0")),
                log_level=str(values.get("log_level", "INFO")),
                data_dir=Path(values.get("data_dir", str(self.data_dir))),
                alert_rules=alert_rules,
            )
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"Could not read configuration at {self.config_path}: {exc}"
            ) from exc

    def save(self, config: NetforgeConfig) -> None:
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(
                json.dumps(config.as_dict(), indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError as exc:
            raise ConfigurationError(
                f"Could not write configuration at {self.config_path}: {exc}"
            ) from exc
