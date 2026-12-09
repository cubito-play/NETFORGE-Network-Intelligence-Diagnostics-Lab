"""Logging setup for NETFORGE."""

import logging
from pathlib import Path


def configure_logging(
    data_dir: Path,
    level: str = "INFO",
) -> logging.Logger:
    data_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("netforge")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    if not any(isinstance(handler, logging.FileHandler) for handler in logger.handlers):
        handler = logging.FileHandler(data_dir / "netforge.log", encoding="utf-8")
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s %(levelname)s %(name)s %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        logger.addHandler(handler)

    logger.propagate = False
    return logger
