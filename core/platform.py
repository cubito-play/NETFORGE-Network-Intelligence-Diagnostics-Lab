"""Read-only platform and machine information."""

from dataclasses import dataclass
import os
import platform
import sys
from typing import Any

import psutil

from core.permissions import is_administrator


@dataclass(frozen=True)
class MachineInfo:
    os_name: str
    os_release: str
    os_version: str
    architecture: str
    hostname: str
    python_version: str
    cpu_count: int
    memory_gib: float
    administrator: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "os_name": self.os_name,
            "os_release": self.os_release,
            "os_version": self.os_version,
            "architecture": self.architecture,
            "hostname": self.hostname,
            "python_version": self.python_version,
            "cpu_count": self.cpu_count,
            "memory_gib": round(self.memory_gib, 2),
            "administrator": self.administrator,
        }


def get_machine_info() -> MachineInfo:
    memory_gib = psutil.virtual_memory().total / (1024**3)
    return MachineInfo(
        os_name=platform.system() or "Unknown",
        os_release=platform.release() or "Unknown",
        os_version=platform.version() or "Unknown",
        architecture=platform.machine() or "Unknown",
        hostname=platform.node() or "Unknown",
        python_version=sys.version.split()[0],
        cpu_count=psutil.cpu_count(logical=True) or 1,
        memory_gib=memory_gib,
        administrator=is_administrator(),
    )
