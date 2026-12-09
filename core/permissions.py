"""Administrative privilege detection."""

import ctypes
import os
from enum import Enum


class PermissionLevel(str, Enum):
    ADMINISTRATOR = "Administrator"
    STANDARD = "Standard user"


def is_administrator() -> bool:
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def permission_level() -> PermissionLevel:
    return (
        PermissionLevel.ADMINISTRATOR
        if is_administrator()
        else PermissionLevel.STANDARD
    )
