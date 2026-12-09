"""Exception hierarchy for NETFORGE."""


class NetforgeError(Exception):
    """Base exception for expected NETFORGE errors."""


class ConfigurationError(NetforgeError):
    """Invalid or unavailable configuration."""


class PlatformError(NetforgeError):
    """A platform operation could not be completed."""


class PermissionRequiredError(NetforgeError):
    """An operation requires privileges that are not available."""
