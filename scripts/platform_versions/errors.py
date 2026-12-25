"""Why the monitor stops: a manifest it cannot read, or an upstream it cannot
fetch or parse. Each is an error, never an empty report."""


class MonitorError(Exception):
    """A reason the monitor cannot report."""


class VersionError(MonitorError):
    """Text that is not a version."""


class ManifestError(MonitorError):
    """`platforms.json` does not have the shape the monitor reads."""


class UpstreamError(MonitorError):
    """An upstream listing that cannot be fetched or parsed."""
