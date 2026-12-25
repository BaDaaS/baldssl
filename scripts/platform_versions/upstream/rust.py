"""The Rust toolchains: the pinned one (`rust-toolchain.toml`) and the
latest stable. Their channel manifests list the targets each ships, and the
musl each bundles is in its source tree's `musl.sh`."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ..errors import ManifestError, UpstreamError, VersionError
from ..fetch import RAW, Fetcher
from ..version import Version

# The pinned toolchain's file, from the repository's root.
TOOLCHAIN = Path(__file__).resolve().parents[3] / "rust-toolchain.toml"
# Where the channel manifests are published.
DIST = "https://static.rust-lang.org/dist"
# The script that builds the musl a toolchain bundles, in its source tree.
MUSL_SCRIPT = "src/ci/docker/scripts/musl.sh"
# The script's musl version, `MUSL=musl-1.2.5`.
MUSL = re.compile(r"(?m)^MUSL=musl-(\d+(?:\.\d+)+)\s*$")
# The arcs of a numbered release, 1.100.0.
RELEASE_ARCS = 3


@dataclass(frozen=True)
class Channel:
    """A toolchain's channel manifest: its version and the targets whose
    standard library it ships."""

    version: Version
    targets: frozenset[str]


def pinned_toolchain(toml: str) -> Version:
    """The release `rust-toolchain.toml` pins.

    Raises `ManifestError` for a channel that is not a numbered release
    (`stable` would move under the monitor).
    """
    try:
        channel = tomllib.loads(toml)["toolchain"]["channel"]
        version = Version.parse(channel)
    except (tomllib.TOMLDecodeError, KeyError, TypeError, VersionError) as e:
        raise ManifestError(f"rust-toolchain.toml: {e!r}") from None
    if len(version.arcs) != RELEASE_ARCS:
        raise ManifestError(f"rust-toolchain.toml: {version} is not x.y.z")
    return version


def channel(toml: str) -> Channel:
    """The version and the available targets of a channel manifest.

    Raises `UpstreamError` for a manifest of another shape.
    """
    try:
        rust = tomllib.loads(toml)["pkg"]
        version = Version.parse(rust["rust"]["version"].split()[0])
        targets = frozenset(
            name
            for name, info in rust["rust-std"]["target"].items()
            if info["available"] is True
        )
    except (
        tomllib.TOMLDecodeError,
        KeyError,
        TypeError,
        AttributeError,
        VersionError,
    ) as e:
        raise UpstreamError(f"Rust channel manifest: {e!r}") from None
    if not targets:
        raise UpstreamError("Rust channel manifest: no target")
    return Channel(version, targets)


def musl_bundle(script: str) -> Version:
    """The musl version `musl.sh` builds.

    Raises `UpstreamError` when the script names none.
    """
    found = MUSL.search(script)
    if found is None:
        raise UpstreamError("musl.sh: no musl version")
    return Version.parse(found.group(1))


class RustSource:
    """The channel manifests and the musl scripts."""

    def __init__(self, fetcher: Fetcher) -> None:
        self.fetcher = fetcher

    def stable(self) -> Channel:
        """The latest stable toolchain."""
        return channel(self.fetcher.text(f"{DIST}/channel-rust-stable.toml"))

    def release(self, version: Version) -> Channel:
        """The toolchain of a numbered release."""
        return channel(self.fetcher.text(f"{DIST}/channel-rust-{version}.toml"))

    def musl(self, version: Version) -> Version:
        """The musl the toolchain of `version` bundles."""
        url = f"{RAW}/rust-lang/rust/{version}/{MUSL_SCRIPT}"
        return musl_bundle(self.fetcher.text(url))
