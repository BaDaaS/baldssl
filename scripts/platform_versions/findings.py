"""The comparison: what upstream offers against what the manifest tests.

Each family's comparison is a `Comparison`, a pure function of the manifest
and the listings, so a test gives both as fixtures and checks the findings
exactly. `COMPARISONS` lists one per family, and `compare` takes the union
of their findings, in a fixed order: the same inputs give the same report,
which is what lets a run with nothing new leave the open issue as it is.

A finding is `NEWER` (a release past the newest one tested, in the same
line) or `UNAVAILABLE` (a release tested that upstream no longer offers).
An entry that expects linking to fail is below the minimum on purpose, so
its age is not a finding.
"""

from __future__ import annotations

import abc
import enum
from collections.abc import Iterator
from dataclasses import dataclass
from typing import override

from .labels import Line, RunnerLabel
from .listings import Listings
from .manifest import Distro, Expect, GlibcEntry, Manifest, PlatformId
from .upstream.runner_images import Availability
from .version import Version


class Change(enum.Enum):
    """What a finding asks of `platforms.json`."""

    # A release to consider adding.
    NEWER = "newer"
    # A release to consider dropping.
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class Finding:
    """One change upstream, for one platform."""

    change: Change
    platform: PlatformId
    text: str

    def sort_key(self) -> tuple[int, str]:
        """The report's order: by platform, in the order of `PlatformId`,
        then by text."""
        return (list(PlatformId).index(self.platform), self.text)


class Comparison(abc.ABC):
    """One family's comparison."""

    @abc.abstractmethod
    def findings(
        self, manifest: Manifest, listings: Listings
    ) -> Iterator[Finding]:
        """What changed upstream for the family."""


class GlibcComparison(Comparison):
    """Debian and Ubuntu: a maintained release newer than the newest one
    tested of its distribution, and a tested release no longer maintained."""

    @override
    def findings(
        self, manifest: Manifest, listings: Listings
    ) -> Iterator[Finding]:
        maintained = {release.tag for release in listings.docker}
        for distro in Distro:
            tested = [e for e in manifest.glibc if e.distro is distro]
            if not tested:
                continue
            newest = max(entry.version for entry in tested)
            for release in listings.docker:
                if release.distro is distro and release.version > newest:
                    yield Finding(
                        Change.NEWER,
                        PlatformId.GLIBC,
                        f"{distro.value} {release.version} "
                        f"(`buildpack-deps:{release.tag}`)",
                    )
            for entry in tested:
                if self.ages(entry) and entry.tag not in maintained:
                    yield Finding(
                        Change.UNAVAILABLE,
                        PlatformId.GLIBC,
                        f"{entry.name} (`buildpack-deps:{entry.tag}` no "
                        "longer maintained)",
                    )

    @staticmethod
    def ages(entry: GlibcEntry) -> bool:
        """Whether the entry's release must stay maintained: not one below
        the minimum, kept to show that linking fails."""
        match entry.expect:
            case Expect.PASS:
                return True
            case Expect.LINK_FAIL:
                return False


class RunnerComparison(Comparison):
    """The GitHub runners of the macOS, Windows and musl entries: a label
    deprecated or gone, and an available label newer than the newest one
    tested of its line."""

    @override
    def findings(
        self, manifest: Manifest, listings: Listings
    ) -> Iterator[Finding]:
        tested: list[tuple[PlatformId, str, RunnerLabel]] = [
            (PlatformId.MACOS, e.name, e.runner) for e in manifest.macos
        ]
        tested += [
            (PlatformId.WINDOWS, e.name, e.runner) for e in manifest.windows
        ]
        tested += [(PlatformId.MUSL, e.name, e.runner) for e in manifest.musl]
        for platform, name, label in tested:
            availability = listings.runners.availability(label)
            match availability:
                case Availability.AVAILABLE:
                    pass
                case Availability.DEPRECATED | Availability.MISSING:
                    yield Finding(
                        Change.UNAVAILABLE,
                        platform,
                        f"{name} (`{label}` {availability.value})",
                    )
        newest: dict[Line, tuple[PlatformId, Version]] = {}
        for platform, _, label in tested:
            known = newest.get(label.line)
            if known is None or label.version > known[1]:
                newest[label.line] = (platform, label.version)
        for label in listings.runners.available():
            line_opt = newest.get(label.line)
            if line_opt is not None and label.version > line_opt[1]:
                yield Finding(Change.NEWER, line_opt[0], f"runner `{label}`")


class MuslComparison(Comparison):
    """musl: a tested target the pinned toolchain no longer ships, and a
    newer musl in the latest stable toolchain."""

    @override
    def findings(
        self, manifest: Manifest, listings: Listings
    ) -> Iterator[Finding]:
        if not manifest.musl:
            return
        rust = listings.rust
        for entry in manifest.musl:
            if entry.target not in rust.pinned.targets:
                yield Finding(
                    Change.UNAVAILABLE,
                    PlatformId.MUSL,
                    f"`{entry.target}` (not shipped by Rust "
                    f"{rust.pinned.version})",
                )
        if rust.stable_musl > rust.pinned_musl:
            yield Finding(
                Change.NEWER,
                PlatformId.MUSL,
                f"musl {rust.stable_musl} (bundled by Rust "
                f"{rust.stable.version}; the pinned {rust.pinned.version} "
                f"bundles {rust.pinned_musl})",
            )


class AndroidComparison(Comparison):
    """Android: an API level newer than the newest emulator tested, and an
    emulator tested whose image is gone."""

    @override
    def findings(
        self, manifest: Manifest, listings: Listings
    ) -> Iterator[Finding]:
        tested = manifest.run_apis()
        if not tested:
            return
        newest = max(tested)
        for api in sorted(listings.android_apis):
            if api > newest:
                yield Finding(
                    Change.NEWER,
                    PlatformId.ANDROID,
                    f"API level {api} (default x86_64 system image)",
                )
        for api in sorted(tested - listings.android_apis):
            yield Finding(
                Change.UNAVAILABLE,
                PlatformId.ANDROID,
                f"API level {api} (no default x86_64 system image)",
            )


class BsdComparison(Comparison):
    """The BSDs: a release the pinned action supports, newer than every one
    tested and selected by none, and a tested release it no longer
    supports. A tested `6.4` selects any `6.4.x`."""

    @override
    def findings(
        self, manifest: Manifest, listings: Listings
    ) -> Iterator[Finding]:
        for os in manifest.bsds():
            tested = [entry for entry in manifest.bsd if entry.os is os]
            supported = listings.bsd[os]
            newest = max(entry.release for entry in tested)
            for release in sorted(supported):
                selected = any(e.release.selects(release) for e in tested)
                if not selected and release > newest:
                    yield Finding(
                        Change.NEWER, PlatformId.BSD, f"{os.value} {release}"
                    )
            for entry in tested:
                if not any(entry.release.selects(r) for r in supported):
                    yield Finding(
                        Change.UNAVAILABLE,
                        PlatformId.BSD,
                        f"{entry.name} (not supported by the pinned "
                        f"{os.value}-vm)",
                    )


# One comparison per family.
COMPARISONS: tuple[Comparison, ...] = (
    GlibcComparison(),
    RunnerComparison(),
    MuslComparison(),
    AndroidComparison(),
    BsdComparison(),
)


def compare(manifest: Manifest, listings: Listings) -> tuple[Finding, ...]:
    """Every finding, in the report's order, each once."""
    found = {
        finding
        for comparison in COMPARISONS
        for finding in comparison.findings(manifest, listings)
    }
    return tuple(sorted(found, key=Finding.sort_key))
