"""The comparison: given a manifest and listings, the findings are exactly
the newer and the unavailable releases, in a fixed order, and none when
nothing changed."""

from dataclasses import replace

import pytest
from platform_versions.findings import Change, Finding, compare
from platform_versions.labels import RunnerLabel
from platform_versions.listings import Listings, RustToolchains
from platform_versions.manifest import (
    AndroidEntry,
    AndroidMode,
    Bsd,
    BsdEntry,
    Distro,
    Expect,
    GlibcEntry,
    Manifest,
    MuslEntry,
    PlatformId,
    RunnerEntry,
)
from platform_versions.upstream.docker import DockerRelease
from platform_versions.upstream.runner_images import (
    Availability,
    RunnerImages,
)
from platform_versions.upstream.rust import Channel
from platform_versions.version import Version

# The musl target CI tests.
MUSL_TARGET = "x86_64-unknown-linux-musl"


def v(text: str) -> Version:
    """The version `text` writes."""
    return Version.parse(text)


def label(text: str) -> RunnerLabel:
    """The runner label `text` writes."""
    return RunnerLabel.parse(text)


def glibc(
    distro: Distro, version: str, tag: str, expect: Expect = Expect.PASS
) -> GlibcEntry:
    """A glibc entry."""
    return GlibcEntry(
        f"{distro.value} {version} ({tag})", distro, v(version), tag, expect
    )


# What CI tests in these tests.
MANIFEST = Manifest(
    glibc=(
        glibc(Distro.DEBIAN, "9", "stretch", Expect.LINK_FAIL),
        glibc(Distro.DEBIAN, "12", "bookworm"),
        glibc(Distro.UBUNTU, "22.04", "jammy"),
    ),
    musl=(MuslEntry("x86_64", MUSL_TARGET, label("ubuntu-24.04")),),
    android=(
        AndroidEntry("8.1", AndroidMode.LINK_FAIL, 27, None),
        AndroidEntry("9", AndroidMode.RUN, 28, 28),
        AndroidEntry("15", AndroidMode.RUN, 28, 35),
    ),
    macos=(
        RunnerEntry("macOS 15", label("macos-15")),
        RunnerEntry("macOS 15 Intel", label("macos-15-intel")),
    ),
    windows=(
        RunnerEntry("Windows Server 2022", label("windows-2022")),
        RunnerEntry("Windows 11 arm64", label("windows-11-arm")),
    ),
    bsd=(
        BsdEntry("FreeBSD 14.5", Bsd.FREEBSD, v("14.5")),
        BsdEntry("DragonFly BSD 6.4", Bsd.DRAGONFLY, v("6.4")),
    ),
)

# Exactly what CI tests is available upstream, nothing newer.
UNCHANGED = Listings(
    docker=(
        DockerRelease("bookworm", Distro.DEBIAN, v("12")),
        DockerRelease("jammy", Distro.UBUNTU, v("22.04")),
    ),
    runners=RunnerImages(
        {
            label(text): Availability.AVAILABLE
            for text in (
                "ubuntu-24.04",
                "macos-15",
                "macos-15-intel",
                "windows-2022",
                "windows-11-arm",
            )
        }
    ),
    bsd={
        Bsd.FREEBSD: frozenset({v("14.4"), v("14.5")}),
        Bsd.DRAGONFLY: frozenset({v("6.4.0"), v("6.4.2")}),
    },
    android_apis=frozenset({27, 28, 35}),
    rust=RustToolchains(
        pinned=Channel(v("1.100.0"), frozenset({MUSL_TARGET})),
        pinned_musl=v("1.2.5"),
        stable=Channel(v("1.100.0"), frozenset({MUSL_TARGET})),
        stable_musl=v("1.2.5"),
    ),
)

# Everything changed upstream at once.
CHANGED = Listings(
    docker=(
        DockerRelease("trixie", Distro.DEBIAN, v("13")),
        DockerRelease("jammy", Distro.UBUNTU, v("22.04")),
        DockerRelease("noble", Distro.UBUNTU, v("24.04")),
    ),
    runners=RunnerImages(
        {
            label("ubuntu-24.04"): Availability.DEPRECATED,
            label("ubuntu-26.04"): Availability.AVAILABLE,
            label("macos-15"): Availability.AVAILABLE,
            label("macos-26"): Availability.AVAILABLE,
            label("macos-26-intel"): Availability.DEPRECATED,
            label("windows-2025"): Availability.AVAILABLE,
            label("windows-11-arm"): Availability.AVAILABLE,
        }
    ),
    bsd={
        Bsd.FREEBSD: frozenset({v("14.5"), v("15.0")}),
        Bsd.DRAGONFLY: frozenset({v("6.2.2"), v("7.0.0")}),
    },
    android_apis=frozenset({28, 36}),
    rust=RustToolchains(
        pinned=Channel(v("1.100.0"), frozenset()),
        pinned_musl=v("1.2.5"),
        stable=Channel(v("1.101.0"), frozenset({MUSL_TARGET})),
        stable_musl=v("1.2.6"),
    ),
)


def finding(change: Change, platform: PlatformId, text: str) -> Finding:
    """A finding."""
    return Finding(change, platform, text)


NEWER = Change.NEWER
GONE = Change.UNAVAILABLE

# What `CHANGED` finds against `MANIFEST`, in the report's order.
EXPECTED = (
    finding(
        GONE,
        PlatformId.GLIBC,
        "Debian 12 (bookworm) (`buildpack-deps:bookworm` no longer maintained)",
    ),
    finding(NEWER, PlatformId.GLIBC, "Debian 13 (`buildpack-deps:trixie`)"),
    finding(NEWER, PlatformId.GLIBC, "Ubuntu 24.04 (`buildpack-deps:noble`)"),
    finding(
        GONE,
        PlatformId.MUSL,
        "`x86_64-unknown-linux-musl` (not shipped by Rust 1.100.0)",
    ),
    finding(
        NEWER,
        PlatformId.MUSL,
        "musl 1.2.6 (bundled by Rust 1.101.0; the pinned 1.100.0 bundles "
        "1.2.5)",
    ),
    finding(NEWER, PlatformId.MUSL, "runner `ubuntu-26.04`"),
    finding(GONE, PlatformId.MUSL, "x86_64 (`ubuntu-24.04` deprecated)"),
    finding(
        GONE,
        PlatformId.ANDROID,
        "API level 35 (no default x86_64 system image)",
    ),
    finding(
        NEWER, PlatformId.ANDROID, "API level 36 (default x86_64 system image)"
    ),
    finding(
        GONE, PlatformId.MACOS, "macOS 15 Intel (`macos-15-intel` missing)"
    ),
    finding(NEWER, PlatformId.MACOS, "runner `macos-26`"),
    finding(
        GONE,
        PlatformId.WINDOWS,
        "Windows Server 2022 (`windows-2022` missing)",
    ),
    finding(NEWER, PlatformId.WINDOWS, "runner `windows-2025`"),
    finding(
        GONE,
        PlatformId.BSD,
        "DragonFly BSD 6.4 (not supported by the pinned dragonflybsd-vm)",
    ),
    finding(NEWER, PlatformId.BSD, "dragonflybsd 7.0.0"),
    finding(NEWER, PlatformId.BSD, "freebsd 15.0"),
)


def test_nothing_changed_finds_nothing() -> None:
    assert compare(MANIFEST, UNCHANGED) == ()


def test_every_change_is_found_exactly() -> None:
    assert compare(MANIFEST, CHANGED) == EXPECTED


def test_the_order_does_not_depend_on_the_listings_order() -> None:
    shuffled = replace(CHANGED, docker=tuple(reversed(CHANGED.docker)))
    assert compare(MANIFEST, shuffled) == EXPECTED


def test_an_entry_below_the_minimum_may_be_unmaintained() -> None:
    # Debian 9 expects linking to fail: its image is unmaintained on
    # purpose, and is no finding.
    found = compare(MANIFEST, UNCHANGED)
    assert not any("stretch" in f.text for f in found)


def test_a_point_release_of_a_tested_release_is_not_newer() -> None:
    listings = replace(
        UNCHANGED,
        bsd={**UNCHANGED.bsd, Bsd.DRAGONFLY: frozenset({v("6.4.3")})},
    )
    assert compare(MANIFEST, listings) == ()


def test_labels_of_another_line_are_not_newer() -> None:
    # windows-2025 is not newer than windows-11-arm; macos-26-intel is
    # newer than macos-15-intel only.
    runners = dict(UNCHANGED.runners.labels)
    runners[label("macos-26-intel")] = Availability.AVAILABLE
    listings = replace(UNCHANGED, runners=RunnerImages(runners))
    assert compare(MANIFEST, listings) == (
        finding(NEWER, PlatformId.MACOS, "runner `macos-26-intel`"),
    )


@pytest.mark.parametrize(
    "manifest",
    [
        pytest.param(replace(MANIFEST, glibc=()), id="no-glibc"),
        pytest.param(replace(MANIFEST, android=()), id="no-android"),
        pytest.param(replace(MANIFEST, musl=()), id="no-musl"),
        pytest.param(replace(MANIFEST, bsd=()), id="no-bsd"),
    ],
)
def test_a_family_the_manifest_does_not_test_is_not_compared(
    manifest: Manifest,
) -> None:
    family = {f.platform for f in compare(MANIFEST, CHANGED)} - {
        f.platform for f in compare(manifest, CHANGED)
    }
    assert family
    assert all(f in EXPECTED for f in compare(manifest, CHANGED))
