"""The laws of `Version` and `RunnerLabel`."""

import pytest
from platform_versions.errors import ManifestError, VersionError
from platform_versions.labels import Family, Line, RunnerLabel, Variant
from platform_versions.version import Version

# Versions in increasing order, each newer than the one before.
ASCENDING = ["6.4", "6.4.0", "6.4.2", "6.9", "6.10", "7", "24.04", "26.10"]


def test_versions_order_as_numbers() -> None:
    versions = [Version.parse(text) for text in ASCENDING]
    descending = versions[::-1]
    assert sorted(descending) == versions
    assert max(versions) == Version.parse("26.10")


def test_a_version_prints_as_written_and_compares_as_numbers() -> None:
    padded = Version.parse("24.04")
    assert str(padded) == "24.04"
    assert padded == Version.parse("24.4")
    assert hash(padded) == hash(Version.parse("24.4"))


@pytest.mark.parametrize("text", ["", "1.", ".1", "1..2", "v1", "1.2a", "-1"])
def test_anything_else_is_not_a_version(text: str) -> None:
    with pytest.raises(VersionError):
        Version.parse(text)


def test_a_release_selects_its_point_releases_only() -> None:
    release = Version.parse("6.4")
    assert release.selects(Version.parse("6.4"))
    assert release.selects(Version.parse("6.4.2"))
    assert not release.selects(Version.parse("6.40"))
    assert not release.selects(Version.parse("6"))
    # A prefix is never newer than what it selects.
    for text in ASCENDING:
        other = Version.parse(text)
        if release.selects(other):
            assert release <= other


@pytest.mark.parametrize(
    "text",
    [
        "macos-15",
        "macos-15-intel",
        "windows-2025",
        "windows-11-arm",
        "ubuntu-24.04",
        "ubuntu-24.04-arm",
    ],
)
def test_a_label_prints_as_it_parses(text: str) -> None:
    assert str(RunnerLabel.parse(text)) == text


def test_labels_compare_within_one_family_and_variant() -> None:
    server = RunnerLabel.parse("windows-2025")
    arm = RunnerLabel.parse("windows-11-arm")
    assert server.line == Line(Family.WINDOWS, Variant.NATIVE)
    assert arm.line == Line(Family.WINDOWS, Variant.ARM)
    assert server.line != arm.line


@pytest.mark.parametrize(
    "text", ["ubuntu-latest", "macos", "linux-24.04", "macos-15-m1", ""]
)
def test_a_label_of_no_family_and_version_is_refused(text: str) -> None:
    assert RunnerLabel.parse_opt(text) is None
    with pytest.raises(ManifestError):
        RunnerLabel.parse(text)
