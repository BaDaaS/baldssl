"""`platforms.json`, decoded into types: the repository's own file, and each
shape the decoding refuses."""

import copy
from typing import Any

import pytest
from platform_versions.errors import ManifestError
from platform_versions.labels import RunnerLabel
from platform_versions.manifest import (
    AndroidMode,
    Bsd,
    Distro,
    Expect,
    Manifest,
)
from platform_versions.version import Version

# One entry of each platform.
SMALL: dict[str, Any] = {
    "platforms": [
        {
            "id": "glibc",
            "versions": [
                {
                    "name": "Debian 12 (bookworm)",
                    "image": "buildpack-deps:bookworm",
                    "expect": "pass",
                }
            ],
        },
        {
            "id": "musl",
            "versions": [
                {
                    "name": "x86_64",
                    "target": "x86_64-unknown-linux-musl",
                    "runner": "ubuntu-24.04",
                }
            ],
        },
        {
            "id": "android",
            "versions": [
                {"name": "8.1", "mode": "link-fail", "api": 27},
                {"name": "15", "mode": "run", "api": 28, "run_api": 35},
            ],
        },
        {"id": "macos", "versions": [{"name": "15", "runner": "macos-15"}]},
        {
            "id": "windows",
            "versions": [{"name": "2025", "runner": "windows-2025"}],
        },
        {
            "id": "bsd",
            "versions": [
                {"name": "OpenBSD 8.0", "os": "openbsd", "release": "8.0"}
            ],
        },
    ]
}


def test_the_repository_file_decodes() -> None:
    manifest = Manifest.load()
    assert manifest.glibc
    assert manifest.musl
    assert manifest.run_apis()
    assert manifest.macos
    assert manifest.windows
    assert set(manifest.bsds()) == {entry.os for entry in manifest.bsd}


def test_each_platform_decodes_into_its_types() -> None:
    manifest = Manifest.decode(SMALL)
    (glibc,) = manifest.glibc
    assert (glibc.distro, glibc.version, glibc.tag, glibc.expect) == (
        Distro.DEBIAN,
        Version.parse("12"),
        "bookworm",
        Expect.PASS,
    )
    assert manifest.musl[0].runner == RunnerLabel.parse("ubuntu-24.04")
    assert [e.mode for e in manifest.android] == [
        AndroidMode.LINK_FAIL,
        AndroidMode.RUN,
    ]
    assert manifest.run_apis() == frozenset({35})
    assert manifest.bsds() == [Bsd.OPENBSD]


def test_a_platform_the_file_does_not_list_has_no_entries() -> None:
    manifest = Manifest.decode({"platforms": []})
    assert manifest.runners() == ()
    assert manifest.bsds() == []


def changed(path: list[str | int], value: object) -> dict[str, Any]:
    """`SMALL` with the field at `path` set to `value`."""
    data = copy.deepcopy(SMALL)
    target: Any = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return data


def removed(path: list[str | int]) -> dict[str, Any]:
    """`SMALL` without the field at `path`."""
    data = copy.deepcopy(SMALL)
    target: Any = data
    for key in path[:-1]:
        target = target[key]
    del target[path[-1]]
    return data


GLIBC: list[str | int] = ["platforms", 0, "versions", 0]
ANDROID_RUN: list[str | int] = ["platforms", 2, "versions", 1]
ANDROID_LINK: list[str | int] = ["platforms", 2, "versions", 0]


@pytest.mark.parametrize(
    "data",
    [
        pytest.param([], id="not-an-object"),
        pytest.param({"platforms": {}}, id="platforms-not-a-list"),
        pytest.param(changed(["platforms", 0, "id"], "beos"), id="unknown-id"),
        pytest.param(
            {"platforms": [SMALL["platforms"][0]] * 2}, id="listed-twice"
        ),
        pytest.param(changed([*GLIBC, "expect"], "maybe"), id="bad-expect"),
        pytest.param(changed([*GLIBC, "name"], "Debian twelve"), id="bad-name"),
        pytest.param(
            changed([*GLIBC, "name"], "Fedora 41 (adams)"), id="unknown-distro"
        ),
        pytest.param(
            changed([*GLIBC, "image"], "debian:bookworm"), id="not-buildpack"
        ),
        pytest.param(
            changed([*GLIBC, "image"], "buildpack-deps:trixie"),
            id="image-of-another-codename",
        ),
        pytest.param(removed([*GLIBC, "image"]), id="missing-field"),
        pytest.param(
            changed(["platforms", 1, "versions", 0, "runner"], "macos-15"),
            id="musl-on-macos",
        ),
        pytest.param(
            changed(["platforms", 3, "versions", 0, "runner"], "windows-2025"),
            id="macos-entry-on-windows",
        ),
        pytest.param(removed([*ANDROID_RUN, "run_api"]), id="run-without-api"),
        pytest.param(
            changed([*ANDROID_LINK, "run_api"], 27), id="link-fail-runs"
        ),
        pytest.param(changed([*ANDROID_RUN, "api"], True), id="bool-api"),
        pytest.param(changed([*ANDROID_RUN, "api"], "28"), id="string-api"),
        pytest.param(
            changed(["platforms", 5, "versions", 0, "os"], "minix"),
            id="unknown-bsd",
        ),
        pytest.param(
            changed(["platforms", 5, "versions", 0, "release"], "8.x"),
            id="bad-release",
        ),
    ],
)
def test_a_shape_the_monitor_does_not_read_is_an_error(data: object) -> None:
    with pytest.raises(ManifestError):
        Manifest.decode(data)
