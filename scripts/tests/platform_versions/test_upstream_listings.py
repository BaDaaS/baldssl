"""The parsers of the upstream listings: each reads its fixture, and each
refuses a listing it cannot read rather than returning nothing."""

import json

import pytest
from monitor_fakes import (
    BUILDPACK_DEPS_LIBRARY,
    CHANNEL,
    DEBIAN_LIBRARY,
    HUB_PAGE,
    MUSL_SCRIPT,
    RUNNER_IMAGES,
    SDK_LISTING,
    VMACTIONS_README,
    Fixtures,
)
from platform_versions.errors import ManifestError, UpstreamError
from platform_versions.labels import RunnerLabel
from platform_versions.manifest import Bsd, Distro
from platform_versions.upstream import docker
from platform_versions.upstream.android import default_images
from platform_versions.upstream.docker import DockerRelease, DockerSource
from platform_versions.upstream.runner_images import (
    Availability,
    runner_images,
)
from platform_versions.upstream.rust import (
    channel,
    musl_bundle,
    pinned_toolchain,
)
from platform_versions.upstream.vmactions import (
    pinned_commit,
    supported_releases,
)
from platform_versions.version import Version

# A commit, 40 hexadecimal digits.
COMMIT = "ce0e1b31d546d0c27ad43c9ec18f10bca2487915"


def release(tag: str, distro: Distro, version: str) -> DockerRelease:
    """A Docker release."""
    return DockerRelease(tag, distro, Version.parse(version))


def test_docker_lists_the_maintained_codenames() -> None:
    assert docker.maintained_releases(
        BUILDPACK_DEPS_LIBRARY, DEBIAN_LIBRARY
    ) == (
        release("bookworm", Distro.DEBIAN, "12"),
        release("trixie", Distro.DEBIAN, "13"),
        release("noble", Distro.UBUNTU, "24.04"),
        release("resolute", Distro.UBUNTU, "26.04"),
    )


def test_docker_keeps_only_what_the_hub_serves() -> None:
    page = json.dumps({"next": None, "results": [{"name": "trixie"}]})
    fixtures = Fixtures(
        {
            docker.BUILDPACK_DEPS_LIBRARY: BUILDPACK_DEPS_LIBRARY,
            docker.DEBIAN_LIBRARY: DEBIAN_LIBRARY,
            docker.HUB_TAGS: page,
        }
    )
    assert DockerSource(fixtures).releases() == (
        release("trixie", Distro.DEBIAN, "13"),
    )


def test_docker_follows_the_hub_pages() -> None:
    second = "https://hub.docker.com/v2/repositories/library/x?page=2"
    first = json.dumps({"next": second, "results": [{"name": "a"}]})
    last = json.dumps({"next": None, "results": [{"name": "b"}]})
    fixtures = Fixtures({docker.HUB_TAGS: first, second: last})
    assert DockerSource(fixtures).hub_tags() == frozenset({"a", "b"})


@pytest.mark.parametrize(
    "next_page",
    [
        pytest.param(docker.HUB_TAGS, id="a-loop"),
        pytest.param("https://example.com/tags?page=2", id="off-the-hub"),
    ],
)
def test_docker_refuses_a_bad_next_page(next_page: str) -> None:
    page = json.dumps({"next": next_page, "results": [{"name": "a"}]})
    with pytest.raises(UpstreamError):
        DockerSource(Fixtures({docker.HUB_TAGS: page})).hub_tags()


@pytest.mark.parametrize(
    "page",
    [
        "not json",
        json.dumps([]),
        json.dumps({"results": []}),
        json.dumps({"next": None, "results": {}}),
        json.dumps({"next": None, "results": [{"label": "a"}]}),
        json.dumps({"next": 2, "results": []}),
    ],
)
def test_docker_refuses_a_hub_page_of_another_shape(page: str) -> None:
    with pytest.raises(UpstreamError):
        docker.hub_page(page)


def test_docker_refuses_an_empty_hub() -> None:
    page = json.dumps({"next": None, "results": []})
    with pytest.raises(UpstreamError):
        DockerSource(Fixtures({docker.HUB_TAGS: page})).hub_tags()


@pytest.mark.parametrize(
    ("library", "debian"),
    [
        pytest.param("", DEBIAN_LIBRARY, id="empty-library"),
        pytest.param(BUILDPACK_DEPS_LIBRARY, "", id="unnumbered-debian"),
        pytest.param(
            "Tags: noble\nDirectory: ubuntu/noble\n",
            DEBIAN_LIBRARY,
            id="unnumbered-ubuntu",
        ),
    ],
)
def test_docker_refuses_a_library_it_cannot_read(
    library: str, debian: str
) -> None:
    with pytest.raises(UpstreamError):
        docker.maintained_releases(library, debian)


def test_the_hub_page_fixture_is_a_listing() -> None:
    assert "trixie" in docker.hub_page(HUB_PAGE).tags


def test_runner_images_lists_each_label_and_its_state() -> None:
    images = runner_images(RUNNER_IMAGES)
    assert images.availability(RunnerLabel.parse("macos-26")) is (
        Availability.AVAILABLE
    )
    assert images.availability(RunnerLabel.parse("macos-14")) is (
        Availability.DEPRECATED
    )
    assert images.availability(RunnerLabel.parse("macos-13")) is (
        Availability.MISSING
    )
    # `ubuntu-latest` is an alias, not a label with a version.
    assert all(label.version.arcs for label in images.labels)
    assert RunnerLabel.parse("macos-14") not in images.available()


@pytest.mark.parametrize(
    "readme",
    [
        "# no table\n",
        RUNNER_IMAGES.replace("`windows", "`linux"),
    ],
)
def test_runner_images_refuses_a_table_it_cannot_read(readme: str) -> None:
    with pytest.raises(UpstreamError):
        runner_images(readme)


def test_vmactions_lists_the_supported_releases() -> None:
    assert supported_releases(VMACTIONS_README) == frozenset(
        Version.parse(text) for text in ("15.1", "15.0", "14.5")
    )


def test_vmactions_refuses_a_table_it_cannot_read() -> None:
    with pytest.raises(UpstreamError):
        supported_releases("# no table\n")
    with pytest.raises(UpstreamError):
        supported_releases(VMACTIONS_README.replace("\u2705", "-"))


def test_vmactions_reads_the_pinned_commit() -> None:
    workflow = f"      - uses: vmactions/freebsd-vm@{COMMIT} # v1.6.1\n"
    assert pinned_commit(workflow, Bsd.FREEBSD) == COMMIT
    with pytest.raises(UpstreamError):
        pinned_commit(workflow, Bsd.NETBSD)
    with pytest.raises(UpstreamError):
        pinned_commit("uses: vmactions/freebsd-vm@v1\n", Bsd.FREEBSD)


def test_android_lists_the_default_x86_64_images() -> None:
    assert default_images(SDK_LISTING) == frozenset({28, 35, 36})


@pytest.mark.parametrize(
    "listing",
    [
        "",
        "Installed packages:\n",
        SDK_LISTING.replace("Available Packages:", ""),
    ],
)
def test_android_refuses_a_listing_it_cannot_read(listing: str) -> None:
    with pytest.raises(UpstreamError):
        default_images(listing)


def test_rust_reads_a_channel_and_its_musl() -> None:
    parsed = channel(CHANNEL)
    assert parsed.version == Version.parse("1.100.0")
    assert parsed.targets == frozenset({"x86_64-unknown-linux-musl"})
    assert musl_bundle(MUSL_SCRIPT) == Version.parse("1.2.5")


@pytest.mark.parametrize(
    "manifest",
    ["", "[pkg]\n", CHANNEL.replace("true", "false"), "not = [toml"],
)
def test_rust_refuses_a_channel_it_cannot_read(manifest: str) -> None:
    with pytest.raises(UpstreamError):
        channel(manifest)


def test_rust_refuses_a_script_without_musl() -> None:
    with pytest.raises(UpstreamError):
        musl_bundle("#!/bin/sh\n")


def test_the_pinned_toolchain_is_a_numbered_release() -> None:
    assert pinned_toolchain('[toolchain]\nchannel = "1.100.0"\n') == (
        Version.parse("1.100.0")
    )
    for toml in ('[toolchain]\nchannel = "stable"\n', "[toolchain]\n"):
        with pytest.raises(ManifestError):
            pinned_toolchain(toml)
    with pytest.raises(ManifestError):
        pinned_toolchain('[toolchain]\nchannel = "1.100"\n')
