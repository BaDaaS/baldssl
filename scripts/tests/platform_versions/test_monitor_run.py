"""The monitor end to end, on fixtures: every upstream read from a fetcher,
and a listing that cannot be fetched failing the run rather than reporting
nothing new."""

from pathlib import Path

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
from platform_versions.__main__ import main
from platform_versions.errors import UpstreamError
from platform_versions.fetch import RAW
from platform_versions.findings import compare
from platform_versions.listings import Upstream
from platform_versions.manifest import Bsd, Manifest
from platform_versions.upstream import docker, runner_images, rust
from platform_versions.upstream.android import SdkManager
from platform_versions.version import Version

# The commit the workflow pins.
COMMIT = "ce0e1b31d546d0c27ad43c9ec18f10bca2487915"
# A workflow pinning one BSD's action.
WORKFLOW = f"      - uses: vmactions/freebsd-vm@{COMMIT} # v1.6.1\n"
# The pinned toolchain.
PINNED = Version.parse("1.100.0")
# A manifest testing one BSD and one musl target.
MANIFEST = Manifest.decode(
    {
        "platforms": [
            {
                "id": "bsd",
                "versions": [
                    {"name": "FreeBSD 14.5", "os": "freebsd", "release": "14.5"}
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
        ]
    }
)
# Every upstream, as a fixture.
PAGES = {
    docker.BUILDPACK_DEPS_LIBRARY: BUILDPACK_DEPS_LIBRARY,
    docker.DEBIAN_LIBRARY: DEBIAN_LIBRARY,
    docker.HUB_TAGS: HUB_PAGE,
    runner_images.README: RUNNER_IMAGES,
    f"{RAW}/vmactions/freebsd-vm/{COMMIT}/README.md": VMACTIONS_README,
    f"{rust.DIST}/channel-rust-stable.toml": CHANNEL,
    f"{rust.DIST}/channel-rust-{PINNED}.toml": CHANNEL,
    f"{RAW}/rust-lang/rust/{PINNED}/{rust.MUSL_SCRIPT}": MUSL_SCRIPT,
}


@pytest.fixture
def sdk(tmp_path: Path) -> SdkManager:
    """An `sdkmanager` that prints the listing fixture."""
    listing = tmp_path / "listing.txt"
    listing.write_text(SDK_LISTING, encoding="utf-8")
    program = tmp_path / "sdkmanager"
    program.write_text(f"#!/bin/sh\ncat '{listing}'\n", encoding="utf-8")
    program.chmod(0o755)
    return SdkManager(program)


def test_the_monitor_reads_every_upstream_and_compares(sdk: SdkManager) -> None:
    fixtures = Fixtures(PAGES)
    listings = Upstream(fixtures, WORKFLOW, sdk, PINNED).listings(MANIFEST)
    assert listings.bsd == {
        Bsd.FREEBSD: frozenset(
            Version.parse(text) for text in ("15.1", "15.0", "14.5")
        )
    }
    assert listings.android_apis == frozenset({28, 35, 36})
    texts = [f.text for f in compare(MANIFEST, listings)]
    assert texts == ["runner `ubuntu-26.04`", "freebsd 15.0", "freebsd 15.1"]
    # Only the BSDs the manifest tests are read.
    assert not any("netbsd" in url for url in fixtures.read)


@pytest.mark.parametrize("missing", sorted(PAGES))
def test_an_upstream_that_cannot_be_read_fails_the_run(
    sdk: SdkManager, missing: str
) -> None:
    pages = {url: page for url, page in PAGES.items() if url != missing}
    upstream = Upstream(Fixtures(pages), WORKFLOW, sdk, PINNED)
    with pytest.raises(UpstreamError):
        upstream.listings(MANIFEST)


def test_an_sdkmanager_that_fails_fails_the_run(tmp_path: Path) -> None:
    upstream = Upstream(
        Fixtures(PAGES), WORKFLOW, SdkManager(tmp_path / "absent"), PINNED
    )
    with pytest.raises(UpstreamError):
        upstream.listings(MANIFEST)


def test_without_an_sdk_the_command_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    assert main([]) == 1
    assert "ANDROID_HOME" in capsys.readouterr().err
