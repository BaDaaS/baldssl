"""What every upstream offers now, read once: the comparison's second input.

`Upstream.listings` reads only what the manifest needs: the actions of the
BSDs it tests, for example. Every listing is complete or raises
`UpstreamError`, so `Listings` never stands for a listing that was not
read.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from .fetch import Fetcher
from .manifest import Bsd, Manifest
from .upstream.android import SdkManager
from .upstream.docker import DockerRelease, DockerSource
from .upstream.runner_images import RunnerImages, RunnerImagesSource
from .upstream.rust import Channel, RustSource
from .upstream.vmactions import VmActionsSource
from .version import Version


@dataclass(frozen=True)
class RustToolchains:
    """The pinned and the latest stable toolchains, each with the musl it
    bundles."""

    pinned: Channel
    pinned_musl: Version
    stable: Channel
    stable_musl: Version


@dataclass(frozen=True)
class Listings:
    """Every upstream listing the comparison reads."""

    docker: tuple[DockerRelease, ...]
    runners: RunnerImages
    bsd: Mapping[Bsd, frozenset[Version]]
    android_apis: frozenset[int]
    rust: RustToolchains


class Upstream:
    """The upstream sources, read with `fetcher`, the BSD actions pinned in
    `workflow`, and Android's images listed by `sdk`."""

    def __init__(
        self,
        fetcher: Fetcher,
        workflow: str,
        sdk: SdkManager,
        toolchain: Version,
    ) -> None:
        self.fetcher = fetcher
        self.workflow = workflow
        self.sdk = sdk
        self.toolchain = toolchain

    def rust(self) -> RustToolchains:
        """The pinned toolchain and the latest stable."""
        source = RustSource(self.fetcher)
        stable = source.stable()
        return RustToolchains(
            pinned=source.release(self.toolchain),
            pinned_musl=source.musl(self.toolchain),
            stable=stable,
            stable_musl=source.musl(stable.version),
        )

    def listings(self, manifest: Manifest) -> Listings:
        """What upstream offers for the platforms `manifest` tests."""
        actions = VmActionsSource(self.fetcher, self.workflow)
        return Listings(
            docker=DockerSource(self.fetcher).releases(),
            runners=RunnerImagesSource(self.fetcher).images(),
            bsd={os: actions.releases(os) for os in manifest.bsds()},
            android_apis=self.sdk.apis(),
            rust=self.rust(),
        )
