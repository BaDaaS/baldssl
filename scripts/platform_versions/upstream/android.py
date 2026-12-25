"""The Android emulator images CI can run: the API levels with a default
x86_64 system image, as `sdkmanager --list` lists them."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from ..errors import UpstreamError

# Where the SDK's command-line tools put `sdkmanager`, under ANDROID_HOME.
SDKMANAGER = Path("cmdline-tools/latest/bin/sdkmanager")
# A default x86_64 system image, a row of the packages table.
SYSTEM_IMAGE = re.compile(
    r"(?m)^\s*system-images;android-(\d+);default;x86_64\s*\|"
)
# The heading of the packages that can be installed.
AVAILABLE = "Available Packages:"
# What `sdkmanager` writes on standard error when it could not reach the
# repository, while still exiting 0 with the installed packages only.
OFFLINE = re.compile(
    r"failed to (?:connect|download|fetch)|(?:io|network) exception",
    re.IGNORECASE,
)


def default_images(listing: str) -> frozenset[int]:
    """The API levels with a default x86_64 system image in `listing`.

    Raises `UpstreamError` when the listing has no available packages or no
    image, which means it was not read.
    """
    apis = frozenset(int(api) for api in SYSTEM_IMAGE.findall(listing))
    if AVAILABLE not in listing or not apis:
        raise UpstreamError("sdkmanager: no system images listed")
    return apis


class SdkManager:
    """`sdkmanager` at `path`, run to list the packages."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def apis(self) -> frozenset[int]:
        """The API levels with a default x86_64 system image."""
        try:
            done = subprocess.run(  # noqa: S603 - a fixed program, no shell
                [str(self.path), "--list"],
                check=True,
                capture_output=True,
                text=True,
            )
        except (OSError, subprocess.CalledProcessError) as error:
            raise UpstreamError(f"sdkmanager: {error}") from None
        if OFFLINE.search(done.stderr):
            raise UpstreamError(f"sdkmanager: {done.stderr.strip()}")
        return default_images(done.stdout)
