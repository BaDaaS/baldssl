"""What the monitor's tests share: a fetcher that serves fixtures by URL,
an issue tracker that records what it is asked, and the listings' texts in
their upstream formats (shortened from those of December 2026)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import override

from platform_versions.errors import UpstreamError
from platform_versions.fetch import Fetcher
from platform_versions.issues import Issue, IssueTracker

# The official-images library file of `buildpack-deps`: two maintained
# Debian releases, a variant of one, Debian's moving suite, and two
# Ubuntu releases.
BUILDPACK_DEPS_LIBRARY = """\
Maintainers: Tianon Gravi <admwiggin@gmail.com> (@tianon)
GitRepo: https://github.com/docker-library/buildpack-deps.git

Tags: bookworm-curl, oldstable-curl
Directory: debian/bookworm/curl

Tags: bookworm, oldstable
Directory: debian/bookworm

Tags: trixie, stable, latest
Directory: debian/trixie

Tags: forky, testing
Directory: debian/forky

Tags: noble, 24.04
Directory: ubuntu/noble

Tags: resolute, 26.04
Directory: ubuntu/resolute
"""

# The header of the Debian library file, which numbers the released
# codenames.
DEBIAN_LIBRARY = """\
# bookworm -- Debian 12.12 Released 06 September 2025
# trixie -- Debian 13.2 Released 15 November 2025
"""

# A one-page Hub listing of the tags above.
HUB_PAGE = json.dumps(
    {
        "next": None,
        "results": [
            {"name": tag}
            for tag in ("bookworm", "trixie", "forky", "noble", "resolute")
        ],
    }
)

# The "Available Images" table of `actions/runner-images`: its four
# columns, labels that are not plain ones (`ubuntu-latest`,
# `macos-26-large`, `windows-2025-vs2026`), and a deprecated image.
RUNNER_IMAGES = """\
# GitHub Actions Runner Images

## Available Images

| Image | Architecture | YAML Label | Included Software |
| ------ | ------------ | ---------- | ----------------- |
| Ubuntu 26.04 | x64 | `ubuntu-latest` or `ubuntu-26.04` | [ubuntu-26.04] |
| Ubuntu 24.04 | x64 | `ubuntu-24.04` | [ubuntu-24.04] |
| Ubuntu 24.04 Arm64 | arm64 | `ubuntu-24.04-arm` | [ubuntu-24.04-arm64] |
| Ubuntu Slim | x64 | `ubuntu-slim` | [ubuntu-slim] |
| macOS 26 | x64 | `macos-26-intel`, `macos-26-large` | [macOS-26] |
| macOS 26 Arm64 | arm64 | `macos-latest` or `macos-26` | [macOS-26] |
| macOS 15 | x64 | `macos-15-large`, or `macos-15-intel` | [macOS-15] |
| macOS 15 Arm64 | arm64 | `macos-15`, or `macos-15-xlarge` | [macOS-15] |
| macOS 14 Arm64 (deprecated) | arm64 | `macos-14` | [macOS-14] |
| Windows Server 2025 | x64 | `windows-2025` or `windows-2025-vs2026` | [w25] |
| Windows Server 2022 | x64 | `windows-2022` | [windows-2022] |
| Windows 11 | arm64 | `windows-11-arm` or `windows-11-vs2026-arm` | [w11] |

### Label scheme

- In general the `-latest` label is used for the latest OS image version.
"""

# A `vmactions` README's releases table.
VMACTIONS_README = """\
# Run GitHub CI in FreeBSD

| Release | x86_64 | aarch64 |
|---------|--------|---------|
| 15.1 | \u2705 | \u2705 |
| 15.0 | \u2705 | \u2705 |
| 14.5 | \u2705 | \u2705 |
| 13.0 | \u274c | \u274c |

## Usage
"""

# A channel manifest, with one target shipped and one not.
CHANNEL = """\
[pkg.rust]
version = "1.100.0 (2c3a1f2b4 2026-11-26)"

[pkg.rust-std.target.x86_64-unknown-linux-musl]
available = true

[pkg.rust-std.target.mips-unknown-linux-musl]
available = false
"""

# Rust's `musl.sh`.
MUSL_SCRIPT = """\
#!/bin/sh
set -ex
MUSL=musl-1.2.5
"""

# What `sdkmanager --list` prints, shortened.
SDK_LISTING = """\
Installed packages:
  Path | Version | Description | Location
Available Packages:
  Path | Version | Description
  system-images;android-28;default;x86_64 | 4 | Intel x86_64 Atom System Image
  system-images;android-35;default;x86_64 | 2 | Intel x86_64 Atom System Image
  system-images;android-36;default;x86_64 | 1 | Intel x86_64 Atom System Image
  system-images;android-36;google_apis;x86_64 | 1 | Google APIs
"""


class Fixtures(Fetcher):
    """Serves each URL's fixture, and raises `UpstreamError` for any other,
    as a failed request does. Records the URLs read."""

    def __init__(self, pages: Mapping[str, str]) -> None:
        self.pages = pages
        self.read: list[str] = []

    @override
    def text(self, url: str) -> str:
        self.read.append(url)
        page = self.pages.get(url)
        if page is None:
            raise UpstreamError(f"no fixture for {url}")
        return page


class Tracker(IssueTracker):
    """Open issues held in memory, recording every write."""

    def __init__(self, issues: list[Issue]) -> None:
        self.issues = issues
        self.created: list[tuple[str, str]] = []
        self.edited: list[tuple[int, str]] = []

    @override
    def open_issues(self) -> list[Issue]:
        return list(self.issues)

    @override
    def create(self, title: str, body: str) -> None:
        self.created.append((title, body))

    @override
    def edit(self, number: int, body: str) -> None:
        self.edited.append((number, body))
