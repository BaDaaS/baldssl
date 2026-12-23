#!/usr/bin/env python3
"""Keeps the OpenSSL releases CI builds and the list of releases in step.

scripts/setup/openssl-releases lists the releases baldssl is tested
against, with the SHA-256 of each source tarball; build-openssl.sh builds
only those. Following a new OpenSSL release is then one line in that list
and its jobs in CI. This check fails when CI's workflow names a release the
list does not have (its build would fail, with no checksum to check), and
when the list has a release no job of the workflow builds (it would be
tested by no one).

Usage: openssl_releases.py RELEASES WORKFLOW   exits 1 and lists the gaps.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

# A release a job of the workflow builds: `version: X.Y.Z`, in a matrix
# entry (`- version: ...`) or as an input of the build-openssl action.
WORKFLOW_VERSION = re.compile(
    r"^\s*(?:-\s+)?version:\s*'?(\d+\.\d+\.\d+)'?\s*$"
)


@dataclass(frozen=True)
class Releases:
    """The releases of the list, and those the workflow builds."""

    listed: frozenset[str]
    built: frozenset[str]

    @classmethod
    def parse(cls, releases: str, workflow: str) -> Releases:
        """The releases of the list's text and of the workflow's text."""
        listed = frozenset(
            line.split()[0]
            for line in releases.splitlines()
            if line.strip() and not line.startswith("#")
        )
        built = frozenset(
            match.group(1)
            for line in workflow.splitlines()
            if (match := WORKFLOW_VERSION.match(line))
        )
        return cls(listed, built)

    def errors(self) -> list[str]:
        """One message per release in one place and not the other."""
        unlisted = [
            f"{v}: built by CI, but not in scripts/setup/openssl-releases"
            for v in sorted(self.built - self.listed)
        ]
        untested = [
            f"{v}: in scripts/setup/openssl-releases, but built by no CI job"
            for v in sorted(self.listed - self.built)
        ]
        return unlisted + untested


def main() -> int:
    releases = Releases.parse(
        Path(sys.argv[1]).read_text(encoding="utf-8"),
        Path(sys.argv[2]).read_text(encoding="utf-8"),
    )
    found = releases.errors()
    for error in found:
        print(error)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
