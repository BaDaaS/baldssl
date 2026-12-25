"""The BSD releases CI can boot: those each `vmactions/<os>-vm` action
supports at the commit CI pins, from its README's releases table. They are
the action's releases, not the vendors' support lists, because the action
is what CI runs."""

from __future__ import annotations

import re
from pathlib import Path

from ..errors import UpstreamError
from ..fetch import RAW, Fetcher
from ..manifest import Bsd
from ..version import Version

# CI's workflow, which pins each action, from the repository's root.
WORKFLOW = Path(__file__).resolve().parents[3] / ".github/workflows/ci.yml"
# The releases table: its header row, its separator, then its rows.
TABLE = re.compile(r"(?ms)^\| Release \|.*?\n\|[-| :]+\|\s*\n((?:\|.*\n)+)")
# A release number in the table's first column.
RELEASE = re.compile(r"\d+(?:\.\d+)+")
# How the table marks a supported release: U+2705, WHITE HEAVY CHECK MARK.
SUPPORTED = "\u2705"


def pinned_commit(workflow: str, os: Bsd) -> str:
    """The commit at which `workflow` pins `os`'s action.

    Raises `UpstreamError` when the workflow does not pin it by commit.
    """
    found = re.search(
        rf"uses:\s*vmactions/{os.value}-vm@([0-9a-f]{{40}})\b", workflow
    )
    if found is None:
        raise UpstreamError(f"the workflow pins no {os.value}-vm commit")
    return found.group(1)


def supported_releases(readme: str) -> frozenset[Version]:
    """The releases the README's table marks supported.

    Raises `UpstreamError` when it has no table, or marks none.
    """
    table = TABLE.search(readme)
    if table is None:
        raise UpstreamError("vmactions: no releases table")
    releases: set[Version] = set()
    for row in table.group(1).splitlines():
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        if (
            len(cells) > 1
            and RELEASE.fullmatch(cells[0])
            and SUPPORTED in cells[1]
        ):
            releases.add(Version.parse(cells[0]))
    if not releases:
        raise UpstreamError("vmactions: the releases table marks none")
    return frozenset(releases)


class VmActionsSource:
    """Each action's releases, at the commit `workflow` pins."""

    def __init__(self, fetcher: Fetcher, workflow: str) -> None:
        self.fetcher = fetcher
        self.workflow = workflow

    def releases(self, os: Bsd) -> frozenset[Version]:
        """The releases `os`'s pinned action supports."""
        commit = pinned_commit(self.workflow, os)
        readme = f"{RAW}/vmactions/{os.value}-vm/{commit}/README.md"
        return supported_releases(self.fetcher.text(readme))
