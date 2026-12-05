"""Cases and suites: what the harness runs, as data.

A `Case` is one invocation, run the same way with OpenSSL and with baldssl:
its arguments, its standard input, the files its directory starts with, the
checks the two observations must satisfy, and the release lines on which it
does not apply, each with its reason. A `Suite` is the cases of one command
or one concern; a case is named `<suite>/<case>`, unique across suites.

Cases are built without running anything, so that they can be listed with
their skips on every line without an OpenSSL.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .checks import Check
from .lines import Line


@dataclass(frozen=True)
class Skip:
    """The lines on which a case does not apply, and why."""

    lines: frozenset[Line]
    reason: str

    def __post_init__(self) -> None:
        if not self.lines:
            raise ValueError("a skip names at least one line")
        if not self.reason.strip():
            raise ValueError("a skip says why")


def skip_on(*lines: Line, reason: str) -> Skip:
    """Skip on `lines`, because of `reason`."""
    return Skip(frozenset(lines), reason)


@dataclass(frozen=True)
class Case:
    """One invocation of the command line under comparison.

    `files` are put in each side's directory before it runs, by relative
    name: the bytes given, or a copy of the file at the path given. Without
    `stdin` the standard input is empty, never the harness's own.
    """

    name: str
    args: tuple[str, ...]
    checks: tuple[Check, ...]
    stdin: bytes = b""
    files: Mapping[str, bytes | Path] = field(default_factory=dict)
    skips: tuple[Skip, ...] = ()

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("a case has a name")
        if not self.checks:
            raise ValueError(f"{self.name}: a case checks something")
        lines = [line for s in self.skips for line in s.lines]
        if len(lines) != len(set(lines)):
            raise ValueError(f"{self.name}: a line is skipped twice")

    def skip_reason(self, line: Line) -> str | None:
        """Why the case does not apply on `line`, or None if it does."""
        for s in self.skips:
            if line in s.lines:
                return s.reason
        return None


@dataclass(frozen=True)
class Suite:
    """The cases of one command or concern, under one name."""

    name: str
    cases: Callable[[], Sequence[Case]]


@dataclass(frozen=True)
class Named:
    """A case with its full name, `<suite>/<case>`."""

    id: str
    suite: str
    case: Case


def collect(suites: Sequence[Suite]) -> list[Named]:
    """Every case of `suites`, in order, refusing two with one name."""
    named = [
        Named(f"{s.name}/{c.name}", s.name, c)
        for s in suites
        for c in s.cases()
    ]
    seen: set[str] = set()
    for n in named:
        if n.id in seen:
            raise ValueError(f"two cases are named {n.id}")
        seen.add(n.id)
    return named
