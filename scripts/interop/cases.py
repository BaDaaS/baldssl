"""Cases and suites: what the harness runs, as data.

A `Case` is one invocation, run the same way with OpenSSL and with baldssl:
its arguments, its standard input, the files its directory starts with, the
checks the two observations must satisfy, and the release lines on which it
does not apply, each with its reason. A `Suite` is the cases of one command
or one concern; a case is named `<suite>/<case>`, unique across suites.

Cases are built without running anything, so that they can be listed with
their skips on every line without an OpenSSL. Inputs that only an OpenSSL
can make (certificates it generates) are made by the suite's `setup`, once
before its cases, as a pytest fixture of module scope is
(https://docs.pytest.org/en/stable/how-to/fixtures.html, "Scope"); a case
names one as `Shared(<name>)`.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .arguments import Arg
from .checks import Check
from .lines import Line
from .observe import run
from .tools import Pair, Platform, SetupError, Tool


@dataclass(frozen=True)
class Shared:
    """An input file its suite's `setup` writes, by its path relative to
    the suite's directory."""

    name: str


@dataclass(frozen=True)
class Link:
    """A symbolic link to `target`, as written: relative to the link's
    directory, and not necessarily there (a broken link)."""

    target: str


Input = bytes | Path | Shared | Link
"""What a case's input file holds: these bytes, a copy of the file at this
path, a copy of a file the suite's setup wrote, or a symbolic link."""

# Where a suite's setup records the values its cases' arguments read.
VALUES = "values.json"


@dataclass(frozen=True)
class Skip:
    """Where a case does not apply, and why: on `lines` (every line when
    none is named) of `platforms` (every platform when none is named). A
    skip names a line or a platform."""

    lines: frozenset[Line]
    reason: str
    platforms: frozenset[Platform] = frozenset()

    def __post_init__(self) -> None:
        if not self.lines and not self.platforms:
            raise ValueError("a skip names at least one line or platform")
        if not self.reason.strip():
            raise ValueError("a skip says why")

    def applies(self, line: Line, platform: Platform) -> bool:
        """Whether the case is skipped on `line` of `platform`."""
        return (not self.lines or line in self.lines) and (
            not self.platforms or platform in self.platforms
        )


def skip_on(*lines: Line, reason: str) -> Skip:
    """Skip on `lines`, because of `reason`."""
    return Skip(frozenset(lines), reason)


def skip_for(*platforms: Platform, reason: str) -> Skip:
    """Skip on every line of `platforms`, because of `reason`."""
    return Skip(frozenset(), reason, frozenset(platforms))


@dataclass(frozen=True)
class Case:
    """One invocation of the command line under comparison.

    `files` are put in each side's directory before it runs, by relative
    name (see `Input`). Without `stdin` the standard input is empty, never
    the harness's own.
    """

    name: str
    args: tuple[Arg, ...]
    checks: tuple[Check, ...]
    stdin: bytes = b""
    files: Mapping[str, Input] = field(default_factory=dict)
    skips: tuple[Skip, ...] = ()

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("a case has a name")
        if not self.checks:
            raise ValueError(f"{self.name}: a case checks something")
        # A line skip and a platform skip may both apply (each reason is
        # true there, and the first is reported); two of one kind may not.
        for i, a in enumerate(self.skips):
            for b in self.skips[i + 1 :]:
                same_kind = a.platforms == b.platforms
                if same_kind and (a.lines & b.lines or not a.lines):
                    raise ValueError(f"{self.name}: a line is skipped twice")

    def skip_reason(
        self, line: Line, platform: Platform = Platform.NATIVE
    ) -> str | None:
        """Why the case does not apply on `line` of `platform`, or None if
        it does."""
        for s in self.skips:
            if s.applies(line, platform):
                return s.reason
        return None


@dataclass(frozen=True)
class SuiteSetup:
    """What a suite's setup works with: the pair under comparison, the
    suite's directory to write its shared inputs in, and how long one run
    may take."""

    pair: Pair
    directory: Path
    timeout_s: float

    def run(self, tool: Tool, *args: str) -> bytes:
        """Runs `tool args` in the suite's directory; its standard output.
        Raises `SetupError` when it fails."""
        o = run(tool, list(args), self.directory, b"", self.timeout_s)
        if o.exit != 0:
            raise SetupError(
                f"{tool.name} {' '.join(args)} failed:\n"
                + o.stderr.decode(errors="replace")
            )
        return o.stdout

    def openssl(self, *args: str) -> bytes:
        """Runs the OpenSSL under test with `args`, as `run`."""
        return self.run(self.pair.openssl, *args)

    def record(self, name: str, value: int) -> None:
        """Records `value` under `name`, for the cases' `Value` arguments."""
        path = self.directory / VALUES
        values = json.loads(path.read_text()) if path.is_file() else {}
        values[name] = value
        path.write_text(json.dumps(values))


@dataclass(frozen=True)
class Suite:
    """The cases of one command or concern, under one name, and the setup
    that writes their shared inputs, if they have any. A setup that cannot
    make them raises `SetupError`."""

    name: str
    cases: Callable[[], Sequence[Case]]
    setup: Callable[[SuiteSetup], None] | None = None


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
