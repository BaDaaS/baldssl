"""Showing results: as text for people, as TAP for programs, or as text
with GitHub Actions annotations for CI.

A `Reporter` is told the cases about to run, each result in the order of
the cases, and the end, and writes to a stream.

- `Text` prints failures (and with `verbose` every case) and counts per
  suite.
- `Tap` writes a Test Anything Protocol document (TAP 14,
  https://testanything.org/tap-version-14-specification.html): one test
  point per case, a skip as a `# SKIP` directive with its reason, and for a
  failure, what differs as the `message` of a YAML block and the rest of its
  report (the diff, the command lines) as comment lines, as Perl's
  Test::More writes its diagnostics. The YAML subset TAP consumers read
  differs (Perl's `prove` reads no block scalar, and reads a list item
  holding `: ` as a mapping), and every consumer reads comments. The
  document declares version 13: it uses nothing version 14 added, version
  14 consumers read version 13 documents, and some version 13 consumers
  (`prove`) refuse 14.
- `Github` is `Text` plus, for each failure, an `::error` workflow command,
  which GitHub Actions shows as an annotation on the run and the pull
  request
  (https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, TextIO

from .runner import Outcome, Result
from .tools import Pair


class Reporter(Protocol):
    """What a run tells about itself, in order: `start`, one `result` per
    case in the order of the cases, then `end`."""

    def start(self, pair: Pair, cases: int) -> None: ...

    def result(self, number: int, result: Result) -> None: ...

    def end(self, pair: Pair, results: Sequence[Result]) -> None: ...


def counts(results: Sequence[Result]) -> list[str]:
    """The passes, failures and skips of each suite, in the order of the
    suites."""
    suites = list(dict.fromkeys(r.named.suite for r in results))
    n = Counter((r.named.suite, r.outcome) for r in results)
    return [
        f"{s}: {n[s, Outcome.PASS]} passed, {n[s, Outcome.FAIL]} failed, "
        f"{n[s, Outcome.SKIP]} skipped"
        for s in suites
    ]


@dataclass
class Text:
    """For people: failures with their report, and every case when
    `verbose`, as `PASS <case>`, `skip <case>: <reason>`, `FAIL <case>`."""

    out: TextIO
    verbose: bool = False

    def start(self, pair: Pair, cases: int) -> None:
        print(f"OpenSSL: {pair.openssl.version()}", file=self.out)
        print(f"baldssl: {pair.baldssl.version()}", file=self.out)
        print(f"{cases} cases", file=self.out, flush=True)

    def result(self, number: int, result: Result) -> None:
        del number  # cases are named; their numbers are TAP's
        if result.outcome is not Outcome.FAIL and not self.verbose:
            return
        first = f"{result.outcome.value} {result.named.id}"
        if result.outcome is Outcome.SKIP:
            first += f": {result.detail}"
        print(first, file=self.out)
        if result.outcome is Outcome.FAIL:
            for line in result.detail.splitlines():
                print(f"    {line}", file=self.out)
        self.out.flush()

    def end(self, pair: Pair, results: Sequence[Result]) -> None:
        for line in counts(results):
            print(line, file=self.out)
        print(f"tested against {pair.describe()}", file=self.out, flush=True)


def tap_escape(text: str) -> str:
    """`text` as a TAP description or reason: `\\` and `#` escaped with a
    backslash, as TAP 14 asks ("Escaping")."""
    return text.replace("\\", "\\\\").replace("#", "\\#")


def yaml_quote(text: str) -> str:
    """`text` as a single-quoted YAML scalar, the quote doubled: a form
    every YAML subset TAP consumers read accepts."""
    return "'" + text.replace("'", "''") + "'"


@dataclass
class Tap:
    """For programs: a TAP document, the plan first."""

    out: TextIO

    def start(self, pair: Pair, cases: int) -> None:
        print("TAP version 13", file=self.out)
        print(f"1..{cases}", file=self.out)
        print(f"# {pair.describe()}", file=self.out, flush=True)

    def result(self, number: int, result: Result) -> None:
        status = "not ok" if result.outcome is Outcome.FAIL else "ok"
        point = f"{status} {number} - {tap_escape(result.named.id)}"
        if result.outcome is Outcome.SKIP:
            point += f" # SKIP {tap_escape(result.detail)}"
        print(point, file=self.out)
        if result.outcome is Outcome.FAIL:
            first, *rest = result.detail.splitlines() or [""]
            print("  ---", file=self.out)
            print(f"  message: {yaml_quote(first)}", file=self.out)
            print("  severity: fail", file=self.out)
            print("  ...", file=self.out)
            for line in rest:
                print(f"# {line}", file=self.out)
        self.out.flush()

    def end(self, pair: Pair, results: Sequence[Result]) -> None:
        del pair  # described at the start
        for line in counts(results):
            print(f"# {line}", file=self.out)
        self.out.flush()


def escape_data(text: str) -> str:
    """`text` as the message of a workflow command: `%`, carriage return and
    line feed escaped, as `escapeData` in actions/toolkit does
    (packages/core/src/command.ts)."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    """`text` as a property of a workflow command (its `title`): as a
    message, and `:` and `,` too, as `escapeProperty` does."""
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


@dataclass
class Github:
    """For CI: the text report, and for each failure an `::error` command
    titled with the case, whose message is its report."""

    out: TextIO
    verbose: bool = False

    def __post_init__(self) -> None:
        self.text = Text(self.out, self.verbose)

    def start(self, pair: Pair, cases: int) -> None:
        self.text.start(pair, cases)

    def result(self, number: int, result: Result) -> None:
        self.text.result(number, result)
        if result.outcome is Outcome.FAIL:
            title = escape_property(f"interop {result.named.id}")
            print(
                f"::error title={title}::{escape_data(result.detail)}",
                file=self.out,
            )
            self.out.flush()

    def end(self, pair: Pair, results: Sequence[Result]) -> None:
        self.text.end(pair, results)
