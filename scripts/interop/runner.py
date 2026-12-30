"""Running cases and reporting on them.

Each case runs in a directory of its own under one work directory, with an
`openssl` and a `baldssl` side, so that cases do not depend on one another:
any case runs alone (`-k`) and cases run in parallel (`-j`), with results
reported in the order of the cases. How results are shown is a reporter's
concern (`reporters`).

A failure reports the case, what differs, the two command lines with their
directories (to rerun by hand; `--keep` keeps the directories), and a diff
of what was compared.
"""

from __future__ import annotations

import enum
import json
import shlex
import shutil
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from .arguments import ByLine
from .cases import VALUES, Link, Named, Shared, Suite, SuiteSetup
from .checks import Context, Mismatch
from .lines import Line
from .observe import Observation, run
from .tools import Pair


class Outcome(enum.Enum):
    """How a case went."""

    PASS = "PASS"  # noqa: S105 - an outcome, not a password
    FAIL = "FAIL"
    SKIP = "skip"


@dataclass(frozen=True)
class Result:
    """How a case went, and the report of it: for a skip its reason, for a
    failure what differs and how to rerun it."""

    named: Named
    outcome: Outcome
    detail: str = ""


def printable(text: str) -> str:
    """`text` with each byte that is not UTF-8 (held as a surrogate escape,
    as an argument such as an HMAC key of raw bytes is) written as `\\xNN`,
    so that it can be printed."""
    raw = text.encode("utf-8", "surrogateescape")
    return raw.decode("utf-8", "backslashreplace")


def _rerun(o: Observation) -> str:
    command = shlex.join(o.command)
    return f"cd {shlex.quote(str(o.cwd))} && {printable(command)}"


def _failure(
    mismatches: Sequence[Mismatch], o: Observation, b: Observation
) -> str:
    out = []
    for m in mismatches:
        out.append(m.what)
        out.extend(f"  {line}" for line in m.diff())
        out.extend(f"  {line}" for line in Mismatch.lines(m.note))
    out.append(f"openssl: {_rerun(o)}")
    out.append(f"baldssl: {_rerun(b)}")
    return "\n".join(out)


class MissingInputError(Exception):
    """A shared input or value the suite's setup did not write."""


def _arguments(named: Named, shared: Path | None, line: Line) -> list[str]:
    """The case's arguments: its `ByLine`s expanded for `line`, its
    `Value`s resolved from what the suite's setup recorded."""
    values: dict[str, int] | None = None
    out: list[str] = []
    for a in named.case.args:
        if isinstance(a, str):
            out.append(a)
        elif isinstance(a, ByLine):
            out.extend(a.on(line))
        else:
            if values is None:
                path = None if shared is None else shared / VALUES
                values = (
                    json.loads(path.read_text())
                    if path is not None and path.is_file()
                    else {}
                )
            if a.name not in values:
                raise MissingInputError(
                    f"value {a.name} was not recorded by the setup of suite "
                    f"{named.suite}"
                )
            out.append(a.render(values))
    return out


def _prepare(directory: Path, named: Named, shared: Path | None) -> None:
    directory.mkdir(parents=True)
    for name, content in named.case.files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, Shared):
            source = None if shared is None else shared / content.name
            if source is None or not source.is_file():
                raise MissingInputError(
                    f"input {name}: {content.name} was not written by the "
                    f"setup of suite {named.suite}"
                )
            shutil.copyfile(source, path)
        elif isinstance(content, Path):
            shutil.copyfile(content, path)
        elif isinstance(content, Link):
            path.symlink_to(content.target)
        else:
            path.write_bytes(content)


def run_case(
    pair: Pair,
    named: Named,
    directory: Path,
    timeout_s: float,
    shared: Path | None = None,
) -> Result:
    """Runs one case in `directory`, which must not exist yet, with
    `shared` the directory its suite's setup wrote in."""
    reason = named.case.skip_reason(pair.line, pair.platform)
    if reason is not None:
        return Result(named, Outcome.SKIP, reason)
    case = named.case
    sides = []
    for tool in (pair.openssl, pair.baldssl):
        cwd = directory / tool.name
        try:
            args = _arguments(named, shared, pair.line)
            _prepare(cwd, named, shared)
        except MissingInputError as e:
            return Result(named, Outcome.FAIL, str(e))
        sides.append(run(tool, args, cwd, case.stdin, timeout_s))
    o, b = sides
    if o.exit is None or b.exit is None:
        who = "OpenSSL" if o.exit is None else "baldssl"
        detail = _failure(
            [Mismatch(f"{who} did not finish in {timeout_s:g} s")], o, b
        )
        return Result(named, Outcome.FAIL, detail)
    ctx = Context(pair, timeout_s)
    mismatches = [m for c in case.checks if (m := c(ctx, o, b)) is not None]
    if mismatches:
        return Result(named, Outcome.FAIL, _failure(mismatches, o, b))
    return Result(named, Outcome.PASS)


def set_up(
    pair: Pair,
    suites: Sequence[Suite],
    cases: Sequence[Named],
    work: Path,
    timeout_s: float,
) -> dict[str, Path]:
    """Runs the setup of each suite with a case to run on this line, once,
    each in its own directory under `work`; returns those directories by
    suite name. A setup raises `SetupError` when it cannot make its
    inputs."""
    running = {
        n.suite
        for n in cases
        if n.case.skip_reason(pair.line, pair.platform) is None
    }
    directories = {}
    for suite in suites:
        if suite.setup is None or suite.name not in running:
            continue
        directory = work / f"suite-{suite.name}"
        directory.mkdir(parents=True)
        suite.setup(SuiteSetup(pair, directory, timeout_s))
        directories[suite.name] = directory
    return directories


@dataclass(frozen=True)
class Job:
    """Runs the cases of one run: each in a directory of its own under
    `work`, numbered by its place, with its suite's setup directory."""

    pair: Pair
    work: Path
    timeout_s: float
    shared: Mapping[str, Path]

    def __call__(self, item: tuple[int, Named]) -> Result:
        """Runs case `item` (its index and the case)."""
        i, named = item
        return run_case(
            self.pair,
            named,
            self.work / f"{i:05d}",
            self.timeout_s,
            self.shared.get(named.suite),
        )


def run_all(
    pair: Pair,
    suites: Sequence[Suite],
    cases: Sequence[Named],
    work: Path,
    jobs: int,
    timeout_s: float,
    report: Callable[[int, Result], None],
) -> list[Result]:
    """Runs the setups `cases` need, then `cases` under `work`, `jobs` at a
    time, calling `report` on each result with its number (from 1), in the
    order of the cases."""
    job = Job(
        pair, work, timeout_s, set_up(pair, suites, cases, work, timeout_s)
    )
    results = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for number, result in enumerate(pool.map(job, enumerate(cases)), 1):
            report(number, result)
            results.append(result)
    return results
