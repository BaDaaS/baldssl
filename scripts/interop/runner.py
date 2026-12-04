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

import difflib
import enum
import shlex
import shutil
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from .cases import Named
from .checks import Context, Mismatch
from .observe import Observation, run
from .tools import Pair

# The most lines of a diff a failure shows.
MAX_DIFF_LINES = 20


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


def _text(data: bytes) -> list[str]:
    return data.decode(errors="backslashreplace").splitlines()


def _diff(m: Mismatch) -> list[str]:
    if m.openssl is None or m.baldssl is None:
        return []
    lines = list(
        difflib.unified_diff(
            _text(m.openssl),
            _text(m.baldssl),
            "openssl",
            "baldssl",
            lineterm="",
        )
    )
    if len(lines) > MAX_DIFF_LINES:
        lines = [*lines[:MAX_DIFF_LINES], "..."]
    return lines


def _rerun(o: Observation) -> str:
    return f"cd {shlex.quote(str(o.cwd))} && {shlex.join(o.command)}"


def _failure(
    mismatches: Sequence[Mismatch], o: Observation, b: Observation
) -> str:
    out = []
    for m in mismatches:
        out.append(m.what)
        out.extend(f"  {line}" for line in _diff(m))
        out.extend(f"  {line}" for line in _text(m.note))
    out.append(f"openssl: {_rerun(o)}")
    out.append(f"baldssl: {_rerun(b)}")
    return "\n".join(out)


def _prepare(directory: Path, named: Named) -> None:
    directory.mkdir(parents=True)
    for name, content in named.case.files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, Path):
            shutil.copyfile(content, path)
        else:
            path.write_bytes(content)


def run_case(
    pair: Pair, named: Named, directory: Path, timeout_s: float
) -> Result:
    """Runs one case in `directory`, which must not exist yet."""
    reason = named.case.skip_reason(pair.line)
    if reason is not None:
        return Result(named, Outcome.SKIP, reason)
    case = named.case
    sides = []
    for tool in (pair.openssl, pair.baldssl):
        cwd = directory / tool.name
        _prepare(cwd, named)
        sides.append(run(tool, case.args, cwd, case.stdin, timeout_s))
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


def run_all(
    pair: Pair,
    cases: Sequence[Named],
    work: Path,
    jobs: int,
    timeout_s: float,
    report: Callable[[int, Result], None],
) -> list[Result]:
    """Runs `cases` under `work`, `jobs` at a time, calling `report` on
    each result with its number (from 1), in the order of the cases."""

    def one(item: tuple[int, Named]) -> Result:
        i, named = item
        return run_case(pair, named, work / f"{i:05d}", timeout_s)

    results = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for number, result in enumerate(pool.map(one, enumerate(cases)), 1):
            report(number, result)
            results.append(result)
    return results
