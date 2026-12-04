"""The reporters: the text people read, and TAP documents a TAP consumer
reads."""

import io
import shutil
import subprocess
from pathlib import Path

import pytest
from interop.cases import Case, Named
from interop.checks import same_exit
from interop.lines import Line
from interop.reporters import Tap, Text, tap_escape, yaml_quote
from interop.runner import Outcome, Result
from interop.tools import Pair, Tool

PAIR = Pair(
    Tool("openssl", ("o",)), Tool("baldssl", ("b",)), "3.5.9", Line.V3_5
)


def result(name: str, outcome: Outcome, detail: str = "") -> Result:
    case = Case(name, ("x509",), (same_exit(),))
    return Result(Named(f"s/{name}", "s", case), outcome, detail)


RESULTS = [
    result("passes", Outcome.PASS),
    result("is # skipped", Outcome.SKIP, "a reason with # and \\"),
    result(
        "fails",
        Outcome.FAIL,
        "standard error differs: it's\n  -a: b\n  +a: c\nopenssl: cd /x && o",
    ),
]


def tap(results: list[Result]) -> str:
    out = io.StringIO()
    t = Tap(out)
    t.start(PAIR, len(results))
    for number, r in enumerate(results, 1):
        t.result(number, r)
    t.end(PAIR, results)
    return out.getvalue()


def test_tap_document() -> None:
    lines = tap(RESULTS).splitlines()
    assert lines[:2] == ["TAP version 13", "1..3"]
    assert "ok 1 - s/passes" in lines
    assert "ok 2 - s/is \\# skipped # SKIP a reason with \\# and \\\\" in lines
    i = lines.index("not ok 3 - s/fails")
    assert lines[i + 1 : i + 5] == [
        "  ---",
        "  message: 'standard error differs: it''s'",
        "  severity: fail",
        "  ...",
    ]
    assert lines[i + 5 : i + 8] == [
        "#   -a: b",
        "#   +a: c",
        "# openssl: cd /x && o",
    ]
    assert lines[-1] == "# s: 1 passed, 1 failed, 1 skipped"


def test_escapes() -> None:
    assert tap_escape("a#b\\c") == "a\\#b\\\\c"
    assert yaml_quote("it's") == "'it''s'"


@pytest.mark.skipif(shutil.which("prove") is None, reason="no prove (Perl)")
def test_prove_reads_the_tap_document(tmp_path: Path) -> None:
    document = tmp_path / "run.tap"
    document.write_text(tap(RESULTS))
    done = subprocess.run(  # noqa: S603 - prove, reading a file we wrote
        ["prove", "-e", "cat", str(document)],  # noqa: S607 - from PATH
        capture_output=True,
        text=True,
        check=False,
    )
    assert "Parse errors" not in done.stdout
    assert "Failed test:  3" in done.stdout
    assert "Tests=3" in done.stdout


def test_text_shows_failures_and_with_verbose_every_case() -> None:
    quiet, loud = io.StringIO(), io.StringIO()
    for out, verbose in ((quiet, False), (loud, True)):
        t = Text(out, verbose=verbose)
        for number, r in enumerate(RESULTS, 1):
            t.result(number, r)
        t.end(PAIR, RESULTS)
    assert "PASS s/passes" not in quiet.getvalue()
    assert "FAIL s/fails\n    standard error differs" in quiet.getvalue()
    assert "PASS s/passes" in loud.getvalue()
    assert "skip s/is # skipped: a reason" in loud.getvalue()
    assert "s: 1 passed, 1 failed, 1 skipped" in quiet.getvalue()
