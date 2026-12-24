"""CI runs every check `make ci` runs: each prerequisite of the `ci` target
is a `make` target that a workflow under .github/workflows calls, so a check
added to `make ci` alone fails this test rather than running only on a
laptop."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"

# A `make` call in a workflow step: its first word after the options.
MAKE_CALL = re.compile(r"\bmake(?:\s+-\w+)*\s+([a-z][a-z0-9-]*)")


def prerequisites(makefile: str, target: str) -> set[str]:
    """The prerequisites of `target`, its line continuations joined."""
    joined = makefile.replace("\\\n", " ")
    match = re.search(rf"^{re.escape(target)}:([^#\n]*)", joined, re.MULTILINE)
    if match is None:
        raise LookupError(target)
    return set(match.group(1).split())


def called(texts: list[str]) -> set[str]:
    """The targets the workflow `texts` run with `make`."""
    return {m.group(1) for text in texts for m in MAKE_CALL.finditer(text)}


def test_prerequisites_join_continued_lines() -> None:
    makefile = "ci: a b \\\n\tc ## help\nother: d\n"
    assert prerequisites(makefile, "ci") == {"a", "b", "c"}


def test_called_reads_options_and_ignores_variables() -> None:
    text = "run: make -s ci-changes X=1\nrun: make test\nrun: make lint"
    assert called([text]) == {"ci-changes", "test", "lint"}


def test_every_check_of_make_ci_runs_in_a_workflow() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    texts = [p.read_text(encoding="utf-8") for p in WORKFLOWS.glob("*.y*ml")]
    missing = prerequisites(makefile, "ci") - called(texts)
    assert not missing, f"make ci runs checks no workflow runs: {missing}"
