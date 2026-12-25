"""`make ci` and CI run the same checks, so that a push that passed `make ci`
does not break CI:

- each prerequisite of `make ci` is a `make` target that a workflow under
  .github/workflows calls, so that no check runs only on a laptop;
- each target a workflow calls is in `make ci` (or in check-hygiene, which
  it runs), or in CI_ONLY with the reason it cannot run locally."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"

# A `make` call in a workflow step: its first word after the options.
MAKE_CALL = re.compile(r"\bmake(?:\s+-\w+)*\s+([a-z][a-z0-9-]*)")

# The aggregates `make ci` runs whose prerequisites CI also calls one by
# one.
AGGREGATES = ("ci", "check-hygiene", "check-website")

# What CI runs that `make ci` does not, and why.
CI_ONLY = {
    "ci-changes": "CI's plumbing: which jobs a change needs",
    "ci-install-cross": "installs apt packages and QEMU on a CI runner",
    "ci-enable-kvm": "changes the udev rules of a CI runner",
    "check-golden": "regenerates the golden files with three OpenSSL builds",
    "interop": "compares baldssl with an OpenSSL build",
    "interop-wasi": "compares the WASI build with an OpenSSL build",
    "website-examples": "runs the website's commands against an OpenSSL build",
    "website-examples-wasi": "runs them against an OpenSSL build too",
    "website-e2e": "needs Playwright's Chromium and an OpenSSL build",
    "website-install": "pages.yml's npm ci; make ci installs when needed",
    "check-urls": "reaches every URL over the network",
    "coverage": "needs cargo-tarpaulin; a report, not a check",
    "lean": "downloads Mathlib, several gigabytes",
    "test-os-rng-glibc": "runs in Linux containers",
    "test-os-rng-musl": "needs a musl target and a Linux runner",
    "test-os-rng-android": "runs in an Android emulator",
    "fuzz": "needs nightly and runs for minutes; check-fuzz compiles it",
    "mutants": "runs for hours",
    "platform-versions": "reads every upstream and needs Android's SDK",
}


def prerequisites(makefile: str, target: str) -> set[str]:
    """The prerequisites of `target`, its line continuations joined."""
    joined = makefile.replace("\\\n", " ")
    match = re.search(rf"^{re.escape(target)}:([^#\n]*)", joined, re.MULTILINE)
    if match is None:
        raise LookupError(target)
    return set(match.group(1).split())


def recipe_targets(makefile: str, target: str) -> set[str]:
    """The targets `target`'s recipe runs with `$(MAKE)`."""
    joined = makefile.replace("\\\n", " ")
    match = re.search(
        rf"^{re.escape(target)}:.*\n((?:\t.*\n)*)", joined, re.MULTILINE
    )
    if match is None:
        raise LookupError(target)
    calls = re.findall(
        r"\$\(MAKE\)((?:[ \t]+[a-z][a-z0-9-]*)+)", match.group(1)
    )
    return {t for call in calls for t in call.split()}


def local(makefile: str) -> set[str]:
    """Every target `make ci` runs, through its aggregates."""
    out: set[str] = set()
    for target in AGGREGATES:
        out |= prerequisites(makefile, target) | recipe_targets(
            makefile, target
        )
    return out


def called(texts: list[str]) -> set[str]:
    """The targets the workflow `texts` run with `make`, comments aside."""
    return {
        m.group(1)
        for text in texts
        for line in text.splitlines()
        if not line.lstrip().startswith("#")
        for m in MAKE_CALL.finditer(line)
    }


@pytest.fixture
def makefile() -> str:
    return (ROOT / "Makefile").read_text(encoding="utf-8")


@pytest.fixture
def workflows() -> set[str]:
    texts = [p.read_text(encoding="utf-8") for p in WORKFLOWS.glob("*.y*ml")]
    return called(texts)


def test_prerequisites_join_continued_lines() -> None:
    makefile = "ci: a b \\\n\tc ## help\nother: d\n"
    assert prerequisites(makefile, "ci") == {"a", "b", "c"}


def test_recipe_targets_reads_the_make_calls() -> None:
    makefile = "agg: dep ## help\n\t$(MAKE) a b\n\techo c\nnext:\n"
    assert recipe_targets(makefile, "agg") == {"a", "b"}


def test_called_reads_options_and_skips_comments() -> None:
    text = (
        "run: make -s ci-changes X=1\n# a failure of make fails\nrun: make lint"
    )
    assert called([text]) == {"ci-changes", "lint"}


def test_every_check_of_make_ci_runs_in_a_workflow(
    makefile: str, workflows: set[str]
) -> None:
    missing = prerequisites(makefile, "ci") - set(AGGREGATES) - workflows
    assert not missing, f"make ci runs checks no workflow runs: {missing}"


def test_every_check_of_ci_runs_in_make_ci_or_says_why_not(
    makefile: str, workflows: set[str]
) -> None:
    missing = workflows - local(makefile) - set(CI_ONLY)
    assert not missing, f"CI runs checks make ci does not: {missing}"


def test_every_ci_only_target_is_one_ci_runs(workflows: set[str]) -> None:
    stale = set(CI_ONLY) - workflows
    assert not stale, f"CI_ONLY names targets no workflow runs: {stale}"
