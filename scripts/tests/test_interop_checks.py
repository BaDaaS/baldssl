"""The laws of the harness's checks and normalizations."""

import re
from pathlib import Path

import pytest
from conftest import fake_program
from interop.checks import (
    Check,
    Context,
    Normalization,
    compose,
    drop_lines,
    openssl_accepts,
    same_exit,
    same_file,
    same_mode,
    same_stderr,
    same_stdout,
    same_success,
    unchanged,
    without_error_stack,
)
from interop.lines import Line
from interop.observe import File, Observation
from interop.tools import Pair, Tool

# Outputs to apply normalizations to: empty, with and without a final
# newline, with error-stack lines first, last and between, and lines that
# only look like the error stack.
OUTPUTS = [
    b"",
    b"\n",
    b"x509: Use -help for summary.\n",
    b"no newline at the end",
    b"40C7E1F9:error:0480006C:PEM routines:get_name:no start line:pem.c:763:\n",
    b"msg\n80A2:error:1E08010C:DECODER routines::unsupported:x.c:1:\nmore\n",
    b"80A2:error:x\nmsg\n80A2:error:y",
    b"  80A2:error: indented, not the stack\n",
    b"80a2:error: lower case, not the stack\n",
    b"error: no thread id\n",
    b"\xff\xfe not UTF-8 \n",
]
NORMALIZATIONS: list[Normalization] = [unchanged, without_error_stack]


@pytest.mark.parametrize("normalize", NORMALIZATIONS)
@pytest.mark.parametrize("output", OUTPUTS)
def test_normalizations_are_idempotent(
    normalize: Normalization, output: bytes
) -> None:
    assert normalize(normalize(output)) == normalize(output)


def test_without_error_stack_removes_exactly_the_stack_lines() -> None:
    assert without_error_stack(OUTPUTS[5]) == b"msg\nmore\n"
    assert without_error_stack(OUTPUTS[6]) == b"msg\n"
    for kept in OUTPUTS[7:]:
        assert without_error_stack(kept) == kept


def observation(
    exit_code: int | None = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
    files: dict[str, File] | None = None,
    cwd: Path = Path("/nonexistent"),
) -> Observation:
    return Observation(("tool",), cwd, exit_code, stdout, stderr, files or {})


CTX = Context(
    Pair(
        Tool("openssl", ("openssl",)),
        Tool("baldssl", ("b",)),
        "3.5.9",
        Line.V3_5,
    ),
    10.0,
)

# Observations that differ in each part a check can look at.
SAMPLES = [
    observation(),
    observation(exit_code=1),
    observation(exit_code=2, stderr=b"err\n"),
    observation(stdout=b"out\n"),
    observation(files={"k.pem": File(b"key", 0o600)}),
    observation(files={"k.pem": File(b"key", 0o644)}),
    observation(files={"k.pem": File(b"other", 0o600)}),
]
# Checks that apply one normalization to both sides: equivalence relations.
EQUIVALENCES: list[Check] = [
    same_exit(),
    same_success(),
    same_stdout(),
    same_stderr(),
    same_stderr(without_error_stack, without_error_stack),
]


def holds(check: Check, a: Observation, b: Observation) -> bool:
    return check(CTX, a, b) is None


@pytest.mark.parametrize("check", EQUIVALENCES, ids=lambda c: c.name)
def test_comparisons_are_equivalence_relations(check: Check) -> None:
    for a in SAMPLES:
        assert holds(check, a, a)
        for b in SAMPLES:
            assert holds(check, a, b) == holds(check, b, a)
            for c in SAMPLES:
                if holds(check, a, b) and holds(check, b, c):
                    assert holds(check, a, c)


def test_a_changed_byte_or_exit_status_fails() -> None:
    a = observation(exit_code=1, stdout=b"abc\n", stderr=b"x: Use -help\n")
    assert not holds(same_stdout(), a, observation(1, b"abd\n", a.stderr))
    assert not holds(
        same_stderr(), a, observation(1, a.stdout, b"x: use -help\n")
    )
    assert not holds(same_exit(), a, observation(2, a.stdout, a.stderr))
    assert not holds(same_success(), a, observation(0, a.stdout, a.stderr))
    assert holds(same_success(), a, observation(2, a.stdout, a.stderr))


def test_a_mismatch_carries_the_compared_values() -> None:
    m = same_stdout()(
        CTX, observation(stdout=b"a\n"), observation(stdout=b"b\n")
    )
    assert m is not None
    assert (m.openssl, m.baldssl) == (b"a\n", b"b\n")


def test_error_stack_is_removed_from_openssls_side_only() -> None:
    stack = b"msg\n80A2:error:1E08010C:DECODER routines::unsupported:x.c:1:\n"
    check = same_stderr(openssl=without_error_stack)
    assert holds(check, observation(stderr=stack), observation(stderr=b"msg\n"))
    # baldssl printing an error stack is a difference.
    assert not holds(
        check, observation(stderr=b"msg\n"), observation(stderr=stack)
    )


def test_files_and_modes() -> None:
    key = observation(files={"k.pem": File(b"key", 0o600)})
    assert holds(same_file("k.pem"), key, key)
    assert holds(same_mode("k.pem"), key, key)
    assert not holds(same_file("k.pem"), key, SAMPLES[6])
    assert holds(same_mode("k.pem"), key, SAMPLES[6])
    assert not holds(same_mode("k.pem"), key, SAMPLES[5])
    for check in (same_file("k.pem"), same_mode("k.pem")):
        m = check(CTX, key, observation())
        assert m is not None
        assert "baldssl" in m.what


def test_openssl_accepts_runs_openssl_in_baldssls_directory(
    tmp_path: Path,
) -> None:
    openssl = fake_program(tmp_path / "bin", "openssl", "fake_accepts")
    ctx = Context(
        Pair(
            Tool("openssl", (str(openssl),)),
            CTX.pair.baldssl,
            "3.5.9",
            Line.V3_5,
        ),
        10.0,
    )
    check = openssl_accepts(["pkey", "-in", "k.pem"])
    for content, accepted in ((b"good", True), (b"bad", False)):
        side = tmp_path / content.decode()
        side.mkdir()
        (side / "k.pem").write_bytes(content)
        m = check(ctx, observation(), observation(cwd=side))
        assert (m is None) == accepted
        if m is not None:
            assert m.note == b"refused\n"


# Line filters: their patterns, and the filters themselves.
PATTERNS = [
    re.compile(rb"[0-9A-F]+:error:"),
    re.compile(rb"msg"),
    re.compile(rb"\s"),
    re.compile(rb"$"),
]


@pytest.mark.parametrize("p", PATTERNS, ids=lambda p: repr(p.pattern))
@pytest.mark.parametrize("q", PATTERNS, ids=lambda p: repr(p.pattern))
def test_line_filters_form_a_semilattice(
    p: re.Pattern[bytes], q: re.Pattern[bytes]
) -> None:
    f, g = drop_lines(p), drop_lines(q)
    union = drop_lines(re.compile(p.pattern + rb"|" + q.pattern))
    for output in OUTPUTS:
        # Commutative, idempotent, and the composite is the filter for the
        # union of the patterns.
        assert compose(f, g)(output) == compose(g, f)(output)
        assert compose(f, f)(output) == f(output)
        assert compose(f, g)(output) == union(output)


def test_compose_has_unchanged_as_identity_and_is_associative() -> None:
    f, g, h = (drop_lines(p) for p in PATTERNS[:3])
    for output in OUTPUTS:
        assert compose()(output) == output
        assert compose(unchanged, f)(output) == f(output)
        assert compose(f, unchanged)(output) == f(output)
        assert compose(compose(f, g), h)(output) == compose(f, compose(g, h))(
            output
        )
