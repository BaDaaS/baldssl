"""The laws of the harness's checks and normalizations."""

import re
from pathlib import Path

import pytest
from conftest import fake_program
from interop.checks import (
    HEX_DUMP,
    AnyOf,
    Between,
    BothSucceed,
    Check,
    Compose,
    Context,
    DropLines,
    Fails,
    FilesAgree,
    FirstLines,
    Mask,
    Normalization,
    OpenSSLAccepts,
    OpenSSLPrintsStdoutBack,
    Prints,
    SameExit,
    SameFile,
    SameFileOrNone,
    SameMode,
    SameSeenByOpenSSL,
    SameStderr,
    SameStdout,
    SameSuccess,
    Side,
    Succeeds,
    ThroughFirst,
    mask_hex_dumps,
    unchanged,
    without_error_stack,
    without_trailing_newlines,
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
    SameExit(),
    SameSuccess(),
    SameStdout(),
    SameStderr(),
    SameStderr(without_error_stack, without_error_stack),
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
    assert not holds(SameStdout(), a, observation(1, b"abd\n", a.stderr))
    assert not holds(
        SameStderr(), a, observation(1, a.stdout, b"x: use -help\n")
    )
    assert not holds(SameExit(), a, observation(2, a.stdout, a.stderr))
    assert not holds(SameSuccess(), a, observation(0, a.stdout, a.stderr))
    assert holds(SameSuccess(), a, observation(2, a.stdout, a.stderr))


def test_a_mismatch_carries_the_compared_values() -> None:
    m = SameStdout()(
        CTX, observation(stdout=b"a\n"), observation(stdout=b"b\n")
    )
    assert m is not None
    assert (m.openssl, m.baldssl) == (b"a\n", b"b\n")


def test_error_stack_is_removed_from_openssls_side_only() -> None:
    stack = b"msg\n80A2:error:1E08010C:DECODER routines::unsupported:x.c:1:\n"
    check = SameStderr(openssl=without_error_stack)
    assert holds(check, observation(stderr=stack), observation(stderr=b"msg\n"))
    # baldssl printing an error stack is a difference.
    assert not holds(
        check, observation(stderr=b"msg\n"), observation(stderr=stack)
    )


def test_files_and_modes() -> None:
    key = observation(files={"k.pem": File(b"key", 0o600)})
    assert holds(SameFile("k.pem"), key, key)
    assert holds(SameMode("k.pem"), key, key)
    assert not holds(SameFile("k.pem"), key, SAMPLES[6])
    assert holds(SameMode("k.pem"), key, SAMPLES[6])
    assert not holds(SameMode("k.pem"), key, SAMPLES[5])
    for check in (SameFile("k.pem"), SameMode("k.pem")):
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
    check = OpenSSLAccepts(["pkey", "-in", "k.pem"])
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
    f, g = DropLines(p), DropLines(q)
    union = DropLines(re.compile(p.pattern + rb"|" + q.pattern))
    for output in OUTPUTS:
        # Commutative, idempotent, and the composite is the filter for the
        # union of the patterns.
        assert Compose(f, g)(output) == Compose(g, f)(output)
        assert Compose(f, f)(output) == f(output)
        assert Compose(f, g)(output) == union(output)


def test_compose_has_unchanged_as_identity_and_is_associative() -> None:
    f, g, h = (DropLines(p) for p in PATTERNS[:3])
    for output in OUTPUTS:
        assert Compose()(output) == output
        assert Compose(unchanged, f)(output) == f(output)
        assert Compose(f, unchanged)(output) == f(output)
        assert Compose(Compose(f, g), h)(output) == Compose(f, Compose(g, h))(
            output
        )


# asn1parse listings, and text that only looks like one.
LISTINGS = [
    b"    0:d=0  hl=2 l= 119 cons: SEQUENCE\n"
    b"    5:d=1  hl=2 l=  32 prim:  OCTET STRING      [HEX DUMP]:04A1B2\n",
    b"[HEX DUMP]:AB:CD\n",
    b"[HEX DU[HEX DUMP]:0MP]:1",
    b"[HEX DUMP]:\n[HEX DUMP]:<masked>\n",
    b"no dump at all\n",
]


@pytest.mark.parametrize("listing", LISTINGS)
def test_mask_hex_dumps_is_idempotent(listing: bytes) -> None:
    assert mask_hex_dumps(mask_hex_dumps(listing)) == mask_hex_dumps(listing)


def test_mask_hex_dumps_keeps_the_structure_and_hides_the_values() -> None:
    a = b"    5:d=1  hl=2 l=  32 prim:  OCTET STRING      [HEX DUMP]:04A1B2\n"
    b = a.replace(b"04A1B2", b"FF0000")
    assert mask_hex_dumps(a) == mask_hex_dumps(b)
    assert mask_hex_dumps(a) != mask_hex_dumps(a.replace(b"d=1", b"d=2"))


def test_erasing_hex_dumps_would_not_be_idempotent() -> None:
    erase = Mask(HEX_DUMP, b"")
    adversarial = b"[HEX DU[HEX DUMP]:0MP]:1"
    assert erase(adversarial) == b"[HEX DUMP]:1"
    assert erase(erase(adversarial)) != erase(adversarial)


def openssl_faked_by(tmp_path: Path, fake: str) -> Context:
    """A context whose OpenSSL is the fake `fakes/<fake>.py`."""
    openssl = fake_program(tmp_path / "bin", "openssl", fake)
    pair = Pair(
        Tool("openssl", (str(openssl),)), CTX.pair.baldssl, "3.5.9", Line.V3_5
    )
    return Context(pair, 10.0)


def sides(
    tmp_path: Path, o: bytes, b: bytes
) -> tuple[Observation, Observation]:
    """Two observations whose directories hold `k.pem` with `o` and `b`."""
    out = []
    for name, content in (("o", o), ("b", b)):
        d = tmp_path / name
        d.mkdir(parents=True)
        (d / "k.pem").write_bytes(content)
        out.append(observation(cwd=d))
    return out[0], out[1]


def test_same_seen_by_openssl_compares_through_the_view(tmp_path: Path) -> None:
    ctx = openssl_faked_by(tmp_path, "fake_asn1parse")
    check = SameSeenByOpenSSL(["asn1parse", "-in", "k.pem"], mask_hex_dumps)
    for i, (o, b, ok) in enumerate(
        (
            (b"SEQ AA", b"SEQ BB", True),
            (b"SEQ AA", b"SET AA", False),
            (b"SEQ AA", b"bad", False),
        )
    ):
        m = check(ctx, *sides(tmp_path / str(i), o, b))
        assert (m is None) == ok
    m = check(ctx, *sides(tmp_path / "x", b"SEQ AA", b"bad"))
    assert m is not None
    assert "what baldssl wrote" in m.what
    assert m.note == b"unreadable\n"


def test_openssl_prints_stdout_back(tmp_path: Path) -> None:
    ctx = openssl_faked_by(tmp_path, "fake_pkey_text")
    check = OpenSSLPrintsStdoutBack(["pkey", "-text"])
    fixed = observation(stdout=b"key text", cwd=tmp_path)
    moved = observation(stdout=b"key", cwd=tmp_path)
    assert check(ctx, observation(), fixed) is None
    m = check(ctx, observation(), moved)
    assert m is not None
    assert (m.openssl, m.baldssl) == (b"key text", b"key")


@pytest.mark.parametrize("a", EQUIVALENCES, ids=lambda c: c.name)
@pytest.mark.parametrize("b", EQUIVALENCES, ids=lambda c: c.name)
def test_any_of_is_the_union_of_relations(a: Check, b: Check) -> None:
    c = SameStdout()
    for o in SAMPLES:
        for p in SAMPLES:
            union = holds(a, o, p) or holds(b, o, p)
            assert holds(AnyOf(a, b), o, p) == union
            assert holds(AnyOf(b, a), o, p) == union
            assert holds(AnyOf(a, a), o, p) == holds(a, o, p)
            assert holds(AnyOf(a), o, p) == holds(a, o, p)
            assert holds(AnyOf(AnyOf(a, b), c), o, p) == holds(
                AnyOf(a, AnyOf(b, c)), o, p
            )


def test_any_of_reports_every_reason_and_needs_a_check() -> None:
    m = AnyOf(SameExit(), SameStdout())(
        CTX, observation(1, b"a"), observation(2, b"b")
    )
    assert m is not None
    assert m.what.startswith("none holds: exit status differs")
    assert "standard output differs" in m.what
    with pytest.raises(ValueError, match="needs a check"):
        AnyOf()


def test_both_succeed_is_stricter_than_same_success() -> None:
    for o in SAMPLES:
        for p in SAMPLES:
            if holds(BothSucceed(), o, p):
                assert holds(SameSuccess(), o, p)
    failing = observation(exit_code=1)
    assert holds(SameSuccess(), failing, failing)
    m = BothSucceed()(CTX, failing, failing)
    assert m is not None
    assert m.what == "not both succeed: OpenSSL exit 1, baldssl exit 1"


@pytest.mark.parametrize("output", OUTPUTS)
@pytest.mark.parametrize("n", [0, 1, 2, 5])
def test_first_lines_is_idempotent(output: bytes, n: int) -> None:
    keep = FirstLines(n)
    assert keep(keep(output)) == keep(output)


def test_first_lines_does_not_commute_with_drop_lines() -> None:
    # Two lines of error stack, then the message: dropping first keeps the
    # message; keeping two lines first keeps only the stack, then nothing.
    stderr = b"80A2:error:a\n80A2:error:b\ndgst: the message\n"
    drop = DropLines(re.compile(rb".*:error:"))
    assert Compose(drop, FirstLines(2))(stderr) == b"dgst: the message\n"
    assert Compose(FirstLines(2), drop)(stderr) == b""


def test_without_trailing_newlines_is_idempotent() -> None:
    for output in OUTPUTS:
        once = without_trailing_newlines(output)
        assert without_trailing_newlines(once) == once
        assert not once.endswith(b"\n")


def test_through_first_keeps_the_lines_through_the_first_match() -> None:
    through = ThroughFirst(re.compile(rb"failed"))
    assert through(b"a\nb failed\nc\nd failed\n") == b"a\nb failed\n"
    assert through(b"a\nb\n") == b"a\nb\n"
    for output in OUTPUTS:
        assert through(through(output)) == through(output)
    # It does not commute with dropping lines: the dropped line was the one
    # it stopped at.
    stderr = b"x:error: verification failed\nreport\n"
    drop = DropLines(re.compile(rb".*:error:"))
    assert Compose(through, drop)(stderr) == b""
    assert Compose(drop, through)(stderr) == b"report\n"


def test_any_of_keeps_the_diff_of_its_comparison() -> None:
    m = AnyOf(Fails(Side.OPENSSL), SameStdout())(
        CTX, observation(stdout=b"86400"), observation(stdout=b"86401")
    )
    assert m is not None
    assert (m.openssl, m.baldssl) == (b"86400", b"86401")


def test_between_keeps_the_ranges_as_sed_does() -> None:
    keep = Between(re.compile(rb"^X509v3"), re.compile(rb"Signature"))
    text = b"a\nX509v3 extensions:\n  b\nSignature Algorithm\nc\nX509v3 x\nd\n"
    assert keep(text) == (
        b"X509v3 extensions:\n  b\nSignature Algorithm\nX509v3 x\nd\n"
    )
    for output in [*OUTPUTS, text]:
        assert keep(keep(output)) == keep(output)


def test_one_side_checks() -> None:
    ok, ko = observation(exit_code=0), observation(exit_code=1, stderr=b"no")
    assert holds(Succeeds(Side.BALDSSL), ko, ok)
    assert not holds(Succeeds(Side.BALDSSL), ok, ko)
    assert holds(Fails(Side.OPENSSL), ko, ok)
    assert not holds(Fails(Side.OPENSSL), ok, ko)
    said = observation(exit_code=0, stderr=b"verify failure\n")
    assert holds(Prints(Side.OPENSSL, re.compile(rb"verify failure")), said, ok)
    assert not holds(
        Prints(Side.OPENSSL, re.compile(rb"verify failure")), ok, said
    )


def test_files_agree_and_same_file_or_none() -> None:
    two = observation(files={"a": File(b"x", 0o644), "b": File(b"x", 0o644)})
    other = observation(files={"a": File(b"x", 0o644), "b": File(b"y", 0o644)})
    assert holds(FilesAgree(Side.BALDSSL, "a", "b"), other, two)
    assert not holds(FilesAgree(Side.BALDSSL, "a", "b"), two, other)
    none = observation()
    assert holds(SameFileOrNone("a"), none, none)
    assert holds(SameFileOrNone("a"), two, two)
    assert not holds(SameFileOrNone("a"), two, none)
    assert not holds(SameFileOrNone("b"), two, other)
