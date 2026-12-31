"""Cases, the runner and the command line of the harness, against fake
binaries whose output each test chooses."""

import dataclasses
from pathlib import Path

import pytest
from conftest import (
    OPENSSL_VERSION,
    baldssl_version,
    fake_pair,
    fake_program,
)
from interop.arguments import Value
from interop.cases import (
    Case,
    Link,
    Named,
    Shared,
    Skip,
    Suite,
    SuiteSetup,
    collect,
    skip_for,
    skip_on,
)
from interop.checks import SameExit, SameFile, SameMode, SameStdout
from interop.lines import Line
from interop.runner import Outcome, Result, printable, run_all, run_case
from interop.tools import Pair, Platform, SetupError, Tool, probe
from interop.wasi import UTF8_ARGUMENTS, utf8_skips


def named(case: Case) -> Named:
    return Named(f"t/{case.name}", "t", case)


CHECKS = (
    SameExit(),
    SameStdout(),
    SameFile("out.txt"),
    SameMode("out.txt"),
)


def test_probe_finds_the_line(pair: Pair) -> None:
    assert (pair.version, pair.line) == ("3.5.9", Line.V3_5)


def test_probe_refuses_libressl(tmp_path: Path) -> None:
    openssl = fake_program(tmp_path, "openssl", version="LibreSSL 3.3.6")
    baldssl = fake_program(tmp_path, "baldssl", version=baldssl_version())
    with pytest.raises(SetupError, match="not an OpenSSL release line"):
        probe(Tool.at("openssl", str(openssl)), Tool.at("b", str(baldssl)))


def test_probe_refuses_baldssl_built_for_another_line(tmp_path: Path) -> None:
    openssl = fake_program(tmp_path, "openssl", version=OPENSSL_VERSION)
    baldssl = fake_program(
        tmp_path, "baldssl", version=baldssl_version("openssl-4")
    )
    with pytest.raises(SetupError, match="make build-for-openssl OPENSSL="):
        probe(Tool.at("openssl", str(openssl)), Tool.at("b", str(baldssl)))


def test_a_missing_binary_is_a_setup_error(tmp_path: Path) -> None:
    with pytest.raises(SetupError, match="no such file"):
        Tool.at("openssl", str(tmp_path / "nothing"))


def test_a_case_passes_with_inputs_in_each_sides_directory(
    pair: Pair, tmp_path: Path
) -> None:
    source = tmp_path / "source.txt"
    source.write_bytes(b"from a path")
    case = Case(
        "inputs", ("x509", "-in", "in.txt"), CHECKS, files={"in.txt": source}
    )
    result = run_case(pair, named(case), tmp_path / "run", 10)
    assert result.outcome is Outcome.PASS, result.detail
    for side in ("openssl", "baldssl"):
        assert (
            tmp_path / "run" / side / "out.txt"
        ).read_bytes() == b"from a path"


def test_a_link_input_is_a_symbolic_link_in_each_sides_directory(
    pair: Pair, tmp_path: Path
) -> None:
    case = Case(
        "link",
        ("x509", "-noout"),
        (SameExit(),),
        files={"dir/broken.0": Link("missing.pem")},
    )
    result = run_case(pair, named(case), tmp_path / "run", 10)
    assert result.outcome is Outcome.PASS, result.detail
    for side in ("openssl", "baldssl"):
        link = tmp_path / "run" / side / "dir" / "broken.0"
        assert link.is_symlink()
        assert link.readlink() == Path("missing.pem")
        assert not link.exists()


def test_a_deliberately_different_stdout_fails_with_a_diff(
    tmp_path: Path,
) -> None:
    broken = fake_pair(tmp_path / "bin", extra_arg="extra")
    case = Case("stdout", ("x509", "-noout"), (SameStdout(),))
    result = run_case(broken, named(case), tmp_path / "run", 10)
    assert result.outcome is Outcome.FAIL
    assert "standard output differs" in result.detail
    assert "-x509 -noout" in result.detail
    assert "+x509 -noout extra" in result.detail
    assert "openssl: cd " in result.detail
    assert "baldssl: cd " in result.detail


def test_a_wrong_exit_status_and_mode_fail(tmp_path: Path) -> None:
    broken = fake_pair(tmp_path / "bin", mode=0o644, failure=2)
    result = run_case(
        broken, named(Case("bad", ("x509", "fail"), CHECKS)), tmp_path / "r", 10
    )
    assert result.outcome is Outcome.FAIL
    assert (
        "exit status differs: OpenSSL exit 1, baldssl exit 2" in result.detail
    )
    assert "file out.txt: mode 644, OpenSSL's is 600" in result.detail


def test_a_skipped_line_does_not_run(pair: Pair, tmp_path: Path) -> None:
    case = Case(
        "skipped",
        ("x509",),
        CHECKS,
        skips=(skip_on(Line.V3_5, reason="the reason"),),
    )
    result = run_case(pair, named(case), tmp_path / "run", 10)
    assert (result.outcome, result.detail) == (Outcome.SKIP, "the reason")
    assert not (tmp_path / "run").exists()


def test_a_platform_skip_applies_on_every_line_of_its_platform(
    pair: Pair, tmp_path: Path
) -> None:
    case = Case(
        "wasi only",
        ("x509",),
        CHECKS,
        skips=(skip_for(Platform.WASI, reason="the runtime"),),
    )
    wasi = dataclasses.replace(pair, platform=Platform.WASI)
    result = run_case(wasi, named(case), tmp_path / "wasi", 10)
    assert (result.outcome, result.detail) == (Outcome.SKIP, "the runtime")
    assert run_case(pair, named(case), tmp_path / "n", 10).outcome is not (
        Outcome.SKIP
    )
    for line in Line:
        assert case.skip_reason(line, Platform.WASI) == "the runtime"
        assert case.skip_reason(line, Platform.NATIVE) is None


def test_a_skip_is_the_product_of_its_lines_and_platforms() -> None:
    both = Skip(frozenset({Line.V3_0}), "r", frozenset({Platform.WASI}))
    for line in Line:
        for platform in Platform:
            expected = line is Line.V3_0 and platform is Platform.WASI
            assert both.applies(line, platform) is expected
    lines = skip_on(Line.V3_0, reason="r")
    assert lines.applies(Line.V3_0, Platform.WASI)
    assert lines.applies(Line.V3_0, Platform.NATIVE)
    assert not lines.applies(Line.V3_5, Platform.WASI)


def test_a_line_skip_and_a_platform_skip_may_both_apply() -> None:
    case = Case(
        "both",
        ("x509",),
        CHECKS,
        skips=(
            skip_on(Line.V3_0, reason="the line"),
            skip_for(Platform.WASI, reason="the runtime"),
        ),
    )
    # The first that applies is reported.
    assert case.skip_reason(Line.V3_0, Platform.WASI) == "the line"
    assert case.skip_reason(Line.V3_5, Platform.WASI) == "the runtime"
    with pytest.raises(ValueError, match="skipped twice"):
        Case(
            "twice",
            ("x509",),
            CHECKS,
            skips=(
                skip_for(Platform.WASI, reason="a"),
                skip_for(Platform.WASI, reason="b"),
            ),
        )


def test_a_failure_with_a_byte_that_is_not_utf8_prints() -> None:
    raw = "k" + b"\xff".decode("utf-8", "surrogateescape") + "e"
    assert printable(raw) == "k\\xffe"
    assert printable("plain") == "plain"


def test_a_hung_run_fails(pair: Pair, tmp_path: Path) -> None:
    case = Case("hang", ("x509", "hang"), CHECKS)
    result = run_case(pair, named(case), tmp_path / "run", 0.5)
    assert result.outcome is Outcome.FAIL
    assert "did not finish in 0.5 s" in result.detail


def test_cases_and_skips_are_checked() -> None:
    with pytest.raises(ValueError, match="checks something"):
        Case("none", ("x509",), ())
    with pytest.raises(ValueError, match="says why"):
        skip_on(Line.V3_0, reason=" ")
    with pytest.raises(ValueError, match="at least one line"):
        skip_on(reason="no line")
    with pytest.raises(ValueError, match="skipped twice"):
        Case(
            "twice",
            ("x509",),
            CHECKS,
            skips=(
                skip_on(Line.V3_0, reason="a"),
                skip_on(Line.V3_0, Line.V4_0, reason="b"),
            ),
        )


def test_two_cases_with_one_name_are_refused() -> None:
    case = Case("same", ("x509",), CHECKS)
    with pytest.raises(ValueError, match="two cases are named t/same"):
        collect([Suite("t", Cases(case, case))])


class Cases:
    """A suite's cases, fixed."""

    def __init__(self, *cases: Case) -> None:
        self.cases = list(cases)

    def __call__(self) -> list[Case]:
        return self.cases


class WritesShared:
    """A setup that writes `shared.txt` and records each call in `calls`."""

    def __init__(self, calls: list[Path]) -> None:
        self.calls = calls

    def __call__(self, s: SuiteSetup) -> None:
        self.calls.append(s.directory)
        (s.directory / "shared.txt").write_bytes(b"from the setup")


class Refuses:
    """A setup that cannot make its inputs."""

    def __call__(self, _s: SuiteSetup) -> None:
        raise SetupError("cannot make the inputs")


class Records:
    """A setup that records two values."""

    def __call__(self, s: SuiteSetup) -> None:
        s.record("start", 1000)
        s.record("other", 7)


class Nothing:
    """A setup that writes nothing."""

    def __call__(self, _s: SuiteSetup) -> None:
        return


def ignore(number: int, result: Result) -> None:
    """A reporter that shows nothing."""


def setup_suite(calls: list[Path], cases: list[Case]) -> Suite:
    """A suite whose setup writes `shared.txt` and records each call."""
    return Suite("t", Cases(*cases), WritesShared(calls))


def test_a_setup_runs_once_and_its_files_reach_every_case(
    pair: Pair, tmp_path: Path
) -> None:
    calls: list[Path] = []
    case = Case("a", ("x509",), CHECKS, files={"in.txt": Shared("shared.txt")})
    other = Case("b", ("x509",), CHECKS, files={"in.txt": Shared("shared.txt")})
    suite = setup_suite(calls, [case, other])
    results = run_all(
        pair, [suite], collect([suite]), tmp_path / "w", 2, 10, ignore
    )
    assert len(calls) == 1
    assert [r.outcome for r in results] == [Outcome.PASS, Outcome.PASS]
    for i in ("00000", "00001"):
        out = tmp_path / "w" / i / "baldssl" / "out.txt"
        assert out.read_bytes() == b"from the setup"


def test_no_setup_when_every_case_is_skipped(
    pair: Pair, tmp_path: Path
) -> None:
    calls: list[Path] = []
    skipped = Case(
        "a", ("x509",), CHECKS, skips=(skip_on(Line.V3_5, reason="r"),)
    )
    suite = setup_suite(calls, [skipped])
    run_all(pair, [suite], collect([suite]), tmp_path, 1, 10, ignore)
    assert calls == []


def test_a_shared_input_the_setup_did_not_write_fails_the_case(
    pair: Pair, tmp_path: Path
) -> None:
    case = Case("a", ("x509",), CHECKS, files={"in.txt": Shared("absent.txt")})
    suite = setup_suite([], [case])
    [result] = run_all(pair, [suite], collect([suite]), tmp_path, 1, 10, ignore)
    assert result.outcome is Outcome.FAIL
    assert "absent.txt was not written by the setup of suite t" in result.detail


def test_a_failing_setup_stops_the_run(pair: Pair, tmp_path: Path) -> None:
    suite = Suite("t", Cases(Case("a", ("x509",), CHECKS)), Refuses())
    with pytest.raises(SetupError, match="cannot make the inputs"):
        run_all(pair, [suite], collect([suite]), tmp_path, 1, 10, ignore)


def test_a_value_argument_is_what_the_setup_recorded(
    pair: Pair, tmp_path: Path
) -> None:
    case = Case(
        "value",
        ("x509", Value("start", -1), Value("start", 60, "0x{:x}")),
        CHECKS,
    )
    suite = Suite("t", Cases(case), Records())
    [result] = run_all(pair, [suite], collect([suite]), tmp_path, 1, 10, ignore)
    assert result.outcome is Outcome.PASS, result.detail
    out = tmp_path / "00000" / "baldssl" / "out.txt"
    assert out.exists()
    assert Value("start", 60, "0x{:x}").render({"start": 1000}) == "0x424"


def test_a_value_the_setup_did_not_record_fails_the_case(
    pair: Pair, tmp_path: Path
) -> None:
    case = Case("value", ("x509", Value("absent")), CHECKS)
    suite = Suite("t", Cases(case), Nothing())
    [result] = run_all(pair, [suite], collect([suite]), tmp_path, 1, 10, ignore)
    assert result.outcome is Outcome.FAIL
    assert "value absent was not recorded by the setup of suite t" in (
        result.detail
    )


def test_utf8_skips_only_arguments_that_are_not_utf8() -> None:
    assert utf8_skips(("-checkemail", "caf\u00e9@example.com")) == ()
    assert utf8_skips(("-checkemail", "\udce9@example.com")) == (
        UTF8_ARGUMENTS,
    )
