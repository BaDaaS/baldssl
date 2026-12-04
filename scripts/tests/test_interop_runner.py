"""Cases, the runner and the command line of the harness, against fake
binaries whose output each test chooses."""

from pathlib import Path

import pytest
from conftest import (
    OPENSSL_VERSION,
    baldssl_version,
    fake_pair,
    fake_program,
)
from interop.cases import Case, Named, Suite, collect, skip_on
from interop.checks import same_exit, same_file, same_mode, same_stdout
from interop.lines import Line
from interop.runner import Outcome, run_case
from interop.tools import Pair, SetupError, Tool, probe


def named(case: Case) -> Named:
    return Named(f"t/{case.name}", "t", case)


CHECKS = (
    same_exit(),
    same_stdout(),
    same_file("out.txt"),
    same_mode("out.txt"),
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


def test_a_deliberately_different_stdout_fails_with_a_diff(
    tmp_path: Path,
) -> None:
    broken = fake_pair(tmp_path / "bin", extra_arg="extra")
    case = Case("stdout", ("x509", "-noout"), (same_stdout(),))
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
        collect([Suite("t", lambda: [case, case])])
