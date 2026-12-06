"""The command line of the harness: its exit codes, its selection and its
listing, against fake binaries."""

from pathlib import Path

import pytest
from conftest import fake_pair, fake_program
from interop import __main__ as cli
from interop import usage
from interop.tools import Pair


def test_the_command_line_exit_codes(
    pair: Pair,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The fixtures are not needed: any file stands for the certificate.
    certificate = tmp_path / "cert.crt"
    certificate.write_bytes(b"certificate")
    monkeypatch.setattr(usage, "CERTIFICATE", certificate)
    # A baldssl writing a byte OpenSSL does not, on standard error.
    broken = fake_pair(tmp_path / "broken", stderr="x").baldssl.command[0]
    tools = ["--openssl", pair.openssl.command[0]]
    # The fakes behave alike, but are not OpenSSL: only the usage suite,
    # which compares their outputs, can pass with them.
    assert (
        cli.main([*tools, "--baldssl", pair.baldssl.command[0], "usage"]) == 0
    )
    capsys.readouterr()
    tools += ["--baldssl", broken]
    assert cli.main([*tools, "-k", "x509 -nosuch extra"]) == 1
    out = capsys.readouterr().out
    assert "FAIL usage/x509 -nosuch extra" in out
    assert "usage: 0 passed, 1 failed, 0 skipped" in out
    assert "--keep" in out
    assert cli.main([*tools, "-k", "no such case"]) == 2
    assert cli.main([*tools, "nosuite"]) == 2
    assert cli.main(["--list", "-k", "x509 -a -b"]) == 0
    out = capsys.readouterr().out
    assert "usage/x509 -a -b\n    skipped on 3.0: " in out
    assert out.endswith("1 cases\n")


def test_feature_names_the_line_and_checks_baldssl(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    openssl = fake_program(
        tmp_path, "openssl", version="OpenSSL 4.0.3 29 Sep 2026"
    )
    built = fake_program(
        tmp_path, "built", version="baldssl 0.1.0 (feature openssl-4)"
    )
    other = fake_program(
        tmp_path, "other", version="baldssl 0.1.0 (feature openssl-4-1)"
    )
    assert cli.main(["--feature", "--openssl", str(openssl)]) == 0
    assert capsys.readouterr().out == "openssl-4\n"
    args = ["--feature", "--openssl", str(openssl), "--baldssl"]
    assert cli.main([*args, str(built)]) == 0
    assert capsys.readouterr().out == "openssl-4\n"
    assert cli.main([*args, str(other)]) == 2
    assert "make build-for-openssl" in capsys.readouterr().err
    libressl = fake_program(tmp_path, "libressl", version="LibreSSL 3.3.6")
    assert cli.main(["--feature", "--openssl", str(libressl)]) == 2
