"""The `req` and `x509-req` suites: their cases, names and skips, with the
key fixtures replaced by sixteen keys so that they run without them."""

from pathlib import Path

import pytest
from interop import req, x509_req
from interop.cases import Case
from interop.lines import Line

CURVES = ("P-256",) * 4 + ("P-384",) * 4 + ("P-521",) * 4 + ("ED25519",) * 4


@pytest.fixture
def keypairs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "keypairs.txt"
    lines = [f"{c} aa bb 30{n:02x}" for n, c in enumerate(CURVES, 1)]
    path.write_text("# a comment\n" + "\n".join(lines) + "\n")
    monkeypatch.setattr(req, "KEYPAIRS", path)
    monkeypatch.setattr(x509_req, "KEYPAIRS", path)
    return path


def ran(cases: list[Case], line: Line) -> int:
    return sum(1 for c in cases if c.skip_reason(line) is None)


def test_req_counts_as_the_bash_on_each_line(keypairs: Path) -> None:
    del keypairs
    cases = req.cases()
    assert len({c.name for c in cases}) == len(cases)
    # Per command (req -x509, x509 -req): the serials and the edge
    # validities, which need -not_before (absent from OpenSSL 3.0's req),
    # then the refused serials, a second -set_serial and the far -days.
    dated = len(req.SERIALS) + len(req.EDGE_VALIDITIES)
    undated = len(req.BAD_SERIALS) + 1 + len(req.FAR_DAYS)
    # An RSA request and certificate per key form and digest; the
    # certificate needs -not_before.
    rsa = len(req.RSA_KEYS) * len(req.RSA_DIGESTS)
    # Four cases per RSA -newkey, one per refusal, and -x509 -newkey.
    newkey_rsa = 4 * len(req.NEWKEY_RSA) + len(req.NEWKEY_RSA_REFUSED) + 1
    assert ran(cases, Line.V4_1) == (
        799 + 2 * (dated + undated) + 2 * rsa + newkey_rsa
    )
    assert ran(cases, Line.V3_0) == 710 + 2 * undated + rsa + newkey_rsa


def test_x509_req_counts_as_the_bash_on_each_line(keypairs: Path) -> None:
    del keypairs
    cases = x509_req.cases()
    assert len({c.name for c in cases}) == len(cases)
    # For each CA, the serial files and a missing one.
    serial_files = len(x509_req.authorities()) * (
        len(x509_req.SERIAL_FILES) + 1
    )
    # Per RSA issuing: verified and standard error on every line, and
    # identical from 3.5.
    rsa = len(x509_req.RSA_ISSUING)
    assert ran(cases, Line.V4_1) == 240 + serial_files + 3 * rsa
    assert ran(cases, Line.V3_0) == 240 + serial_files + 2 * rsa


def test_the_cas_are_the_first_key_of_each_curve(keypairs: Path) -> None:
    del keypairs
    assert x509_req.authorities() == [
        ("P-256", 1),
        ("P-384", 5),
        ("P-521", 9),
        ("ED25519", 13),
    ]


@pytest.mark.parametrize(
    ("printed", "seconds"),
    [
        (
            b"notBefore=Dec  5 10:00:00 2026 GMT\n"
            b"notAfter=Dec  6 10:00:00 2026 GMT\n",
            b"86400",
        ),
        (
            b"notBefore=Jan  1 00:00:00 2026 GMT\n"
            b"notAfter=Jan  1 00:00:01 2026 GMT\n",
            b"1",
        ),
    ],
)
def test_validity_is_the_seconds_between_the_bounds(
    printed: bytes, seconds: bytes
) -> None:
    assert req.validity(printed) == seconds
    assert req.validity(req.validity(printed)) == seconds


@pytest.mark.parametrize(
    ("openssl", "baldssl", "allowed"),
    [
        (86400, 86400, True),
        (86401, 86400, True),
        (86400, 86401, False),
        (86402, 86400, False),
        (0, 0, True),
        (1, 0, True),
        (0, 1, False),
    ],
)
def test_the_race_allows_openssl_one_second_more_and_nothing_else(
    openssl: int, baldssl: int, allowed: bool
) -> None:
    assert req.race_allows(openssl, baldssl) is allowed


def test_a_validity_ending_before_it_starts_is_negative() -> None:
    # 3.0's x509 takes -days -1: notAfter a day before notBefore.
    printed = (
        b"notBefore=Dec  6 10:00:00 2026 GMT\n"
        b"notAfter=Dec  5 10:00:00 2026 GMT\n"
    )
    assert req.validity(printed) == b"-86400"
    assert req.race_allows(-86400, -86400)
