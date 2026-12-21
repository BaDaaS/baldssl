"""The `x509` suite: its certificates, their cases and their names, with
the fixtures replaced by a few files so that it runs without them."""

from pathlib import Path

import pytest
from interop import x509
from interop.cases import Shared
from interop.certificates import CERTIFICATES
from interop.lines import Line
from interop.tools import SetupError

# What each certificate is read with besides cases.txt: DER explicitly and
# detected, written as DER, and the two halves of the reverse direction.
PER_CERTIFICATE = (
    "der-explicit",
    "der-detect",
    "to-der",
    "reverse-der",
    "reverse-pem",
)


@pytest.fixture
def fixtures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Two fixture certificates and two argument sets, in place of the
    fixtures."""
    certs = tmp_path / "certs"
    certs.mkdir()
    for name in ("ed25519", "only-a-fixture"):
        (certs / f"{name}.crt").write_bytes(b"certificate")
    sets = tmp_path / "cases.txt"
    sets.write_text("# a comment\ntext|-text\n\npem|\n")
    monkeypatch.setattr(x509, "FIXTURES", certs)
    monkeypatch.setattr(x509, "ARGUMENT_SETS", sets)
    return tmp_path


def test_the_generated_certificates_are_those_certificates_makes() -> None:
    assert x509.generated() == sorted(c.name for c in CERTIFICATES)
    assert "x25519" in x509.generated()
    assert "rsa3072" in x509.generated()
    assert len(set(x509.generated())) == len(x509.generated())


def test_argument_sets_skip_comments_and_blank_lines(fixtures: Path) -> None:
    del fixtures
    assert x509.argument_sets() == [("text", ("-text",)), ("pem", ())]


def test_every_certificate_has_its_cases_named_by_its_source(
    fixtures: Path,
) -> None:
    del fixtures
    names = [c.name for c in x509.cases()]
    assert len(names) == len(set(names))
    generated = x509.generated()
    per = 2 + len(PER_CERTIFICATE)
    per += len(x509.KEY_ARGUMENTS) + len(x509.HASH_ARGUMENTS)
    expected = (
        len(generated) * (per + 1)
        + 2 * per
        + len(x509.DIGEST_NAMES)
        # The compressed point, the point off the curve, the other errors.
        + len(x509.KEY_ARGUMENTS)
        + 2
        + len(x509.end_cases())
        + len(x509.HASHED_SUBJECTS) * len(x509.HASH_ARGUMENTS)
        + 1
        + 6
    )
    assert len(names) == expected
    # One certificate name, two sources: two distinct cases.
    assert "generated/ed25519/text" in names
    assert "fixtures/ed25519/text" in names
    assert "generated/ed25519/verify" in names
    assert "fixtures/ed25519/verify" not in names


def test_generated_certificates_are_shared_inputs(fixtures: Path) -> None:
    del fixtures
    case = next(c for c in x509.cases() if c.name == "generated/p384/text")
    assert case.files["cert.crt"] == Shared("generated/p384.crt")
    assert case.files["cert.der"] == Shared("der/generated/p384.der")


def test_the_cases_skipped_and_on_which_lines(
    fixtures: Path,
) -> None:
    del fixtures
    skipped = {
        (c.name, line)
        for c in x509.cases()
        for line in Line
        if c.skip_reason(line) is not None
    }
    assert skipped == {
        ("err/unknown-option", Line.V3_0),
        ("names/emails -email", Line.V3_0),
    } | {
        (f"checkend {offset}", line)
        for offset in x509.OFFSETS_BEFORE_START
        for line in (Line.V4_0, Line.V4_1)
    }
    assert set(x509.END_OFFSETS) >= x509.OFFSETS_BEFORE_START


def test_without_the_fixtures_one_case_names_what_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(x509, "ARGUMENT_SETS", tmp_path / "absent.txt")
    [case] = x509.cases()
    assert case.files["cases"] == tmp_path / "absent.txt"


def test_the_off_curve_certificate_changes_the_coordinate_alone() -> None:
    header = x509.COMPRESSED_POINT_HEADER
    x = bytes(range(x509.P256_COORDINATE))
    der = b"before" + header + b"\x02" + x + b"after"
    changed = x509.off_curve(der)
    assert changed == b"before" + header + b"\x02" + b"\xff" * 32 + b"after"
    with pytest.raises(SetupError):
        x509.off_curve(b"no point")
