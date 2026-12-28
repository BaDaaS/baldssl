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
    per += len(x509.DATE_ARGUMENTS)
    expected = (
        len(generated) * (per + 1)
        + 2 * per
        + len(x509.DIGEST_NAMES)
        # The compressed point, the point off the curve, the other errors.
        + len(x509.KEY_ARGUMENTS)
        + 2
        + len(x509.end_cases())
        + len(x509.identity_cases())
        + len(x509.HASHED_SUBJECTS) * len(x509.HASH_ARGUMENTS)
        + 1
        # Each validity with -dates and the -dateopt sets; the bad values.
        + len(x509.TIMES) * (1 + len(x509.DATE_ARGUMENTS))
        + len(x509.BAD_DATE_FORMATS)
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
    }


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


@pytest.mark.parametrize("length", [0, 1, 0x7F, 0x80, 0xFF, 0x100, 70000])
def test_a_der_element_reads_back_its_contents(length: int) -> None:
    contents = bytes(length)
    element = b"x" + x509.der_tlv(0x04, contents) + b"y"
    start, end = x509.der_element(element, 1)
    assert element[start:end] == contents
    assert end == len(element) - 1


def _fields(der: bytes) -> list[bytes]:
    """The fields of the TBSCertificate of `der`, each a whole element."""
    certificate, _ = x509.der_element(der, 0)
    tbs, tbs_end = x509.der_element(der, certificate)
    fields = []
    while tbs < tbs_end:
        _, end = x509.der_element(der, tbs)
        fields.append(der[tbs:end])
        tbs = end
    return fields


@pytest.mark.parametrize("version", [b"", x509.der_tlv(0xA0, b"\x02\x01\x02")])
def test_with_validity_replaces_the_validity_alone(version: bytes) -> None:
    seq = x509.SEQUENCE
    before = [
        *([version] if version else []),
        x509.der_tlv(0x02, b"\x01"),
        x509.der_tlv(seq, b"algorithm"),
        x509.der_tlv(seq, b"issuer"),
        x509.der_tlv(seq, x509.der_time(b"200101000000Z") * 2),
        x509.der_tlv(seq, b"subject" * 30),
    ]
    tail = x509.der_tlv(seq, b"signature algorithm") + x509.der_tlv(
        0x03, b"\x00sig"
    )
    der = x509.der_tlv(seq, x509.der_tlv(seq, b"".join(before)) + tail)
    times = (b"09990305080910Z", b"99991231235959.123456789Z")
    changed = x509.with_validity(der, *times)
    validity = len(before) - 2
    after = _fields(changed)
    assert after[:validity] == before[:validity]
    assert after[validity + 1 :] == before[validity + 1 :]
    assert after[validity] == x509.der_tlv(
        seq, x509.der_tlv(0x18, times[0]) + x509.der_tlv(0x18, times[1])
    )
    assert changed.endswith(tail)
    # Replacing again with the same times changes nothing.
    assert x509.with_validity(changed, *times) == changed


def test_identity_cases_cover_every_certificate() -> None:
    """Every argument set of the identity checks is a case, on its
    certificate, the mailbox addresses on both mailbox certificates, each
    name distinct."""
    names = [c.name for c in x509.identity_cases()]
    assert len(names) == len(set(names))
    assert len(names) == (
        len(x509.IDENTITY_ARGUMENTS)
        + len(x509.SUBJECT_ARGUMENTS)
        + 2 * len(x509.MAILBOX_ARGUMENTS)
    )
