"""The `dgst` suite: its report, its cases and their skips by line, with
the key fixtures replaced by one key of each kind so that it runs without
them."""

from pathlib import Path

import pytest
from interop import dgst
from interop.cases import Case
from interop.keypairs import Algorithm
from interop.lines import Line
from interop.tools import Platform


@pytest.fixture
def keypairs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A P-256 key and an Ed25519 key, in place of the fixtures."""
    path = tmp_path / "keypairs.txt"
    path.write_text("# a comment\nP-256 aa bb 3001\nED25519 cc dd 3002\n")
    monkeypatch.setattr(dgst, "KEYPAIRS", path)
    return path


@pytest.mark.parametrize(
    ("stderr", "report"),
    [
        # The message, without the error stack, whatever precedes it.
        (b"dgst: bad\n80A2:error:x\nmore\nlast\n", b"dgst: bad\nmore"),
        (b"80A2:error:x\n80A2:error:y\ndgst: bad\n", b"dgst: bad"),
        # A line with :error: anywhere is the stack's.
        (b"at :error: here\nkept\n", b"kept"),
        # Trailing newlines do not count, as in $(...).
        (b"one\n\n\n", b"one"),
        (b"", b""),
    ],
)
def test_the_report_is_the_bashs(stderr: bytes, report: bytes) -> None:
    assert dgst.REPORT(stderr) == report
    assert dgst.REPORT(dgst.REPORT(stderr)) == report


def test_case_names_are_unique_and_count_as_expected(keypairs: Path) -> None:
    del keypairs
    cases = dgst.cases()
    names = [c.name for c in cases]
    assert len(names) == len(set(names))
    # The same command from three standard inputs: three cases.
    assert "[dgst -md5] < empty.txt" in names
    assert "[dgst -md5] < random.bin" in names
    assert (
        "key 1 P-256: [dgst -sign key.pem abc.txt abc.txt] < abc.txt" in names
    )
    # RSA: six cases per digest, ten others (the refusals, the 512-bit
    # key's signatures, the key of three primes', a public key in PKCS#1),
    # the -sigopt placements, and every signature under every -sigopt
    # combination with each digest.
    rsa = [n for n in names if n.startswith(("RSA ", "RSA:"))]
    sigopt_cases = (
        len(dgst.SIGOPTS) * len(dgst.RSA_SIGNATURES) * len(dgst.PSS_DIGESTS)
    )
    # The digests OpenSSL refuses on every line have no signature to compare.
    per_digest = len(dgst.RSA_DIGESTS) * 6 - len(dgst.NOT_WITH_RSA)
    assert len(rsa) == per_digest + 10 + sigopt_cases + 6
    assert (
        "RSA: [dgst -sha256 -verify rsapub.pem -sigopt rsa_padding_mode:pss "
        "-sigopt rsa_pss_saltlen:32abc -signature pss-max.sig abc.txt] "
        "< abc.txt" in names
    )


def ran(cases: list[Case], line: Line) -> int:
    return sum(1 for c in cases if c.skip_reason(line) is None)


def test_the_skips_by_line(keypairs: Path) -> None:
    del keypairs
    cases = dgst.cases()
    # On 3.0: SHAKE without a length (2 digests x (6 + 1 + 4)), the Ed25519
    # key's signing cases, and the one-shot cases are skipped; from 3.5,
    # only 3.0's Ed25519 refusal is.
    ed_refused = [c for c in cases if c.skip_reason(Line.V3_5) is not None]
    assert len(ed_refused) == 2
    assert all(c.skip_reason(Line.V3_0) is None for c in ed_refused)
    shake = [
        c
        for c in cases
        if c.skip_reason(Line.V3_0) == dgst.SHAKE_DEFAULT.reason
    ]
    assert len(shake) == 2 * (2 * 3 + 1 + len(dgst.BASED_LENGTHS))
    for line in Line:
        if line is not Line.V3_0:
            assert ran(cases, line) == len(cases) - 2


def test_ed25519_signs_with_its_default_digest_only() -> None:
    assert dgst.digests_of(Algorithm.ED25519) == ("",)
    assert dgst.digests_of(Algorithm.P256)[-1] == ""
    assert len(dgst.digests_of(Algorithm.P256)) == len(dgst.DIGESTS) + 1


def test_without_the_fixtures_one_case_names_what_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dgst, "KEYPAIRS", tmp_path / "absent.txt")
    [case] = dgst.cases()
    assert case.files["keys"] == tmp_path / "absent.txt"


def test_big_one_shot_inputs_are_skipped_on_4_1_under_wasi_only(
    keypairs: Path,
) -> None:
    del keypairs
    big = [c for c in dgst.cases() if c.name.endswith("< big.bin")]
    assert len(big) == 2
    for case in big:
        assert case.skip_reason(Line.V4_1, Platform.WASI) is not None
        assert case.skip_reason(Line.V4_1, Platform.NATIVE) is None
        assert case.skip_reason(Line.V4_0, Platform.WASI) is None
