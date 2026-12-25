"""The `genpkey` suite: its cases and their names."""

from interop import genpkey
from interop.lines import Line
from interop.tools import Platform

# For each of twelve key types (four curves, Ed25519, RSA at 2048, 3072 and
# 1024 bits and with e = 3, Ed448, X25519, X448): the key in PEM, its
# file's mode, in DER, and with -text.
BASH_CASES = 12 * 4


def test_every_case_of_the_bash_is_here_with_its_name() -> None:
    names = [c.name for c in genpkey.cases()]
    assert len(names) == BASH_CASES
    assert names[:4] == [
        "ec_paramgen_curve:P-256",
        "ec_paramgen_curve:P-256: key file mode",
        "ec_paramgen_curve:P-256 -outform DER",
        "ec_paramgen_curve:P-256 -text",
    ]
    assert "ED25519 -text" in names


def test_no_case_is_skipped() -> None:
    for c in genpkey.cases():
        for line in Line:
            assert c.skip_reason(line) is None


def test_the_pem_key_is_checked_for_acceptance_structure_and_mode() -> None:
    cases = genpkey.cases()
    checks = {c.name for c in cases[0].checks}
    assert "OpenSSL accepts: openssl pkey -in key.pem -noout -check" in checks
    assert "same as seen by openssl asn1parse -in key.pem -i" in checks
    # The mode is a case of its own, which WASI cannot pass.
    mode = cases[1]
    assert mode.name == "ec_paramgen_curve:P-256: key file mode"
    assert "same mode of key.pem" in {c.name for c in mode.checks}
    assert mode.skip_reason(Line.V3_5, Platform.WASI) is not None
    assert mode.skip_reason(Line.V3_5) is None


def test_rsa_keys_are_compared_by_their_structure_only() -> None:
    names = [c.name for c in genpkey.cases()]
    for name in ("RSA", "RSA -outform DER", "RSA -text"):
        assert name in names
    assert "rsa_keygen_bits:3072 -outform DER" in names
    listing = (
        b"    0:d=0  hl=4 l=1213 cons: SEQUENCE\n"
        b"    4:d=1  hl=2 l=   1 prim:  INTEGER           :00\n"
        b"  265:d=2  hl=3 l= 129 prim:   INTEGER           :C0FFEE\n"
    )
    masked = genpkey.RSA_STRUCTURE(listing)
    assert masked == (
        b"d=0 cons: SEQUENCE\n"
        b"d=1 prim:  INTEGER           \n"
        b"d=2 prim:   INTEGER           \n"
    )
    # A normalization: masking again changes nothing.
    assert genpkey.RSA_STRUCTURE(masked) == masked
