"""The ECDSA signature generator: the line format against lines OpenSSL
3.5.9 signed (from the fixture the shell generator wrote), the hashes'
options, the messages, and the `dgst` command it runs."""

from pathlib import Path

import pytest
from conftest import load
from interop.keypairs import Algorithm

gen = load("gen/ecdsa_signatures")

# P-256's first key of keypairs.txt: its public point, and its SHA-224
# signatures of the empty message and of "sample", as the fixture has them.
PUBLIC = (
    "04a3dfbe51b7004f900b418d3308b90a8106d52cdfcf1ce6427236a177570c56b8"
    "b7affd73260dce2eda0e8ec0e8c6ec6da57fd3b08af8e3495c239e2592e2eb81"
)
EMPTY_SIGNED = (
    "304502202316217b987dac8c493a76fe04fb8429d593d0cc039a2c31fd8d73c9f0"
    "61ad2d022100ff14d8336d33bafd764a83798e380da87f0280cb35771a113622f9"
    "351d265bd6"
)
SAMPLE_SIGNED = (
    "3045022100de8b96ceae6bc857d2af51679c61587f6579d7faf9454a6688993aa3"
    "15bc837a022064522587230d376a71bbbe9892c93f7140997837604e8161baa882"
    "605491b448"
)
LINES = [
    f"P-256 SHA-224 - {PUBLIC} {EMPTY_SIGNED}",
    f"P-256 SHA-224 73616d706c65 {PUBLIC} {SAMPLE_SIGNED}",
]


def test_lines_read_as_signatures_and_back() -> None:
    empty, sample = (gen.Signature.from_line(line) for line in LINES)
    assert empty.curve is Algorithm.P256
    assert empty.hash is gen.Hash.SHA224
    assert empty.message == b""
    assert sample.message == b"sample"
    assert sample.public == bytes.fromhex(PUBLIC)
    assert sample.der == bytes.fromhex(SAMPLE_SIGNED)
    for line in LINES:
        assert gen.Signature.from_line(line).to_line() == line


@pytest.mark.parametrize(
    "line",
    [
        "P-256 SHA-224 -",
        f"P-256 SHA-1 - {PUBLIC} {EMPTY_SIGNED}",
        f"X25519 SHA-224 - {PUBLIC} {EMPTY_SIGNED}",
        f"P-256 SHA-224 - {PUBLIC} zz",
    ],
)
def test_malformed_lines_are_refused(line: str) -> None:
    with pytest.raises(ValueError, match=r"."):
        gen.Signature.from_line(line)


def test_each_hash_has_its_option_and_name() -> None:
    assert [(h.option, h.value) for h in gen.Hash] == [
        ("-sha224", "SHA-224"),
        ("-sha256", "SHA-256"),
        ("-sha384", "SHA-384"),
        ("-sha512", "SHA-512"),
    ]
    for h in gen.Hash:
        assert gen.Hash.of_label(h.value) is h


# The largest block of the hashes, SHA-384's and SHA-512's, in bytes.
LARGEST_BLOCK = 128


def test_the_messages_are_the_shell_generators() -> None:
    assert gen.MESSAGES == (b"", b"sample", b"a" * 300)
    assert len(gen.MESSAGES.long) > LARGEST_BLOCK


def test_only_the_nist_curves_sign() -> None:
    assert set(gen.CURVES) == {Algorithm.P256, Algorithm.P384, Algorithm.P521}
    assert Algorithm.SECP256K1 not in gen.CURVES
    assert all(curve.has_point_forms() for curve in gen.CURVES)


def test_the_dgst_command_is_the_shell_generators(tmp_path: Path) -> None:
    signer = gen.Signer("openssl", tmp_path)
    assert signer.arguments(gen.Hash.SHA384) == [
        "dgst", "-sha384", "-sign", str(tmp_path / "key.der"),
        "-keyform", "DER", "-out", str(tmp_path / "signature"),
        str(tmp_path / "message"),
    ]  # fmt: skip
