"""The key encodings generator: the line format against lines OpenSSL
3.5.9 wrote (from the fixture the shell generator wrote), which formats
apply to which keys, and the command of each format."""

from pathlib import Path

import pytest
from conftest import load
from interop.keypairs import Algorithm

gen = load("gen/key_encodings")

# The first P-256 key of keypairs.txt: pkcs8.
P256_PKCS8 = (
    "308187020100301306072a8648ce3d020106082a8648ce3d030107046d30"
    "6b02010104203afcc02ff62f581f4aa28b15aad0fd72fdf27720c9f9ce9a"
    "e89799de9ed6df45a14403420004a3dfbe51b7004f900b418d3308b90a81"
    "06d52cdfcf1ce6427236a177570c56b8b7affd73260dce2eda0e8ec0e8c6"
    "ec6da57fd3b08af8e3495c239e2592e2eb81"
)

# The first P-256 key of keypairs.txt: sec1.
P256_SEC1 = (
    "307702010104203afcc02ff62f581f4aa28b15aad0fd72fdf27720c9f9ce"
    "9ae89799de9ed6df45a00a06082a8648ce3d030107a14403420004a3dfbe"
    "51b7004f900b418d3308b90a8106d52cdfcf1ce6427236a177570c56b8b7"
    "affd73260dce2eda0e8ec0e8c6ec6da57fd3b08af8e3495c239e2592e2eb"
    "81"
)

# The first P-256 key of keypairs.txt: sec1 no public.
P256_SEC1_NO_PUBLIC = (
    "303102010104203afcc02ff62f581f4aa28b15aad0fd72fdf27720c9f9ce"
    "9ae89799de9ed6df45a00a06082a8648ce3d030107"
)

# The first P-256 key of keypairs.txt: spki.
P256_SPKI = (
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004a3dfbe"
    "51b7004f900b418d3308b90a8106d52cdfcf1ce6427236a177570c56b8b7"
    "affd73260dce2eda0e8ec0e8c6ec6da57fd3b08af8e3495c239e2592e2eb"
    "81"
)

# The first P-256 key of keypairs.txt: spki compressed.
P256_SPKI_COMPRESSED = (
    "3039301306072a8648ce3d020106082a8648ce3d03010703220003a3dfbe"
    "51b7004f900b418d3308b90a8106d52cdfcf1ce6427236a177570c56b8"
)

# The first Ed25519 key: its PKCS#8.
ED25519_PKCS8 = (
    "302e020100300506032b657004220420acbb396bb3a6141f1ebb5319da45"
    "be2e4331da7cccc2aa3c40041a0aed68e6b1"
)

# Its SubjectPublicKeyInfo, its only other format.
ED25519_SPKI = (
    "302a300506032b657003210060a29a53fe291a887b936ac7b0d3fc15442a"
    "8dce8755b38847ef9da293005fde"
)

P256_LINE = " ".join(
    [
        "P-256",
        P256_PKCS8,
        P256_SEC1,
        P256_SEC1_NO_PUBLIC,
        P256_SPKI,
        P256_SPKI_COMPRESSED,
    ]
)
ED25519_LINE = f"ED25519 {ED25519_PKCS8} - - {ED25519_SPKI} -"


def test_lines_read_as_encodings_and_back() -> None:
    p256 = gen.Encodings.from_line(P256_LINE)
    assert p256.algorithm is Algorithm.P256
    assert p256.pkcs8 == bytes.fromhex(P256_PKCS8)
    assert p256.by_format[gen.Format.SPKI_COMPRESSED] == bytes.fromhex(
        P256_SPKI_COMPRESSED
    )
    ed25519 = gen.Encodings.from_line(ED25519_LINE)
    assert ed25519.by_format[gen.Format.SEC1] is None
    assert ed25519.by_format[gen.Format.SPKI] == bytes.fromhex(ED25519_SPKI)
    for line in (P256_LINE, ED25519_LINE):
        assert gen.Encodings.from_line(line).to_line() == line


@pytest.mark.parametrize(
    "line",
    [
        f"ED25519 {ED25519_PKCS8} - - {ED25519_SPKI}",
        f"ED25519 {ED25519_PKCS8} {P256_SEC1} - {ED25519_SPKI} -",
        f"P-256 {P256_PKCS8} - {P256_SEC1_NO_PUBLIC} {P256_SPKI} -",
        f"X25519 {ED25519_PKCS8} - - {ED25519_SPKI} -",
    ],
)
def test_malformed_lines_are_refused(line: str) -> None:
    with pytest.raises(ValueError, match=r"."):
        gen.Encodings.from_line(line)


def test_which_formats_apply_to_which_keys() -> None:
    for algorithm in Algorithm:
        applies = {f for f in gen.Format if f.applies_to(algorithm)}
        if algorithm.is_eddsa():
            assert applies == {gen.Format.SPKI}, algorithm
        else:
            assert applies == set(gen.Format), algorithm


def test_each_format_runs_the_shell_generators_command(tmp_path: Path) -> None:
    converter = gen.Converter("openssl", tmp_path)
    io = [
        "-inform", "DER", "-in", str(tmp_path / "key.der"),
        "-outform", "DER", "-out", str(tmp_path / "out.der"),
    ]  # fmt: skip
    assert [converter.arguments(f) for f in gen.Format] == [
        ["ec", *io],
        ["ec", "-no_public", *io],
        ["pkey", "-pubout", *io],
        ["ec", "-pubout", "-conv_form", "compressed", *io],
    ]
