"""The key pairs of keypairs.txt as values: the line format, the names of
the algorithms, and the reading of `pkey -text`, against what OpenSSL 3.5.9
wrote and what the shell generator took from it."""

from pathlib import Path

import pytest
from interop.certificates import Eddsa, Weierstrass
from interop.keypairs import Algorithm, KeyPair, PkeyText, parse, read

# What `openssl pkey -noout -text` (3.5.9) writes for two keys OpenSSL
# generated, and the lines the shell generator (`ec-vectors.sh`, which cut
# the values out with awk) wrote for them.
P256_TEXT = (
    "Private-Key: (256 bit)\n"
    "priv:\n"
    "    31:89:a7:b2:ce:85:69:94:30:ab:50:55:e0:66:6f:\n"
    "    d3:1e:9a:10:f5:31:b8:bb:e4:6f:16:3c:2a:4d:01:\n"
    "    df:45\n"
    "pub:\n"
    "    04:4b:29:30:20:7c:4b:89:87:db:e1:b2:c4:08:91:\n"
    "    61:8f:66:44:6f:33:35:fb:ee:a9:48:ad:24:d4:07:\n"
    "    ca:15:ea:f9:d3:47:55:d1:0a:7e:48:69:d4:c4:77:\n"
    "    84:a1:5b:bf:e9:06:05:6a:45:8d:52:d6:d8:d0:71:\n"
    "    b5:cb:44:e7:d9\n"
    "ASN1 OID: prime256v1\n"
    "NIST CURVE: P-256\n"
)

P256_LINE = (
    "P-256 "
    "3189a7b2ce85699430ab5055e0666fd31e9a10f531b8bbe46f163c2a4d01df45 "
    "044b2930207c4b8987dbe1b2c40891618f66446f3335fbeea948ad24d407ca15"
    "eaf9d34755d10a7e4869d4c47784a15bbfe906056a458d52d6d8d071b5cb44e7"
    "d9 "
    "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02"
    "010104203189a7b2ce85699430ab5055e0666fd31e9a10f531b8bbe46f163c2a"
    "4d01df45a144034200044b2930207c4b8987dbe1b2c40891618f66446f3335fb"
    "eea948ad24d407ca15eaf9d34755d10a7e4869d4c47784a15bbfe906056a458d"
    "52d6d8d071b5cb44e7d9"
)

ED25519_TEXT = (
    "ED25519 Private-Key:\n"
    "priv:\n"
    "    d0:45:9f:bf:8c:d0:46:2b:34:cc:28:0e:35:bc:2d:\n"
    "    a6:4b:90:ba:b3:a6:f2:f8:5e:f5:b6:b4:74:04:f6:\n"
    "    da:b8\n"
    "pub:\n"
    "    e7:73:a3:d6:59:a6:45:ca:a8:96:06:1e:f8:24:47:\n"
    "    bf:ef:c4:3f:cc:54:6e:03:66:3f:11:e2:bc:5c:62:\n"
    "    22:b5\n"
)

ED25519_LINE = (
    "ED25519 "
    "d0459fbf8cd0462b34cc280e35bc2da64b90bab3a6f2f85ef5b6b47404f6dab8 "
    "e773a3d659a645caa896061ef82447bfefc43fcc546e03663f11e2bc5c6222b5 "
    "302e020100300506032b657004220420d0459fbf8cd0462b34cc280e35bc2da6"
    "4b90bab3a6f2f85ef5b6b47404f6dab8"
)


def test_the_text_gives_the_shell_generators_columns() -> None:
    for text, line in ((P256_TEXT, P256_LINE), (ED25519_TEXT, ED25519_LINE)):
        key = KeyPair.from_line(line)
        assert PkeyText(text).block("priv") == key.private, line
        assert PkeyText(text).block("pub") == key.public, line


# The octets of a P-256 scalar, and of an uncompressed point (`04 || x ||
# y`, SEC 1 section 2.3.3, <https://www.secg.org/sec1-v2.pdf>).
P256_SCALAR_LEN = 32
P256_POINT_LEN = 1 + 2 * P256_SCALAR_LEN


def test_a_block_ends_at_the_next_label() -> None:
    # The private block stops before `pub:`, and the public one before
    # `ASN1 OID:`.
    assert len(PkeyText(P256_TEXT).block("priv")) == P256_SCALAR_LEN
    assert len(PkeyText(P256_TEXT).block("pub")) == P256_POINT_LEN


def test_a_missing_or_empty_block_is_refused() -> None:
    with pytest.raises(ValueError, match="no priv:"):
        PkeyText("Private-Key: (256 bit)\n").block("priv")
    with pytest.raises(ValueError, match="no octets after pub:"):
        PkeyText("pub:\nASN1 OID: prime256v1\n").block("pub")


def test_lines_round_trip() -> None:
    for line in (P256_LINE, ED25519_LINE):
        assert KeyPair.from_line(line).to_line() == line
    for algorithm in Algorithm:
        key = KeyPair(algorithm, b"\x01", b"\x02\x03", b"\x30\x00")
        assert KeyPair.from_line(key.to_line()) == key


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("P-256 01 02", "3 columns, not 4"),
        ("P-256 01 02 03 04", "5 columns, not 4"),
        ("P-255 01 02 03", "no key algorithm is named 'P-255'"),
        ("P-256 0g 02 03", "non-hexadecimal"),
    ],
)
def test_malformed_lines_are_refused(line: str, reason: str) -> None:
    with pytest.raises(ValueError, match=reason):
        KeyPair.from_line(line)


def test_comments_and_blank_lines_are_left_out(tmp_path: Path) -> None:
    lines = ["# a comment", "", P256_LINE, "   ", ED25519_LINE]
    keys = parse(lines)
    assert [k.algorithm for k in keys] == [Algorithm.P256, Algorithm.ED25519]
    path = tmp_path / "keypairs.txt"
    path.write_text("\n".join(lines) + "\n")
    assert read(path) == keys


# The names the file writes (and the Rust tests read), and the `genpkey`
# arguments of each algorithm, as the shell generator had them.
ALGORITHMS = (
    (
        Algorithm.P256,
        "P-256",
        ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"),
    ),
    (
        Algorithm.P384,
        "P-384",
        ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"),
    ),
    (
        Algorithm.P521,
        "P-521",
        ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"),
    ),
    (
        Algorithm.SECP256K1,
        "secp256k1",
        ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp256k1"),
    ),
    (Algorithm.ED25519, "ED25519", ("-algorithm", "ED25519")),
)


def test_every_algorithm_has_its_name_and_arguments() -> None:
    assert [a for a, _, _ in ALGORITHMS] == list(Algorithm)
    for algorithm, label, genpkey in ALGORITHMS:
        assert algorithm.label == label
        assert Algorithm.of_label(label) is algorithm
        assert algorithm.genpkey() == genpkey


def test_the_algorithms_are_the_certificates_curves_and_eddsa() -> None:
    assert {a.value for a in Algorithm if not a.is_eddsa()} == set(Weierstrass)
    assert [a.value for a in Algorithm if a.is_eddsa()] == [Eddsa.ED25519]


def test_only_the_ec_keys_have_point_forms() -> None:
    for algorithm in Algorithm:
        assert algorithm.has_point_forms() == isinstance(
            algorithm.value, Weierstrass
        ), algorithm
    assert not Algorithm.ED25519.has_point_forms()
