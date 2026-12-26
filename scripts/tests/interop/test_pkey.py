"""The `pkey` suite: its keys, their cases and their names, with the key
fixtures replaced by two keys so that it runs without them, and the
zero-led key built byte for byte as before."""

from pathlib import Path

import pytest
from interop import pkey
from interop.cases import Shared
from interop.keypairs import Algorithm
from interop.tools import SetupError

# The zero-led key in hexadecimal, as the Bash this suite replaced wrote it:
# without its public key, and the head of the one with it.
BASH_SECRET = "00" + "".join(f"{b:02x}" for b in range(0x81, 0xA0))
BASH_NO_PUBLIC = "30310201010420" + BASH_SECRET + "a00a06082a8648ce3d030107"
BASH_WITH_PUBLIC = (
    "30770201010420" + BASH_SECRET + "a00a06082a8648ce3d030107a144034200"
)
# Every argument set in each form, -out, and the mode of what it writes.
PER_KEY = (
    2 * len(pkey.PRIVATE_ARGS)
    + 2 * len(pkey.PUBLIC_ARGS)
    + 1
    + len(pkey.MODE_ARGS)
)
# What an EC key has more: its compressed form, with every argument set of
# the private key and of the public key.
PER_EC_KEY = len(pkey.PRIVATE_ARGS) + len(pkey.PUBLIC_ARGS)


@pytest.fixture
def keypairs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Two keys, in the format of keypairs.txt, in place of the fixtures."""
    path = tmp_path / "keypairs.txt"
    path.write_text("# a comment\nP-256 aa bb 3001\n\nED25519 cc dd 3002\n")
    monkeypatch.setattr(pkey, "KEYPAIRS", path)
    return path


def test_the_zero_led_key_is_the_bashs() -> None:
    assert pkey.ZERO_NO_PUBLIC.hex() == BASH_NO_PUBLIC
    point = bytes(range(65))
    assert pkey.zero_with_public(point).hex() == BASH_WITH_PUBLIC + point.hex()
    assert len(pkey.ZERO_SECRET) == 32


def test_keys_are_read_from_the_last_column(keypairs: Path) -> None:
    del keypairs
    pairs = pkey.keys()
    found = [(k.algorithm, k.pkcs8) for k in pairs]
    assert found == [
        (Algorithm.P256, b"\x30\x01"),
        (Algorithm.ED25519, b"\x30\x02"),
    ]


def test_every_key_has_its_cases(keypairs: Path) -> None:
    del keypairs
    cases = pkey.cases()
    names = [c.name for c in cases]
    # Each RSA key, in four forms with each argument set, and its public key
    # in four forms (SubjectPublicKeyInfo and PKCS#1, PEM and DER) with
    # three; the key with each other parameters, private
    # and public, written and printed; and the key with a composite factor.
    rsa_cases = (
        len(pkey.RSA_KEYS) * (4 * len(pkey.RSA_PRIVATE_ARGS) + 4 * 3)
        + len(pkey.RSA_PARAMETERS) * 2 * 2
        + 1
    )
    total = 2 * PER_KEY + PER_EC_KEY + 3 + 6 + rsa_cases
    assert len(names) == len(set(names)) == total
    assert "P-256 1 PEM (none)" in names
    assert "P-256 1 compressed -pubout -outform DER" in names
    assert "P-256 1 compressed -pubin -text -noout" in names
    assert not any(n.startswith("ED25519 2 compressed") for n in names)
    assert "RSA 1025 traditional DER -check -noout" in names
    assert (
        "RSA 2048 -pkeyopt rsa_keygen_pubexp:3 -pubin PEM -text -noout" in names
    )
    assert "ED25519 2 -pubin DER -noout -pubcheck" in names
    assert "P-256 1: -out file mode -noout -text" in names
    first = cases[0]
    assert first.files["k.der"] == b"\x30\x01"
    assert first.files["k.pem"] == Shared("1/k.pem")


def test_without_the_fixtures_one_case_names_what_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pkey, "KEYPAIRS", tmp_path / "absent.txt")
    [case] = pkey.cases()
    assert case.files["keys"] == tmp_path / "absent.txt"


def test_rsa_parameters_are_replaced_and_the_length_fits() -> None:
    body = b"\x03\x03\x00\xab\xcd"
    contents = pkey.RSA_ENCRYPTION_NULL + body
    spki = pkey.der_tlv(0x30, contents)
    for parameters in pkey.RSA_PARAMETERS.values():
        changed = pkey.with_rsa_parameters(spki, parameters)
        algorithm = pkey.der_tlv(0x30, pkey.RSA_ENCRYPTION_OID + parameters)
        assert changed == pkey.der_tlv(0x30, algorithm + body)
    long = pkey.der_tlv(0x30, contents + bytes(200))
    assert long[1] == 0x81
    assert pkey.contents_start(long) == 3
    assert pkey.with_rsa_parameters(long, b"").endswith(bytes(200))
    with pytest.raises(SetupError):
        pkey.with_rsa_parameters(b"\x30\x00", b"")
