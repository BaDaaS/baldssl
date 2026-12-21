"""The `pkey` suite: its keys, their cases and their names, with the key
fixtures replaced by two keys so that it runs without them, and the
zero-led key built byte for byte as before."""

from pathlib import Path

import pytest
from interop import pkey
from interop.cases import Shared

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
    assert pkey.keys() == [("P-256", b"\x30\x01"), ("ED25519", b"\x30\x02")]


def test_every_key_has_its_cases(keypairs: Path) -> None:
    del keypairs
    cases = pkey.cases()
    names = [c.name for c in cases]
    # Each RSA key, in four forms with each argument set, and its public key
    # in two forms with three; and the key with a composite factor.
    rsa_cases = (
        len(pkey.RSA_KEYS) * (4 * len(pkey.RSA_PRIVATE_ARGS) + 2 * 3) + 1
    )
    assert len(names) == len(set(names)) == 2 * PER_KEY + 3 + 6 + rsa_cases
    assert "P-256 1 PEM (none)" in names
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
