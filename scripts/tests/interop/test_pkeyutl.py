"""The `pkeyutl` suite: its keys, its cases and what each checks."""

from interop import pkeyutl
from interop.checks import SameFile


def test_keys_are_rfc_8410_encodings() -> None:
    keys = pkeyutl.files()
    exp_lengths = {
        "x25519-alice.der": 48,
        "x25519-alice.pub.der": 44,
        "x448-alice.der": 72,
        "x448-alice.pub.der": 68,
        "zero.pub.der": 44,
    }
    for name, exp_length in exp_lengths.items():
        key = keys[name]
        assert isinstance(key, bytes)
        assert len(key) == exp_length, name
    pem = keys["x25519-alice.pem"]
    assert isinstance(pem, bytes)
    assert pem.startswith(b"-----BEGIN PRIVATE KEY-----\n")


def test_a_case_checks_the_file_it_names_and_no_other() -> None:
    for c in pkeyutl.cases():
        names = {check.name for check in c.checks}
        exp_file = SameFile(pkeyutl.SHARED_FILE).name
        named = pkeyutl.SHARED_FILE in c.args
        assert (exp_file in names) == (named and "mode" not in c.name), c.name


def test_names_are_unique() -> None:
    names = [c.name for c in pkeyutl.cases()]
    assert len(set(names)) == len(names)
