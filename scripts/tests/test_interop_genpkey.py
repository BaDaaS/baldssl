"""The `genpkey` suite: the genpkey cases moved from scripts/interop.sh,
with their names."""

from interop import genpkey
from interop.lines import Line

# How many cases scripts/interop.sh ran: for each of four key types, the key
# in PEM, in DER, and with -text.
BASH_CASES = 4 * 3


def test_every_case_of_the_bash_is_here_with_its_name() -> None:
    names = [c.name for c in genpkey.cases()]
    assert len(names) == BASH_CASES
    assert names[:3] == [
        "ec_paramgen_curve:P-256",
        "ec_paramgen_curve:P-256 -outform DER",
        "ec_paramgen_curve:P-256 -text",
    ]
    assert "ED25519 -text" in names


def test_no_case_is_skipped() -> None:
    for c in genpkey.cases():
        for line in Line:
            assert c.skip_reason(line) is None


def test_the_pem_key_is_checked_for_mode_acceptance_and_structure() -> None:
    checks = {c.name for c in genpkey.cases()[0].checks}
    assert "same mode of key.pem" in checks
    assert "OpenSSL accepts: openssl pkey -in key.pem -noout -check" in checks
    assert "same as seen by openssl asn1parse -in key.pem -i" in checks
