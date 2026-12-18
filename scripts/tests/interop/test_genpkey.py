"""The `genpkey` suite: its cases and their names."""

from interop import genpkey
from interop.lines import Line
from interop.tools import Platform

# For each of seven key types, the key in PEM, in DER, and with -text: the
# cases the Bash ran before they moved here.
BASH_CASES = 8 * 4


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
