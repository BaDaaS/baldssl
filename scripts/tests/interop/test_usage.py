"""The `usage` suite: the option errors of every command, with their
names and their skips."""

from interop import usage
from interop.cases import collect
from interop.checks import SameExit, SameStderr
from interop.lines import Line
from interop.suites import SUITES

# Every command with every option error, the operands, genpkey's cipher,
# the digests, and RSA's key generation options, with pkeyutl since; and a
# name that is no command.
BASH_CASES = 8 * 6 + 5 * 2 + 3 + 3 + 10 + 1


def test_every_case_of_the_bash_is_here() -> None:
    cases = usage.cases()
    assert len(cases) == BASH_CASES + len(usage.FORMAT_OPTIONS)
    names = {c.name for c in cases}
    assert {"x509 -nosuch", "verify -nosuch -in", "genpkey"} <= names
    assert {"x509 two digests", "dgst digest then unknown"} <= names
    assert "bogus" in names
    assert "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:511" in names
    assert "genpkey -algorithm RSA -pkeyopt foo:1" in names
    assert {
        "pkeyutl -peerform XML",
        "pkey -inform XML",
        "x509 -inform XML",
    } <= names


def test_only_x509_digest_options_are_skipped_and_only_on_3_0() -> None:
    skipped = {
        c.name: line
        for c in usage.cases()
        for line in Line
        if c.skip_reason(line) is not None
    }
    assert skipped == {"x509 -nosuch": Line.V3_0, "x509 -a -b": Line.V3_0}


def test_every_case_compares_stderr_and_exit_status() -> None:
    names = {SameStderr().name, SameExit().name}
    for c in usage.cases():
        assert {check.name for check in c.checks} == names


def test_every_suite_is_listed_once_and_its_names_are_unique() -> None:
    assert len({s.name for s in SUITES}) == len(SUITES)
    assert usage.SUITE in SUITES
    assert len(collect(SUITES)) == sum(len(s.cases()) for s in SUITES)
