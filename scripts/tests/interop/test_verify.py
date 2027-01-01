"""The `verify` suite: its report, its cases and their skips by line, with
the key fixtures replaced by sixteen keys so that it runs without them."""

from pathlib import Path

import pytest
from interop import verify
from interop.arguments import Value
from interop.lines import Line

# Keys: the roots and their intermediates take keys 1 to 14.
KEYS = 16


@pytest.fixture
def keypairs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "keypairs.txt"
    lines = [f"P-256 aa bb 30{n:02x}" for n in range(1, KEYS)]
    path.write_text("# a comment\n" + "\n".join([*lines, "ED25519 cc dd 3099"]))
    monkeypatch.setattr(verify, "KEYPAIRS", path)
    return path


def test_the_report_is_the_bashs() -> None:
    stderr = (
        b"leaf.pem: CN=Leaf\nerror 20 at 0 depth lookup: unable to get\n"
        b"error leaf.pem: verification failed\n"
        b"40C7E1F9:error:0480006C:x509 routines::stack\n"
    )
    through = b"leaf.pem: CN=Leaf\nerror 20 at 0 depth lookup: unable to get\n"
    through += b"error leaf.pem: verification failed\n"
    assert verify.REPORT_OPENSSL(stderr) == through
    assert verify.REPORT_BALDSSL(stderr) == through
    # Without the line, OpenSSL's error stack still goes, baldssl's not.
    load = b"Could not open file\n40C7E1F9:error:80000002:system::stack\n"
    assert verify.REPORT_OPENSSL(load) == b"Could not open file\n"
    assert verify.REPORT_BALDSSL(load) == load


def test_case_names_are_unique_and_count_as_the_bashs(keypairs: Path) -> None:
    del keypairs
    cases = verify.cases()
    names = [c.name for c in cases]
    assert len(names) == len(set(names))
    chains = len(verify.ROOTS) * (KEYS + 1)
    # The RSA chains, the two mixed ones, the corrupted signature, and what
    # each namesake issued against each alone and all together.
    namesakes = len(verify.NAMESAKES)
    rsa = len(verify.RSA_SIGNATURES) + 3 + namesakes * (namesakes + 1)
    identities = (
        len(verify.IDENTITY_ARGUMENTS)
        + len(verify.SUBJECT_ARGUMENTS)
        + 2 * len(verify.MAILBOX_ARGUMENTS)
    )
    orders = len(verify.ORDER_ARGUMENTS)
    capath = len(verify.CAPATH_CASES)
    ca_files = len(verify.CA_FILE_ARGUMENTS)
    # Each constrained CA over its leaves; the two constrained-root chains,
    # the constrained DNS root, the self-issued and outside intermediates,
    # and the limit on comparisons.
    name_constraints = len(verify.NC_CASES) + 2 + 1 + 2 + 1
    assert len(names) == (
        chains
        + 16
        + 9
        + 18
        + 8
        + 3
        + 9
        + 1
        + 4
        + 11
        + rsa
        + identities
        + orders
        + capath
        + ca_files
        + name_constraints
    )
    assert "-attime leaf.pem enddate +1" in names
    assert "RSA sha256" in names
    assert (
        "RSA sha384 -sigopt rsa_padding_mode:pss -sigopt "
        "rsa_pss_saltlen:digest" in names
    )
    assert {
        "RSA mid, EC leaf",
        "EC root, RSA leaf",
        "RSA bad signature",
    } <= set(names)


def test_only_what_3_0_cannot_issue_is_skipped(keypairs: Path) -> None:
    del keypairs
    skipped = {
        c.name
        for c in verify.cases()
        for line in Line
        if c.skip_reason(line) is not None
    }
    assert len(skipped) == 3 + len(verify.FOREVER_ATTIMES)
    for c in verify.cases():
        for line in Line:
            if line is not Line.V3_0:
                assert c.skip_reason(line) is None


def test_attime_arguments_are_the_recorded_bounds(keypairs: Path) -> None:
    del keypairs
    case = next(
        c for c in verify.cases() if c.name == "-attime root.pem enddate -1"
    )
    assert case.args[2] == Value("root.pem enddate", -1)
    hexed = next(c for c in verify.cases() if c.name.endswith(", hex'"))
    value = hexed.args[2]
    assert isinstance(value, Value)
    assert value.render({"leaf.pem startdate": 0x100}) == "0x13c"


def test_without_the_fixtures_one_case_names_what_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(verify, "KEYPAIRS", tmp_path / "absent.txt")
    [case] = verify.cases()
    assert case.files["keys"] == tmp_path / "absent.txt"
