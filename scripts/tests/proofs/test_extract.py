"""The kernel's list and the commands it gives (`scripts/proofs/extract.py`).
The two programs are not run here: `make check-extract` does."""

from pathlib import Path

import pytest
from conftest import load

extract = load("proofs/extract")

LIST = """\
# a comment

crates/baldssl-core crate::base64::decode
crates/baldssl-math crate::ct::select
crates/baldssl-core   crate::der::parse_tlv
"""


def test_crates_keep_their_entry_points_in_order() -> None:
    core, math = extract.crates(LIST)
    assert core.directory == "crates/baldssl-core"
    assert core.entry_points == (
        "crate::base64::decode",
        "crate::der::parse_tlv",
    )
    assert math.entry_points == ("crate::ct::select",)


@pytest.mark.parametrize("line", ["crates/baldssl-core", "a b c"])
def test_a_line_is_a_directory_and_an_entry_point(line: str) -> None:
    with pytest.raises(extract.KernelError):
        extract.crates(line)


def test_names_follow_the_crate() -> None:
    (core,) = extract.crates("crates/baldssl-core crate::base64::decode\n")
    assert core.name() == "baldssl_core"
    assert core.module() == "BaldsslCore"
    assert core.llbc().name == "baldssl_core.llbc"
    assert core.import_line() == "import Baldssl.Extracted.BaldsslCore"
    lean = core.lean_file(Path("proofs"))
    assert lean == Path("proofs/Baldssl/Extracted/BaldsslCore.lean")


def test_commands() -> None:
    (core,) = extract.crates(LIST.splitlines()[2] + "\n" + LIST.splitlines()[4])
    charon = core.charon("charon")
    assert charon[:3] == ["charon", "cargo", "--preset=aeneas"]
    assert "--rustc-arg=aeneas" in charon
    assert "--start-from=crate::base64::decode" in charon
    assert "--start-from=crate::der::parse_tlv" in charon
    aeneas = core.aeneas("aeneas", Path("out"))
    assert aeneas[:5] == ["aeneas", "-backend", "lean", "-dest", "out"]
    assert aeneas[-1].endswith("baldssl_core.llbc")


def test_the_committed_list_reads() -> None:
    kernel = extract.crates(extract.KERNEL.read_text())
    assert kernel
    assert all(crate.entry_points for crate in kernel)
