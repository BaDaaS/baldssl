"""The `rand` suite: its cases, their masks and their skips."""

from interop import rand
from interop.lines import Line

FORMS = (len(rand.COUNTS) + 1) * len(rand.FORMS) * 2
CORNERS = 10
ERRORS = len(rand.BAD_COUNTS) + 3


def test_the_cases_are_counted_and_named_once() -> None:
    names = [c.name for c in rand.cases()]
    assert len(names) == FORMS + CORNERS + ERRORS
    assert len(set(names)) == len(names)
    assert "-hex 48" in names
    assert "-base64 49153 -out" in names


def test_the_masks_keep_length_lines_and_padding() -> None:
    assert rand.ANY_BYTE(b"\x00\n\xff") == b"xxx"
    assert rand.HEX_DIGITS(b"0a9f\n") == b"xxxx\n"
    assert rand.BASE64_CHARS(b"aB+/\nQQ==\n") == b"xxxx\nxx==\n"


def test_minus_n_runs_on_the_lines_that_declare_it() -> None:
    by_name = {c.name: c for c in rand.cases()}
    assert by_name["-n -hex"].skip_reason(Line.V4_1) is None
    assert by_name["-n -hex"].skip_reason(Line.V3_5) is not None
    assert by_name["-n before 4.1"].skip_reason(Line.V3_5) is None
    assert by_name["-n before 4.1"].skip_reason(Line.V4_1) is not None


def test_the_counts_3_0_reads_otherwise_are_skipped_on_it_alone() -> None:
    assert set(rand.BAD_COUNTS) >= rand.BAD_COUNTS_NOT_ON_30
    skipped = [c for c in rand.cases() if rand.NOT_ON_30 in c.skips]
    assert len(skipped) == len(rand.BAD_COUNTS_NOT_ON_30) + 2
    for c in skipped:
        assert [li for li in Line if c.skip_reason(li)] == [Line.V3_0]
