"""The release line of a version: the one map the harness and the
Makefile (through --feature) use."""

import pytest
from interop.lines import Line

# Versions on and between the lines, with the line each belongs to.
VERSIONS = [
    ("3.0.0", Line.V3_0),
    ("3.0.22", Line.V3_0),
    ("3.1.8", Line.V3_5),
    ("3.4.3", Line.V3_5),
    ("3.5.9", Line.V3_5),
    ("3.6.5", Line.V3_6),
    ("3.10.0", Line.V3_5),
    ("4.0.3", Line.V4_0),
    ("4.1.0", Line.V4_1),
    ("4.2.0", Line.V4_1),
]


@pytest.mark.parametrize(("version", "line"), VERSIONS)
def test_line_of_a_version(version: str, line: Line) -> None:
    assert Line.of(version) is line


@pytest.mark.parametrize("version", ["1.1.1w", "2.0.0", "5.0.0", "", "3"])
def test_no_line_before_3_or_after_4(version: str) -> None:
    with pytest.raises(ValueError, match="no profile"):
        Line.of(version)


def test_every_line_has_a_label_and_a_distinct_feature() -> None:
    assert [line.label for line in Line] == ["3.0", "3.5", "3.6", "4.0", "4.1"]
    assert len({line.feature for line in Line}) == len(Line)
