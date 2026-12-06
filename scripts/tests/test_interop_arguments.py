"""Arguments that are not plain words: values the setup records, and words
that differ by release line."""

from interop.arguments import ByLine, Command, Value
from interop.lines import Line


def test_by_line_is_the_default_unless_the_line_overrides_it() -> None:
    validity = ByLine(("-not_before", "x"), {Line.V3_0: ("-days", "30")})
    assert validity.on(Line.V3_0) == ("-days", "30")
    for line in Line:
        if line is not Line.V3_0:
            assert validity.on(line) == ("-not_before", "x")


def test_words_expand_in_place() -> None:
    command = Command(("x509", ByLine(("-a", "-b"), {Line.V4_1: ()}), "-out"))
    assert command.words(Line.V3_5) == ["x509", "-a", "-b", "-out"]
    assert command.words(Line.V4_1) == ["x509", "-out"]
    assert str(command) == "x509 -a -b -out"


def test_a_value_renders_its_offset_in_its_form() -> None:
    assert Value("t", -1).render({"t": 100}) == "99"
    assert Value("t", 60, "0{:o}").render({"t": 4}) == "0100"
