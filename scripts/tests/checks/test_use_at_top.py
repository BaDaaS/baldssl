"""Imports at the top of their module, never inside a block."""

from pathlib import Path

from conftest import load

use_at_top = load("checks/use_at_top")


def lines(tmp_path: Path, source: str) -> list[int]:
    path = tmp_path / "lib.rs"
    path.write_text(source, encoding="utf-8")
    errors = use_at_top.UseAtTop.read(str(path)).errors()
    return [int(e.split(":")[1]) for e in errors]


def test_top_level_and_inline_modules_are_fine(tmp_path: Path) -> None:
    source = """use a::b;
pub(crate) use c::d;

mod inner {
    use e::f;
}
"""
    assert lines(tmp_path, source) == []


def test_reports_a_use_inside_a_function(tmp_path: Path) -> None:
    source = """fn f() {
    use a::b;
}

impl S {
    fn g() {
        if x {
            use c::d;
        }
    }
}
"""
    assert lines(tmp_path, source) == [2, 8]


def test_braces_in_literals_and_comments_are_not_blocks(
    tmp_path: Path,
) -> None:
    source = """const A: &str = "{";
const B: char = '{';
// {
use a::b;
"""
    assert lines(tmp_path, source) == []


def test_reports_a_use_after_a_brace_on_the_same_line(tmp_path: Path) -> None:
    # The line-based check did not see a `use` after a brace on its line.
    assert lines(tmp_path, "fn f() { use a::b; }\n") == [1]


def test_braces_in_block_comments_and_long_strings_are_not_blocks(
    tmp_path: Path,
) -> None:
    # The line-based check counted the brace of a block comment, and of a
    # string literal over several lines, so it reported these top-level
    # imports as inside a block.
    source = """/* { */
use a::b;
const A: &str = "
{";
const B: &str = r#"{"#;
use c::d;
"""
    assert lines(tmp_path, source) == []


def test_reads_macro_bodies_in_braces(tmp_path: Path) -> None:
    source = """proptest! {
    #[test]
    fn f(x in any::<u8>()) {
        use a::b;
    }
}

fn g() {
    m! {
        use c::d;
    }
}

m! {
    use e::f;
}
"""
    assert lines(tmp_path, source) == [4, 10]


def test_reports_a_file_that_does_not_parse(tmp_path: Path) -> None:
    assert lines(tmp_path, "use a::b;\nfn f( {\n") == [2]
