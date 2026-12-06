"""Trait bounds belong in where clauses."""

from pathlib import Path

import pytest
from conftest import load

where_clauses = load("checks/where_clauses")
rust_source = load("checks/rust_source")


def bounds(source: str) -> list[tuple[str, str]]:
    rust = rust_source.RustFile.of_text(source)
    return [
        (b.name, b.bounds) for b in where_clauses.WhereClauses(rust).bounds()
    ]


def test_reports_inline_bounds() -> None:
    assert bounds("fn f<T: Clone + Copy, U>(t: T, u: U) {}") == [
        ("T", "Clone + Copy")
    ]
    assert bounds("impl<T: Debug> S<T> {}") == [("T", "Debug")]


def test_ignores_lifetimes_consts_defaults_and_comments() -> None:
    source = """
fn f<'a, const N: usize, T>(x: &'a [T; N]) where T: Copy {}
struct S<T = u8>(T);
// fn g<T: Clone>() {}
"""
    assert bounds(source) == []


def test_fix_moves_bounds_to_a_where_clause() -> None:
    fixed = where_clauses.fix("fn f<T: Clone>(t: T) -> T {\n    t\n}\n")
    assert bounds(fixed) == []
    assert "fn f<T>(t: T) -> T" in fixed
    assert "where" in fixed
    assert "T: Clone" in fixed


def test_fix_extends_an_existing_where_clause() -> None:
    fixed = where_clauses.fix("fn f<T: Clone, U>(t: T) where U: Copy {}\n")
    assert bounds(fixed) == []
    assert "T: Clone" in fixed
    assert "U: Copy" in fixed
    assert fixed.count("where") == 1


def test_reports_a_bound_with_an_equals_sign() -> None:
    # The regex check skipped every parameter whose text held `=`, so an
    # associated type binding hid the bound, as did a default.
    assert bounds("fn f<I: Iterator<Item = u8>>(i: I) {}") == [
        ("I", "Iterator<Item = u8>")
    ]
    assert bounds("struct S<T: Clone = u8>(T);") == [("T", "Clone")]


def test_reports_bounds_of_trait_methods_and_nested_items() -> None:
    source = """
trait A {
    fn f<T: Copy>(t: T);
}
mod m {
    impl<T> S<T> where T: Copy {
        fn g<U: Clone>(u: U) {}
    }
}
"""
    assert bounds(source) == [("T", "Copy"), ("U", "Clone")]


def test_literals_and_comments_are_not_code() -> None:
    source = """
const A: &str = r#"fn f<T: Clone>() {}"#;
/* fn g<T: Clone>() {} /* nested */ fn h<T: Clone>() {} */
const B: char = '<';
fn i<T>(t: T) where T: Clone {}
"""
    assert bounds(source) == []


def test_reads_macro_bodies_in_braces() -> None:
    source = """
proptest! {
    #[test]
    fn f(x in any::<u8>()) {
        fn g<T: Clone>(t: T) {}
    }
}
"""
    assert bounds(source) == [("T", "Clone")]


def test_fix_keeps_defaults_and_places_the_clause_before_the_semicolon() -> (
    None
):
    fixed = where_clauses.fix("struct S<T: Clone = u8>(T);\n")
    assert bounds(fixed) == []
    assert fixed == "struct S<T = u8>(T)\nwhere\n    T: Clone,\n;\n"


def test_fix_moves_bounds_inside_a_macro_body() -> None:
    fixed = where_clauses.fix("m! {\n    fn g<T: Clone>(t: T) {}\n}\n")
    assert bounds(fixed) == []
    assert "fn g<T>(t: T) \nwhere\n    T: Clone,\n{}" in fixed


def test_reports_and_fixes_the_bounds_of_an_associated_type() -> None:
    source = "trait A {\n    type B<T: Clone>;\n}\n"
    assert bounds(source) == [("T", "Clone")]
    fixed = where_clauses.fix(source)
    assert bounds(fixed) == []
    assert "type B<T>\nwhere\n    T: Clone,\n;" in fixed


def test_an_impl_trait_parameter_is_allowed() -> None:
    assert bounds("fn f(t: impl Into<u8>) {}") == []


def test_fix_leaves_a_file_that_does_not_parse(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = "fn f( {\nfn g<T: Clone>(t: T) {}\n"
    path = tmp_path / "lib.rs"
    path.write_text(source, encoding="utf-8")
    assert where_clauses.main(["--fix", str(path)]) == 1
    assert path.read_text(encoding="utf-8") == source
    assert "cannot parse" in capsys.readouterr().out


def test_a_file_named_as_a_gap_is_checked_on_what_parses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # rustc accepts this `where` clause; the grammar does not read it.
    source = "struct S<const N: usize> where [u8; N]: Default;\n"
    source += "fn f<T: Clone>(t: T) {}\n"
    gaps = {"<text>": "a where clause on a unit struct"}
    assert rust_source.RustFile.of_text(source).parse_errors() != []
    monkeypatch.setattr(rust_source, "GRAMMAR_GAPS", gaps)
    assert rust_source.RustFile.of_text(source).parse_errors() == []
    assert bounds(source) == [("T", "Clone")]
