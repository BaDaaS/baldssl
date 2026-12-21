"""The `_opt` convention: a function returning an Option is named `_opt`."""

from pathlib import Path

from conftest import load

opt_suffix = load("checks/opt_suffix")


def offenders(tmp_path: Path, source: str) -> list[str]:
    path = tmp_path / "lib.rs"
    path.write_text(source, encoding="utf-8")
    return [
        e.split("`")[1] for e in opt_suffix.OptSuffix.read(str(path)).errors()
    ]


def test_reports_an_option_without_the_suffix(tmp_path: Path) -> None:
    assert offenders(tmp_path, "pub fn decode(b: &[u8]) -> Option<u8> {}") == [
        "decode"
    ]


def test_reports_generic_functions_and_methods(tmp_path: Path) -> None:
    source = """
impl Foo {
    fn first<T>(xs: &[T]) -> Option<&T> where T: Copy { None }
    pub(crate) fn get(&self) -> Option<u8> { None }
}
"""
    assert offenders(tmp_path, source) == ["first", "get"]


def test_accepts_the_suffix_and_results(tmp_path: Path) -> None:
    source = """
fn decode_opt(b: &[u8]) -> Option<u8> { None }
fn decode(b: &[u8]) -> Result<u8, E> { todo!() }
fn nested(b: &[u8]) -> Result<Option<u8>, E> { todo!() }
"""
    assert offenders(tmp_path, source) == []


def test_an_option_in_a_parameter_is_not_the_return_type(
    tmp_path: Path,
) -> None:
    source = "fn new(f: fn(u8) -> Option<u8>, g: Option<u8>) -> Self {}"
    assert offenders(tmp_path, source) == []


def test_comments_and_literals_are_not_functions(tmp_path: Path) -> None:
    # The regex check read comments and strings as code, so a documentation
    # example was reported.
    source = """
/// ```
/// fn get(m: &M) -> Option<u8> { m.first }
/// ```
/* fn find() -> Option<u8> { None } */
const S: &str = "fn last_one() -> Option<u8>";
fn get_opt(m: &M) -> Option<u8> { m.first }
"""
    assert offenders(tmp_path, source) == []


def test_reports_trait_declarations_paths_and_raw_names(tmp_path: Path) -> None:
    # The regex check missed an Option named by its path, and a raw
    # identifier.
    source = """
trait Get {
    fn get(&self) -> Option<u8>;
}
fn find() -> core::option::Option<u8> { None }
fn r#type() -> Option<u8> { None }
"""
    assert offenders(tmp_path, source) == ["get", "find", "type"]


def test_reads_macro_bodies_in_braces(tmp_path: Path) -> None:
    source = """
proptest! {
    #[test]
    fn f(x in any::<u8>()) {
        fn find(x: u8) -> Option<u8> { Some(x) }
    }
}
"""
    assert offenders(tmp_path, source) == ["find"]


def test_a_name_is_checked_where_it_is_chosen(tmp_path: Path) -> None:
    # A list of the standard library's names reported `source`, which the
    # impl cannot rename, and let an inherent `next` pass.
    source = """
impl Iterator for A { fn next(&mut self) -> Option<u8> { None } }
impl<T> core::error::Error for B<T> where T: Debug {
    fn source(&self) -> Option<&(dyn Error + 'static)> { None }
}
impl A { fn next(&self) -> Option<u8> { None } }
trait Get { fn get(&self) -> Option<u8> { None } }
impl Get for A { fn get(&self) -> Option<u8> { fn inner() -> Option<u8> {} } }
"""
    assert offenders(tmp_path, source) == ["next", "get", "inner"]
