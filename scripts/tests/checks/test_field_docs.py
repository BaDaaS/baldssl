"""Every named struct field has a `///` comment."""

from pathlib import Path

from conftest import load

field_docs = load("checks/field_docs")


def fields(tmp_path: Path, source: str) -> list[str]:
    path = tmp_path / "lib.rs"
    path.write_text(source, encoding="utf-8")
    errors = field_docs.RustSource(str(path)).errors()
    return [e.split("`")[1] for e in errors]


def test_documented_fields_are_fine(tmp_path: Path) -> None:
    source = """/// A key.
pub struct Key {
    /// The bytes, big-endian.
    pub bytes: [u8; 32],
    /// Its name.
    #[allow(dead_code, reason = "read in tests")]
    pub(crate) name: String,
}
"""
    assert fields(tmp_path, source) == []


def test_reports_each_undocumented_field(tmp_path: Path) -> None:
    source = """struct Key {
    /// The bytes.
    bytes: [u8; 32],
    // A plain comment does not document.
    len: usize,
    pub name: String,
}
"""
    assert fields(tmp_path, source) == ["len", "name"]


def test_a_generic_struct_with_a_where_clause_is_read(tmp_path: Path) -> None:
    source = """struct Engine<P>
where
    P: Params,
{
    h: [P::W; 8],
}
"""
    assert fields(tmp_path, source) == ["h"]


def test_nested_types_are_not_fields(tmp_path: Path) -> None:
    source = """struct Map {
    /// The entries.
    entries: Vec<(
        String,
        u8,
    )>,
    /// The function.
    f: fn(a: u8) -> u8,
}
"""
    assert fields(tmp_path, source) == []


def test_tuple_and_unit_structs_have_no_named_fields(tmp_path: Path) -> None:
    source = """struct Wrapper(u8);
struct Marker;
struct Pair<T>(T, T)
where
    T: Copy;
"""
    assert fields(tmp_path, source) == []


def test_a_struct_literal_is_not_a_definition(tmp_path: Path) -> None:
    source = """fn new() -> Key {
    Key {
        bytes: [0; 32],
    }
}
"""
    assert fields(tmp_path, source) == []
