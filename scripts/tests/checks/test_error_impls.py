"""Every public type named `...Error` implements `std::error::Error`."""

from pathlib import Path

from conftest import load

error_impls = load("checks/error_impls")


def offenders(tmp_path: Path, files: dict[str, str]) -> list[str]:
    (tmp_path / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
    paths = []
    for name, source in files.items():
        path = tmp_path / name
        path.write_text(source, encoding="utf-8")
        paths.append(str(path))
    return [
        e.split("`")[1] for e in error_impls.ErrorImpls.read(paths).errors()
    ]


def test_reports_a_public_error_without_the_impl(tmp_path: Path) -> None:
    source = """
pub enum DecodeError { Short }
impl core::fmt::Display for DecodeError {}
"""
    assert offenders(tmp_path, {"lib.rs": source}) == ["DecodeError"]


def test_accepts_every_spelling_of_the_trait(tmp_path: Path) -> None:
    source = """
pub enum AError { X }
impl std::error::Error for AError {}
pub struct BError(u8);
impl core::error::Error for BError {}
pub enum CError { X }
impl Error for CError {}
pub enum DError<E> { X(E) }
impl<E> core::error::Error for DError<E> where E: Debug {}
pub enum EError { X }
impl std::error::Error for crate::EError {}
"""
    assert offenders(tmp_path, {"lib.rs": source}) == []


def test_the_impl_may_be_in_another_file_of_the_crate(
    tmp_path: Path,
) -> None:
    files = {
        "lib.rs": "pub enum DecodeError { Short }",
        "error.rs": "impl std::error::Error for DecodeError {}",
    }
    assert offenders(tmp_path, files) == []


def test_an_impl_in_another_crate_does_not_count(tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    (other / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
    files = {
        "lib.rs": "pub enum DecodeError { Short }",
        "other/lib.rs": "impl std::error::Error for DecodeError {}",
    }
    assert offenders(tmp_path, files) == ["DecodeError"]


def test_only_unrestricted_public_types_count(tmp_path: Path) -> None:
    source = """
pub(crate) enum InnerError { X }
enum PrivateError { X }
pub enum Decoded { X }
pub struct Errors;
"""
    assert offenders(tmp_path, {"lib.rs": source}) == []


def test_another_trait_is_not_the_impl(tmp_path: Path) -> None:
    source = """
pub enum DecodeError { Short }
impl core::fmt::Display for DecodeError {}
impl From<u8> for DecodeError {}
"""
    assert offenders(tmp_path, {"lib.rs": source}) == ["DecodeError"]


def test_comments_and_literals_are_not_types(tmp_path: Path) -> None:
    source = """
/// ```
/// pub enum DocError { X }
/// ```
/* pub enum BlockError { X } */
const S: &str = "pub enum StrError { X }";
"""
    assert offenders(tmp_path, {"lib.rs": source}) == []
