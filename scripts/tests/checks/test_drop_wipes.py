"""Every `Drop` is `self.wipe();` and nothing else."""

from pathlib import Path

from conftest import load

drop_wipes = load("checks/drop_wipes")


def lines(tmp_path: Path, source: str) -> list[int]:
    path = tmp_path / "lib.rs"
    path.write_text(source, encoding="utf-8")
    errors = drop_wipes.DropWipes.read(str(path)).errors()
    return [int(e.split(":")[1]) for e in errors]


def test_a_drop_calling_wipe_is_fine(tmp_path: Path) -> None:
    source = """impl Wipe for Key {
    fn wipe(&mut self) {
        wipe(&mut self.bytes);
    }
}

/// Wipes the value.
impl Drop for Key {
    fn drop(&mut self) {
        self.wipe(); // the only call
    }
}
"""
    assert lines(tmp_path, source) == []


def test_a_generic_drop_with_a_where_clause_is_read(tmp_path: Path) -> None:
    source = """impl<P> Drop for Pair<P>
where
    P: Params,
{
    fn drop(&mut self) {
        self.wipe();
    }
}
"""
    assert lines(tmp_path, source) == []


def test_reports_a_drop_that_wipes_by_hand(tmp_path: Path) -> None:
    source = """impl Drop for Key {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}
"""
    assert lines(tmp_path, source) == [2]


def test_reports_a_drop_that_does_more_than_wipe(tmp_path: Path) -> None:
    source = """impl Drop for Key {
    fn drop(&mut self) {
        self.wipe();
        log("dropped");
    }
}
"""
    assert lines(tmp_path, source) == [2]


def test_reports_an_empty_drop(tmp_path: Path) -> None:
    source = """impl Drop for Key {
    fn drop(&mut self) {}
}
"""
    assert lines(tmp_path, source) == [2]


def test_braces_in_strings_and_comments_do_not_count(tmp_path: Path) -> None:
    source = """impl Drop for Key {
    fn drop(&mut self) {
        // } a brace in a comment
        self.wipe();
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        log("}");
    }
}
"""
    assert lines(tmp_path, source) == [9]


def test_other_impls_are_not_read(tmp_path: Path) -> None:
    source = """impl Display for Key {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.write_str("drop")
    }
}
"""
    assert lines(tmp_path, source) == []


def test_a_drop_laid_out_unusually_is_read(tmp_path: Path) -> None:
    # The line-based check needed `impl ... Drop for` on one line, so a
    # `Drop` split across lines was never read, whatever its body.
    source = """impl<P> Drop
    for Pair<P>
{
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

impl core::ops::Drop for Key { fn drop(&mut self) { self.wipe() ; } }
"""
    assert lines(tmp_path, source) == [4]


def test_a_block_comment_is_not_the_body(tmp_path: Path) -> None:
    # The line-based check kept block comments, so this `Drop` was reported,
    # and the brace in the comment ended its body early.
    source = """impl Drop for Key {
    fn drop(&mut self) {
        /* } */
        self.wipe(); /* the only call */
    }
}
"""
    assert lines(tmp_path, source) == []


def test_reports_a_drop_that_wipes_something_else(tmp_path: Path) -> None:
    source = """impl Drop for Key {
    fn drop(&mut self) {
        self.inner.wipe();
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        self.wipe(1);
    }
}
"""
    assert lines(tmp_path, source) == [2, 8]


def test_reads_macro_bodies_in_braces(tmp_path: Path) -> None:
    source = """m! {
    impl Drop for Key {
        fn drop(&mut self) {
            self.bytes.fill(0);
        }
    }
}
"""
    assert lines(tmp_path, source) == [3]
