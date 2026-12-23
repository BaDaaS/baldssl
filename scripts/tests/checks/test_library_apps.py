"""Tests of library_apps.py: where `apps/` may and may not be cited."""

from __future__ import annotations

import pytest
from library_apps import LibrarySource


@pytest.mark.parametrize(
    "line",
    [
        "/// `parse_name` in `apps/lib/apps.c`.",
        "/// (`apps/openssl.cnf`)",
        "// apps/verify.c",
    ],
)
def test_a_citation_is_refused(line: str) -> None:
    source = LibrarySource(
        "crates/baldssl-x509/src/dn.rs", f"fn f() {{}}\n{line}\n"
    )
    assert source.errors() == [
        "crates/baldssl-x509/src/dn.rs:2: cites OpenSSL's apps/ in a library"
    ]


@pytest.mark.parametrize(
    "line",
    [
        "/// `crypto/x509/x509_vfy.c`",
        "/// openssl/apps/foo is not cited here: the word is longer",
        "let mapps/ = 1;",
        "/// apps, without a slash",
    ],
)
def test_other_text_is_accepted(line: str) -> None:
    source = LibrarySource("crates/baldssl-x509/src/dn.rs", line)
    assert source.errors() == []


@pytest.mark.parametrize(
    "path",
    [
        "crates/baldssl-x509/src/verify/tests.rs",
        "crates/baldssl-x509/tests/interop.rs",
    ],
)
def test_tests_are_not_checked(path: str) -> None:
    assert LibrarySource(path, "/// `apps/verify.c`").errors() == []
