"""Tests of seal.py: who may name baldssl-math's seal."""

from __future__ import annotations

import pytest
from seal import Source

IMPL = "impl baldssl_math::sealed::Sealed for Tag {}"


@pytest.mark.parametrize(
    "path",
    [
        "crates/baldssl-crypto/src/mac.rs",
        "crates/baldssl-pkey/src/rsa.rs",
        "crates/baldssl-x509/src/tests.rs",
        "/abs/repo/crates/baldssl-math/src/lib.rs",
    ],
)
def test_a_library_may_implement_it(path: str) -> None:
    assert Source(path, IMPL).errors() == []


@pytest.mark.parametrize(
    "path",
    [
        "crates/baldssl-cli/src/keygen.rs",
        "crates/cmd/x509/src/lib.rs",
        "crates/baldssl-bin/tests/golden.rs",
        "fuzz/fuzz_targets/x509.rs",
    ],
)
def test_another_crate_is_refused(path: str) -> None:
    source = Source(path, f"fn f() {{}}\n{IMPL}\n")
    assert source.errors() == [
        f"{path}:2: names baldssl-math's seal outside the library crates"
    ]


def test_an_import_is_refused() -> None:
    source = Source(
        "crates/baldssl-cli/src/a.rs", "use baldssl_math::sealed::Sealed;"
    )
    assert len(source.errors()) == 1


@pytest.mark.parametrize(
    "line",
    [
        "use baldssl_math::secret::Wipe;",
        "use crate::sealed::Sealed;",
        "my_baldssl_math::sealed::X",
        "baldssl_math::sealedness",
    ],
)
def test_other_paths_are_accepted(line: str) -> None:
    assert Source("crates/baldssl-cli/src/a.rs", line).errors() == []
