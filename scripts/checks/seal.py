#!/usr/bin/env python3
"""Keeps baldssl-math's seal inside baldssl's library crates.

The traits of baldssl-math whose laws baldssl relies on (fields, groups,
curves, constant-time equality and selection) have `sealed::Sealed` as a
supertrait. The library crates above it implement some of them for their
own types (a MAC tag compares in constant time), so the seal is public,
hidden from the documentation. That it is implemented only by the library
crates is this check: a source outside them that names it is refused.

Usage: seal.py FILE...   exits 1 and lists the offending lines.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# The seal's path, `baldssl_math::sealed`, not inside a longer word.
SEAL_PATH = re.compile(r"(?<![\w:])baldssl_math::sealed\b")

LIBRARIES = (
    "baldssl-core",
    "baldssl-math",
    "baldssl-crypto",
    "baldssl-pkey",
    "baldssl-x509",
)
"""The crates that may implement the seal: the library crates."""


class Source:
    """A Rust source file, checked for names of baldssl-math's seal."""

    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.text = text

    @classmethod
    def read(cls, path: str) -> Source:
        """The check of the file at `path`."""
        return cls(path, Path(path).read_text(encoding="utf-8"))

    def in_library(self) -> bool:
        """Whether the file is in a library crate: under
        `crates/<library>/`."""
        parts = Path(self.path).parts
        return any(
            parts[i] == "crates" and parts[i + 1] in LIBRARIES
            for i in range(len(parts) - 1)
        )

    def errors(self) -> list[str]:
        """One message per line naming the seal, none in a library."""
        if self.in_library():
            return []
        return [
            f"{self.path}:{number}: names baldssl-math's seal outside the "
            "library crates"
            for number, line in enumerate(self.text.splitlines(), start=1)
            if SEAL_PATH.search(line)
        ]


def main() -> int:
    found = [e for path in sys.argv[1:] for e in Source.read(path).errors()]
    for error in found:
        print(error)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
