#!/usr/bin/env python3
"""Keeps what OpenSSL's applications do out of baldssl's libraries.

A library crate (baldssl-core, -crypto, -pkey, -x509) implements what
OpenSSL's libcrypto does. What OpenSSL's applications do, the conventions
of the command line in `apps/` (option names, file formats, defaults of
`apps/openssl.cnf`, which errors a command goes on after), belongs to
baldssl-cli and the commands. A library source that cites `apps/` is the
sign that such a convention has crept in.

Tests are not checked: their known answers come from the commands, and a
test may mirror a command's convention to check them (it says so).

Usage: library_apps.py FILE...   exits 1 and lists the offending lines.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# A path into OpenSSL's applications: `apps/` not inside a longer word.
APPS_PATH = re.compile(r"(?<![\w/])apps/")


class LibrarySource:
    """A source file of a library crate, checked for citations of `apps/`."""

    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.text = text

    @classmethod
    def read(cls, path: str) -> LibrarySource:
        """The check of the file at `path`."""
        return cls(path, Path(path).read_text(encoding="utf-8"))

    def is_test(self) -> bool:
        """Whether the file is a test module: `tests.rs`, or under a
        `tests` directory."""
        parts = Path(self.path).parts
        return parts[-1] == "tests.rs" or "tests" in parts[:-1]

    def errors(self) -> list[str]:
        """One message per line citing `apps/`, none for a test."""
        if self.is_test():
            return []
        return [
            f"{self.path}:{number}: cites OpenSSL's apps/ in a library"
            for number, line in enumerate(self.text.splitlines(), start=1)
            if APPS_PATH.search(line)
        ]


def main() -> int:
    found = [
        e for path in sys.argv[1:] for e in LibrarySource.read(path).errors()
    ]
    for error in found:
        print(error)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
