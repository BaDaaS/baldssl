#!/usr/bin/env python3
"""Keeps `use` declarations at the top level of their module.

The project's convention: imports are written at the top of a module (a
file, or an inline `mod name { ... }`), never inside a function or another
block, so a module's dependencies are read in one place.

Read from the syntax tree (`rust_source.py`): a `use` is at the top level
when every node around it is a module (the file, a `mod` and its braces),
however the code is laid out (`fn f() { use x; }` on one line is inside a
function) and whatever braces comments or literals contain. In the body of
a macro written in braces (`proptest! { ... }`), the macro must be at the
top level of its module too.

Usage: use_at_top.py FILE...   exits 1 and lists the offending lines.
"""

from __future__ import annotations

import sys

from rust_source import RustFile


class UseAtTop:
    """The `use` declarations of a Rust file, checked."""

    def __init__(self, rust: RustFile) -> None:
        self.rust = rust

    @classmethod
    def read(cls, path: str) -> UseAtTop:
        """The check of the file at `path`."""
        return cls(RustFile.read(path))

    def errors(self) -> list[str]:
        """One message per `use` inside a function or block, and per place
        the file does not parse."""
        out = self.rust.parse_errors()
        for region in self.rust.regions():
            out += [
                f"{self.rust.path}:{region.line(use)}: `use` inside a block"
                for use in region.nodes("use_declaration")
                if not region.at_module_level(use)
            ]
        return out


def main() -> int:
    found = [e for path in sys.argv[1:] for e in UseAtTop.read(path).errors()]
    for error in found:
        print(error)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
