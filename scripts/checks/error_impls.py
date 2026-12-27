#!/usr/bin/env python3
"""Keeps every public error type of the crates a `std::error::Error`.

The project's convention: a public type named `...Error` is an error, and
implements `std::error::Error` (with `Display`), so that a caller of the
libraries can propagate it with `?` into a `Box<dyn Error>` or any error that
wraps a source. A type that only looks like one (a release-line item saying
whether a failure is printed) is named for what it is instead.

Read from the syntax tree (`rust_source.py`), in macro bodies written in
braces too. The files are grouped by crate (the nearest directory holding a
`Cargo.toml`), and a type passes when some file of its crate has an `impl` of
a trait named `Error` (`std::error::Error`, `core::error::Error`, or `Error`
imported) for it, generic or not. Only `pub` types count: `pub(crate)` and
private ones are not part of an API. Paths are not resolved: an `impl` of
another trait named `Error` would pass.

Usage: error_impls.py FILE...   exits 1 and lists the offending types.
"""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

from rust_source import RustFile, last_name
from tree_sitter import Node

# The suffix of an error type's name.
SUFFIX = "Error"


def crate_of(path: str) -> Path:
    """The directory of the crate `path` belongs to: the nearest ancestor
    holding a `Cargo.toml`, or the file's own directory when none does."""
    start = Path(path).resolve().parent
    for directory in (start, *start.parents):
        if (directory / "Cargo.toml").is_file():
            return directory
    return start


class ErrorImpls:
    """The public error types of a set of files and the `Error` impls."""

    def __init__(self, files: list[RustFile]) -> None:
        self.files = files

    @classmethod
    def read(cls, paths: list[str]) -> ErrorImpls:
        """The check of the files at `paths`."""
        return cls([RustFile.read(p) for p in paths])

    @staticmethod
    def is_public(region: RustFile, item: Node) -> bool:
        """Whether `item` is declared `pub`, unrestricted."""
        return any(
            c.type == "visibility_modifier" and region.text(c) == "pub"
            for c in item.children
        )

    @staticmethod
    def type_name(region: RustFile, node: Node) -> str:
        """The name of the type `node` denotes, without its path or its
        generic arguments."""
        if node.type == "generic_type":
            head = node.child_by_field_name("type")
            if head is not None:
                node = head
        return region.text(last_name(node))

    def implemented(self, rust: RustFile) -> set[str]:
        """The types `rust` implements a trait named `Error` for."""
        out = set()
        for region in rust.regions():
            for item in region.nodes("impl_item"):
                trait = item.child_by_field_name("trait")
                ty = item.child_by_field_name("type")
                if trait is None or ty is None:
                    continue
                if self.type_name(region, trait) == SUFFIX:
                    out.add(self.type_name(region, ty))
        return out

    def declared(self, rust: RustFile) -> list[tuple[str, int]]:
        """The public types of `rust` named `...Error`, with their line."""
        out = []
        for region in rust.regions():
            for item in region.nodes("struct_item", "enum_item"):
                name_node = item.child_by_field_name("name")
                if name_node is None or not self.is_public(region, item):
                    continue
                name = region.text(name_node)
                if name.endswith(SUFFIX):
                    out.append((name, region.line(item)))
        return out

    def errors(self) -> list[str]:
        """One message per public error type no file of its crate
        implements `Error` for, and per place a file does not parse."""
        out: list[str] = []
        by_crate: dict[Path, list[RustFile]] = defaultdict(list)
        for rust in self.files:
            out.extend(rust.parse_errors())
            by_crate[crate_of(str(rust.path))].append(rust)
        for files in by_crate.values():
            implemented = set().union(*(self.implemented(f) for f in files))
            for rust in files:
                for name, line in self.declared(rust):
                    if name not in implemented:
                        out.append(
                            f"{rust.path}:{line}: `{name}` does not "
                            "implement std::error::Error"
                        )
        return out


def main() -> int:
    found = ErrorImpls.read(sys.argv[1:]).errors()
    for error in found:
        print(error)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
