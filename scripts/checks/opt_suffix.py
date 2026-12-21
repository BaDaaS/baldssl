#!/usr/bin/env python3
"""Keeps the `_opt` suffix on functions that return an `Option`.

The project's convention: a function or method that can fail returns a
`Result` with the reason under its plain name (`decode`); one that returns an
`Option` instead is named with the `_opt` suffix (`decode_opt`). A method of
a trait's impl has the name the trait gives it (`partial_cmp`, `next`,
`Error::source`), so the name is checked where it is chosen: at the method's
declaration in the trait, for the traits of this repository, and not in the
impls. This fails on every other `fn`, with a body or declared in a trait,
whose return type is an `Option` (`Option<T>`, or a path to it such as
`core::option::Option<T>`) and whose name does not end in `_opt`.

Read from the syntax tree (`rust_source.py`), in macro bodies written in
braces too: the return type is the function's, so an `Option` in a
parameter's type (a function pointer) or nested in the return type
(`Result<Option<T>, E>`) is not it, and a `fn` in a comment or a string
literal is not a function. Types are not resolved: an alias of `Option` is
not seen.

Usage: opt_suffix.py FILE...   exits 1 and lists the offending functions.
"""

from __future__ import annotations

import sys

from rust_source import RustFile, last_name
from tree_sitter import Node

# The suffix a function returning an `Option` carries.
SUFFIX = "_opt"


class OptSuffix:
    """The functions of a Rust file, checked for the suffix."""

    def __init__(self, rust: RustFile) -> None:
        self.rust = rust

    @classmethod
    def read(cls, path: str) -> OptSuffix:
        """The check of the file at `path`."""
        return cls(RustFile.read(path))

    @staticmethod
    def named_by_a_trait(function: Node) -> bool:
        """Whether `function` is a method of a trait's impl."""
        body = function.parent
        item = None if body is None else body.parent
        return (
            item is not None
            and item.type == "impl_item"
            and item.child_by_field_name("trait") is not None
        )

    @staticmethod
    def returns_option(region: RustFile, function: Node) -> bool:
        """Whether `function` returns an `Option`."""
        ret = function.child_by_field_name("return_type")
        if ret is None or ret.type != "generic_type":
            return False
        head = ret.child_by_field_name("type")
        return head is not None and region.text(last_name(head)) == "Option"

    def errors(self) -> list[str]:
        """One message per function returning an `Option` without the
        suffix, and per place the file does not parse."""
        out = self.rust.parse_errors()
        for region in self.rust.regions():
            for function in region.nodes(
                "function_item", "function_signature_item"
            ):
                name_node = function.child_by_field_name("name")
                if name_node is None:
                    continue
                name = region.text(name_node).removeprefix("r#")
                if name.endswith(SUFFIX) or self.named_by_a_trait(function):
                    continue
                if self.returns_option(region, function):
                    out.append(
                        f"{self.rust.path}:{region.line(function)}: `{name}` "
                        f"returns an Option: `{name}{SUFFIX}`"
                    )
        return out


def main() -> int:
    found = [e for path in sys.argv[1:] for e in OptSuffix.read(path).errors()]
    for error in found:
        print(error)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
