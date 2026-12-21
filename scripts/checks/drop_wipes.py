#!/usr/bin/env python3
"""Keeps every `Drop` of the crates a call to `Wipe::wipe`.

The project's convention: a type that is overwritten when it is dropped
implements `Wipe`, saying there what it overwrites, and its `Drop` is
`self.wipe();` and nothing else. So the types wiped on drop are exactly the
`Wipe` implementations, and a `Drop` that does something else fails here
instead of hiding among them.

Read from the syntax tree (`rust_source.py`), in macro bodies written in
braces too: every `impl` of `Drop` (or of a path to it, `core::ops::Drop`),
however it is laid out, must define `fn drop` and nothing else, and the body
of `drop` must be the one statement `self.wipe();`, comments aside.

Usage: drop_wipes.py FILE...   exits 1 and lists the offending impls.
"""

from __future__ import annotations

import sys

from rust_source import RustFile, code_children, last_name
from tree_sitter import Node

# The only body a `Drop` may have.
WIPE_CALL = "self.wipe();"


class DropWipes:
    """The `Drop` impls of a Rust file, checked."""

    def __init__(self, rust: RustFile) -> None:
        self.rust = rust

    @classmethod
    def read(cls, path: str) -> DropWipes:
        """The check of the file at `path`."""
        return cls(RustFile.read(path))

    @staticmethod
    def is_drop_impl(region: RustFile, impl: Node) -> bool:
        """Whether `impl` implements `Drop`."""
        trait = impl.child_by_field_name("trait")
        return trait is not None and region.text(last_name(trait)) == "Drop"

    @staticmethod
    def is_wipe_call(region: RustFile, statement: Node) -> bool:
        """Whether `statement` is `self.wipe();`."""
        if statement.type != "expression_statement":
            return False
        call = code_children(statement)
        if len(call) != 1 or call[0].type != "call_expression":
            return False
        function = call[0].child_by_field_name("function")
        arguments = call[0].child_by_field_name("arguments")
        if function is None or arguments is None or code_children(arguments):
            return False
        receiver = function.child_by_field_name("value")
        field = function.child_by_field_name("field")
        return (
            function.type == "field_expression"
            and receiver is not None
            and receiver.type == "self"
            and field is not None
            and region.text(field) == "wipe"
        )

    def offender(self, region: RustFile, impl: Node) -> Node | None:
        """Where the `Drop` impl `impl` breaks the rule (its `fn drop`, or
        the impl when it has none), or `None` when it is `fn drop` alone
        and its body is `self.wipe();`."""
        body = impl.child_by_field_name("body")
        items = [] if body is None else code_children(body)
        items = [i for i in items if i.type != "attribute_item"]
        drops = [i for i in items if i.type == "function_item"]
        if not drops:
            return impl
        drop = drops[0]
        block = drop.child_by_field_name("body")
        statements = [] if block is None else code_children(block)
        if (
            len(items) == 1
            and len(statements) == 1
            and self.is_wipe_call(region, statements[0])
        ):
            return None
        return drop

    def errors(self) -> list[str]:
        """One message per `Drop` whose body is not `self.wipe();`, and per
        place the file does not parse."""
        out = self.rust.parse_errors()
        for region in self.rust.regions():
            for impl in region.nodes("impl_item"):
                if not self.is_drop_impl(region, impl):
                    continue
                at = self.offender(region, impl)
                if at is not None:
                    out.append(
                        f"{self.rust.path}:{region.line(at)}: a Drop is "
                        f"`{WIPE_CALL}` and nothing else: put what it "
                        "overwrites in an `impl Wipe`"
                    )
        return out


def main() -> int:
    found = [e for path in sys.argv[1:] for e in DropWipes.read(path).errors()]
    for error in found:
        print(error)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
