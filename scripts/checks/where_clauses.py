#!/usr/bin/env python3
"""Keeps trait bounds on type parameters in `where` clauses.

The project's convention: a type parameter is declared bare
and refined in a `where` clause, never inline:

    impl<C> Affine<C> where C: ShortWeierstrass { ... }     # yes
    impl<C: ShortWeierstrass> Affine<C> { ... }             # no

Without --fix, lists every inline bound in the given Rust files and exits 1
if there is one. With --fix, moves each to the item's `where` clause
(creating it, or prepending to an existing one); run rustfmt afterwards.

`clippy::inline_trait_bounds` checks the same of functions, in the code of
the platform it runs on. This check covers the other items, which clippy does
not, and the code of every platform.

Covered: the generic parameter lists of fn (with or without a body),
struct, enum, union, impl, trait and associated types, read from the syntax
tree
(`rust_source.py`), in macro bodies written in braces too. A bound is
reported whatever it contains (`I: Iterator<Item = u8>`) and whether or not
the parameter has a default (`T: Clone = u8`). Not bounds: const parameters
(`const N: usize` declares a type), lifetimes, and supertraits (`trait A: B`
declares inheritance). `impl Trait` as a parameter's type is allowed: it
declares no type parameter to move the bound of.

--fix leaves a file that does not parse as it is, and reports it.

Usage: where_clauses.py [--fix] FILE...
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from dataclasses import dataclass
from operator import attrgetter
from pathlib import Path

from rust_source import RustFile
from tree_sitter import Node

# The items whose generic parameters are checked.
ITEM_KINDS = frozenset(
    {
        "function_item",
        "function_signature_item",
        "struct_item",
        "enum_item",
        "union_item",
        "impl_item",
        "trait_item",
        "associated_type",
    }
)


@dataclass(frozen=True)
class Bound:
    """A type parameter bounded inline: its name, its bounds as written
    (whitespace runs made one space), and the line of its generic list."""

    name: str
    bounds: str
    line: int


@dataclass(frozen=True)
class Edit:
    """Replaces the bytes `start..end` of a file by `text`."""

    start: int
    end: int
    text: str


class Generics:
    """The generic parameter list of one item, in a region of a file."""

    def __init__(self, region: RustFile, params: Node, item: Node) -> None:
        self.region = region
        self.params = params
        self.item = item

    def bounded(self) -> list[Node]:
        """The type parameters bounded inline."""
        return [
            p
            for p in self.params.named_children
            if p.type == "type_parameter"
            and p.child_by_field_name("bounds") is not None
        ]

    def bounds(self) -> list[Bound]:
        """Each inline bound."""
        out = []
        for p in self.bounded():
            name = p.child_by_field_name("name")
            bounds = p.child_by_field_name("bounds")
            # The grammar gives every type parameter a name, and `bounded`
            # kept only those with bounds: neither is ever skipped.
            if name is None or bounds is None:
                continue
            out.append(
                Bound(
                    self.region.text(name),
                    self.region.words(bounds).removeprefix(":").strip(),
                    self.region.line(self.params),
                )
            )
        return out

    def edits(self) -> list[Edit]:
        """The edits that move the inline bounds to the item's where
        clause, in the file's offsets."""
        bounded = self.bounded()
        if not bounded:
            return []
        at = self.region.offset
        out = []
        for p in bounded:
            name = p.child_by_field_name("name")
            default = p.child_by_field_name("default_type")
            # The grammar gives every type parameter a name.
            if name is None:
                continue
            bare = self.region.text(name)
            if default is not None:
                bare += " = " + self.region.text(default)
            out.append(Edit(at + p.start_byte, at + p.end_byte, bare))
        preds = ", ".join(f"{b.name}: {b.bounds}" for b in self.bounds())
        where = next(
            (c for c in self.item.children if c.type == "where_clause"), None
        )
        if where is not None:
            keyword = at + where.children[0].end_byte
            out.append(Edit(keyword, keyword, f" {preds},"))
        else:
            # Before the body, or before the `;` of an item without one
            # (`struct S<T>(T);`, `fn f<T>();`).
            last = self.item.children[-1]
            out.append(
                Edit(
                    at + last.start_byte,
                    at + last.start_byte,
                    f"\nwhere\n    {preds},\n",
                )
            )
        return out


class WhereClauses:
    """The generic parameter lists of a Rust file, checked."""

    def __init__(self, rust: RustFile) -> None:
        self.rust = rust

    def generics(self) -> Iterator[Generics]:
        """The generic parameter lists of the items of the file and of its
        macro bodies."""
        for region in self.rust.regions():
            for params in region.nodes("type_parameters"):
                item = params.parent
                if item is not None and item.type in ITEM_KINDS:
                    yield Generics(region, params, item)

    def bounds(self) -> list[Bound]:
        """Every inline bound."""
        return [b for g in self.generics() for b in g.bounds()]

    def edits(self) -> list[Edit]:
        """The edits that move every inline bound to a where clause, last
        first, so that each applies to offsets the later ones left alone."""
        edits = [e for g in self.generics() for e in g.edits()]
        return sorted(edits, key=attrgetter("start"), reverse=True)


def fix(source: str) -> str:
    """Moves every inline bound to a where clause; returns the new text."""
    data = source.encode("utf-8")
    for e in WhereClauses(RustFile("<fix>", data)).edits():
        data = data[: e.start] + e.text.encode("utf-8") + data[e.end :]
    return data.decode("utf-8")


def main(argv: list[str]) -> int:
    do_fix = "--fix" in argv
    files = [a for a in argv if a != "--fix"]
    found = 0
    for path in files:
        rust = RustFile.read(path)
        errors = rust.parse_errors()
        for error in errors:
            print(error)
        found += len(errors)
        if do_fix and not errors:
            src = Path(path).read_text(encoding="utf-8")
            new = fix(src)
            if new != src:
                Path(path).write_text(new, encoding="utf-8")
                print(f"fixed {path}")
        if do_fix:
            continue
        for b in WhereClauses(rust).bounds():
            print(
                f"{path}:{b.line}: bound `{b.name}: {b.bounds}` belongs in a "
                "where clause"
            )
            found += 1
    if found:
        print(
            f"{found} problem(s); fix inline bounds with "
            "`uv run python scripts/checks/where_clauses.py --fix FILE...` "
            "then rustfmt"
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
