#!/usr/bin/env python3
"""Keeps every named field of a struct documented.

The project's convention: each named field of a `struct`, public or not,
carries a `///` comment saying what it holds (its unit, its range, the
standard's name for it), so that a reader of the type never has to infer a
field from the code that fills it. rustc's `missing_docs` lint asks this of
public fields only; this check asks it of all of them.

A struct body is read by counting braces from `struct Name ... {`, with
comments and string literals removed; a field is a line at depth one of the
form `name: Type`, optionally `pub` or `pub(...)`. Attributes (`#[...]`)
between the comment and the field are allowed. rustfmt puts each field on
its own line, so that is enough.

Usage: field_docs.py FILE...   exits 1 and lists the undocumented fields.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# The start of a struct with named fields: its body opens on this line.
STRUCT_OPEN = re.compile(r"^\s*(pub(\([^)]*\))?\s+)?struct\s+\w+[^;(]*\{\s*$")
# The start of a struct whose `{` comes on a later line (after a `where`).
STRUCT_HEAD = re.compile(r"^\s*(pub(\([^)]*\))?\s+)?struct\s+\w+[^;(]*$")
# A named field at depth one.
FIELD = re.compile(r"^\s*(pub(\([^)]*\))?\s+)?(?P<name>r#\w+|\w+)\s*:(?!:)")
# A documentation comment.
DOC = re.compile(r"^\s*///")
# An attribute, which may sit between the documentation and the field.
ATTRIBUTE = re.compile(r"^\s*#\[")


class RustSource:
    """A Rust file, kept both raw (for comments) and as code."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.raw = Path(path).read_text(encoding="utf-8").splitlines()
        self.lines = [self.code(line) for line in self.raw]

    @staticmethod
    def code(line: str) -> str:
        """`line` without string literals and its `//` comment."""
        line = re.sub(r'"(\\.|[^"\\])*"', '""', line)
        return line.split("//", 1)[0]

    def documented(self, number: int) -> bool:
        """Whether the field on line `number` (from 0) has a `///` comment
        above it, past any attributes."""
        above = number - 1
        while above >= 0 and ATTRIBUTE.match(self.raw[above]):
            above -= 1
        return above >= 0 and DOC.match(self.raw[above]) is not None

    def body_start(self, number: int) -> int | None:
        """The line (from 0) after the `{` of the struct starting on line
        `number`, or `None` for a unit or tuple struct."""
        if STRUCT_OPEN.match(self.lines[number]):
            return number + 1
        if not STRUCT_HEAD.match(self.lines[number]):
            return None
        for later in range(number + 1, len(self.lines)):
            line = self.lines[later]
            if ";" in line or "(" in line.split("{", 1)[0]:
                return None
            if line.rstrip().endswith("{"):
                return later + 1
        return None

    def fields(self, start: int) -> list[tuple[int, str]]:
        """The named fields (line from 0, name) of the struct whose body
        starts on line `start`."""
        out, depth = [], 1
        for number in range(start, len(self.lines)):
            line = self.lines[number]
            if depth == 1:
                m = FIELD.match(line)
                if m is not None:
                    out.append((number, m.group("name")))
            for char in line:
                depth += {"{": 1, "}": -1, "(": 1, ")": -1}.get(char, 0)
                if depth == 0:
                    return out
        return out

    def errors(self) -> list[str]:
        """Each named struct field without a `///` comment."""
        out = []
        for number in range(len(self.lines)):
            start = self.body_start(number)
            if start is None:
                continue
            for at, name in self.fields(start):
                if not self.documented(at):
                    out.append(
                        f"{self.path}:{at + 1}: field `{name}` has no `///` "
                        "comment saying what it holds"
                    )
        return out


def main() -> int:
    errors = [e for path in sys.argv[1:] for e in RustSource(path).errors()]
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
