#!/usr/bin/env python3
"""Keeps every `Drop` of the crates a call to `Wipe::wipe`.

The project's convention: a type that is overwritten when it is dropped
implements `Wipe`, saying there what it overwrites, and its `Drop` is
`self.wipe();` and nothing else. So the types wiped on drop are exactly the
`Wipe` implementations, and a `Drop` that does something else fails here
instead of hiding among them.

The body is read by counting braces from `fn drop(&mut self) {`, with
comments and string literals removed; rustfmt formats every `Drop` the same
way, so that is enough.

Usage: drop_wipes.py FILE...   exits 1 and lists the offending impls.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# The start of a `Drop` impl, with or without generics.
DROP_IMPL = re.compile(r"^\s*impl\b.*\bDrop for\b")
# The method a `Drop` impl defines.
DROP_FN = re.compile(r"\bfn drop\(&mut self\)\s*\{")
# The only body a `Drop` may have.
WIPE_CALL = "self.wipe();"


class RustSource:
    """A Rust file, as code without comments or string literals."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.lines = [
            self.code(line)
            for line in Path(path).read_text(encoding="utf-8").splitlines()
        ]

    @staticmethod
    def code(line: str) -> str:
        """`line` without string literals and its `//` comment."""
        line = re.sub(r'"(\\.|[^"\\])*"', '""', line)
        return line.split("//", 1)[0]

    def body_after(self, start: int) -> tuple[str, int]:
        """The body of the first `fn drop` at or after line `start` (from
        0), joined on one line without its braces, and the number of the
        line it starts on (from 1)."""
        for number in range(start, len(self.lines)):
            m = DROP_FN.search(self.lines[number])
            if m is None:
                continue
            depth, parts = 1, list[str]()
            text = self.lines[number][m.end() :]
            for line in [text, *self.lines[number + 1 :]]:
                for char in line:
                    depth += {"{": 1, "}": -1}.get(char, 0)
                    if depth == 0:
                        return "".join(parts).strip(), number + 1
                    parts.append(char)
                parts.append(" ")
        return "", start + 1

    def errors(self) -> list[str]:
        """Each `Drop` whose body is not `self.wipe();`."""
        out = []
        for number, line in enumerate(self.lines):
            if not DROP_IMPL.match(line):
                continue
            body, at = self.body_after(number)
            if " ".join(body.split()) != WIPE_CALL:
                out.append(
                    f"{self.path}:{at}: a Drop is `{WIPE_CALL}` and nothing "
                    "else: put what it overwrites in an `impl Wipe`"
                )
        return out


def main() -> int:
    errors = [e for path in sys.argv[1:] for e in RustSource(path).errors()]
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
