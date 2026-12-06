#!/usr/bin/env python3
"""Keeps functions, lambdas and classes out of function bodies.

The project's convention for its Python: what a function would define
inside itself is written at the top level of its module instead. A
behaviour configured by values (a check, a normalization, a sort key that
needs data) is a class whose constructor takes them and whose method does
the work; a pure helper is a module-level function. So nothing captures a
variable of an enclosing function, and everything can be named, tested and
read on its own.

A decorator and a default value are evaluated where the function is
defined, outside its body, so a lambda there (pytest's `ids=lambda ...`) is
at the level of the function it decorates, not inside it.

Usage: nested_functions.py FILE...   exits 1 and lists the offending lines.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path


class Nesting(ast.NodeVisitor):
    """The definitions inside a function body, in one module."""

    def __init__(self, path: str) -> None:
        self.path = path
        # How many function bodies enclose the node being visited.
        self.depth = 0
        self.errors: list[str] = []

    def report(self, node: ast.stmt | ast.expr, what: str) -> None:
        """Records `what`, defined at `node`, when it is inside a function."""
        if self.depth:
            self.errors.append(
                f"{self.path}:{node.lineno}: {what} defined inside a function"
            )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.function(node)

    def function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """A function: its decorators and defaults at this level, its body
        one level in."""
        self.report(node, f"function {node.name}")
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.visit(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        self.depth += 1
        for statement in node.body:
            self.visit(statement)
        self.depth -= 1

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self.report(node, "lambda")
        self.visit(node.args)
        self.depth += 1
        self.visit(node.body)
        self.depth -= 1

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        # A class's methods are not inside a function, even when the class
        # is (which is itself reported).
        self.report(node, f"class {node.name}")
        outer, self.depth = self.depth, 0
        self.generic_visit(node)
        self.depth = outer


def check(path: str) -> list[str]:
    """The definitions inside a function body in the file `path`."""
    nesting = Nesting(path)
    nesting.visit(ast.parse(Path(path).read_text(encoding="utf-8"), path))
    return nesting.errors


def main() -> int:
    errors = [e for path in sys.argv[1:] for e in check(path)]
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
