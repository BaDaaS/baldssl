"""A Rust source file as a syntax tree, for the checks that read Rust.

The checks of the repository's Rust conventions (`where_clauses.py`,
`use_at_top.py`, `opt_suffix.py`, `drop_wipes.py`) read the tree that
tree-sitter's Rust grammar builds (https://tree-sitter.github.io/), not the
text: comments (nested block comments included), string literals (raw ones
included), char literals and the layout of the code are the parser's
business, and a check asks for nodes by kind.

The body of a macro invocation is a token tree, which the grammar does not
parse: the macro decides what it means. A body written in braces
(`proptest! { ... }`) is parsed again as a file of its own, a region of the
file it sits in, and the checks read it too: a `proptest!` body is items,
of which only the parameters (`x in strategy`) are not Rust, and the grammar
recovers from those. The bodies of `macro_rules!` definitions are templates
(`$name:ident`) and are not read. A file that does not parse is reported,
rather than checked on a tree with holes, unless `GRAMMAR_GAPS` names it; a
region that does not parse entirely is expected and is not.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import tree_sitter_rust
from tree_sitter import Language, Node, Parser

# The Rust grammar, loaded once.
RUST = Language(tree_sitter_rust.language())

# The nodes that hold a module's items: a file, an inline `mod name { ... }`
# and the braces of the latter.
MODULE_KINDS = frozenset({"source_file", "mod_item", "declaration_list"})

# The files with Rust that rustc accepts and the grammar does not know (it
# follows the language with a delay: a `where` clause on a unit struct, `safe
# fn` in an `unsafe extern` block), each with the syntax. They are checked on
# what the grammar does read. Paths from the root of the repository, as the
# Makefile gives them.
GRAMMAR_GAPS: dict[str, str] = {}

# The comments, which a check reading code skips.
COMMENT_KINDS = frozenset({"line_comment", "block_comment"})


class RustFile:
    """A Rust file, or a region of one (a macro body), parsed once; the
    checks query its nodes.

    A region knows the file it sits in (`host`), the macro invocation it is
    the body of (`macro`), and where it starts in the file, so that its
    lines and offsets are the file's.
    """

    def __init__(
        self,
        path: str,
        source: bytes,
        host: RustFile | None = None,
        macro: Node | None = None,
    ) -> None:
        self.path = path
        self.source = source
        self.host = host
        self.macro = macro
        self.root = Parser(RUST).parse(source).root_node
        # Where this region's text starts in the file: a byte offset, and
        # the row (from 0) of its first byte.
        self.offset = 0
        self.row = 0
        if host is not None and macro is not None:
            body = macro.named_children[-1]
            self.offset = host.offset + body.start_byte + 1
            self.row = host.row + body.start_point.row

    @classmethod
    def read(cls, path: str) -> RustFile:
        """The file at `path`."""
        return cls(path, Path(path).read_bytes())

    @classmethod
    def of_text(cls, text: str, path: str = "<text>") -> RustFile:
        """Rust source given as text, as the tests write it."""
        return cls(path, text.encode("utf-8"))

    def regions(self) -> Iterator[RustFile]:
        """This file, then the body of every macro invoked with braces in
        it, each parsed as a file of its own, recursively."""
        yield self
        for macro in self.nodes("macro_invocation"):
            body = macro.named_children[-1]
            if body.type == "token_tree" and self.text(body).startswith("{"):
                inner = self.source[body.start_byte + 1 : body.end_byte - 1]
                yield from RustFile(self.path, inner, self, macro).regions()

    def parse_errors(self) -> list[str]:
        """One message per place the grammar could not parse this file
        (not its macro bodies); none for a file of `GRAMMAR_GAPS`."""
        if self.path in GRAMMAR_GAPS:
            return []
        return [
            f"{self.path}:{self.line(node)}: cannot parse this Rust "
            f"({node.type}): fix the syntax or, if rustc accepts it, name "
            "the file in GRAMMAR_GAPS (scripts/checks/rust_source.py)"
            for node in self.nodes()
            if node.is_error or node.is_missing
        ]

    def nodes(self, *kinds: str) -> Iterator[Node]:
        """Every node of the tree, in source order, or only those of the
        given kinds."""
        stack = [self.root]
        while stack:
            node = stack.pop()
            if not kinds or node.type in kinds:
                yield node
            stack.extend(reversed(node.children))

    def text(self, node: Node) -> str:
        """The source text of `node`."""
        return self.source[node.start_byte : node.end_byte].decode("utf-8")

    def words(self, node: Node) -> str:
        """The source text of `node`, its whitespace runs made one space."""
        return " ".join(self.text(node).split())

    def line(self, node: Node) -> int:
        """The line of the file `node` starts on, from 1."""
        return self.row + node.start_point.row + 1

    def at_module_level(self, node: Node) -> bool:
        """Whether `node` sits among a module's items, with no function,
        block or other item around it; in a region, the macro must be
        at module level too."""
        parent = node.parent
        while parent is not None:
            if parent.type not in MODULE_KINDS:
                return False
            if parent.type == "declaration_list" and (
                parent.parent is None or parent.parent.type != "mod_item"
            ):
                return False
            parent = parent.parent
        if self.host is None or self.macro is None:
            return True
        return self.host.at_module_level(self.macro)


def code_children(node: Node) -> list[Node]:
    """The named children of `node` that are not comments."""
    return [c for c in node.named_children if c.type not in COMMENT_KINDS]


def last_name(node: Node) -> Node:
    """The last segment of a path (`Drop` in `core::ops::Drop`), or the
    node itself when it is not a path."""
    name = node.child_by_field_name("name")
    if node.type in ("scoped_type_identifier", "scoped_identifier") and name:
        return name
    return node
