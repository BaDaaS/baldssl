#!/usr/bin/env python3
"""Checks that the library crates never depend, even through another crate,
on the crates that talk to the operating system or make the command line:
the computations stay free of both. The libraries are layered, and each
depends only on the layers before it: the mathematics knows no scheme, and
the schemes no format. The facade, the library callers depend on, sits on
the libraries and the operating system, and never reaches the command line.

Usage: cargo metadata --format-version 1 --no-deps | scripts/checks/layers.py
"""

import json
import sys
from typing import Any

LIBRARIES = (
    "baldssl-core",
    "baldssl-math",
    "baldssl-crypto",
    "baldssl-pkey",
    "baldssl-x509",
)
"""The crates of the computations, no IO and no command line, in layer
order: shared types and encodings, the mathematics, the cryptographic
schemes, the key formats, the certificates."""

FACADE = "baldssl"
"""The library callers depend on, which re-exports the others."""

EDGE_CRATES = (FACADE, "baldssl-bin", "baldssl-cli", "baldssl-os")
"""The facade, the binary, the command line, and the operating system."""

COMMAND_LINE = ("baldssl-bin", "baldssl-cli")
"""The binary and the command line, which the facade must not reach."""

COMMAND_PREFIX = "baldssl-cmd-"
"""The prefix of a command's crate."""


def is_edge(name: str) -> bool:
    """Whether `name` is a crate a library must not reach."""
    return name in EDGE_CRATES or name.startswith(COMMAND_PREFIX)


def is_command_line(name: str) -> bool:
    """Whether `name` is a crate of the command line, which the facade must
    not reach."""
    return name in COMMAND_LINE or name.startswith(COMMAND_PREFIX)


def is_above(library: str, other: str) -> bool:
    """Whether `other` is a library in the same layer as `library` or a
    later one, which `library` must not reach."""
    return other in LIBRARIES and LIBRARIES.index(other) >= LIBRARIES.index(
        library
    )


def dependencies(metadata: dict[str, Any]) -> dict[str, set[str]]:
    """The normal (not dev, not build) dependencies of each workspace
    package on the other workspace packages."""
    names = {p["name"] for p in metadata["packages"]}
    return {
        p["name"]: {
            d["name"]
            for d in p["dependencies"]
            if d["name"] in names and d.get("kind") is None
        }
        for p in metadata["packages"]
    }


def reachable(graph: dict[str, set[str]], start: str) -> set[str]:
    """The packages `start` depends on, directly or through others."""
    seen: set[str] = set()
    todo = list(graph.get(start, set()))
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo.extend(graph.get(name, set()))
    return seen


def violations(graph: dict[str, set[str]]) -> list[str]:
    """Each library and an edge crate or a later layer it reaches,
    sorted."""
    layered = [
        f"{library} depends on {other}"
        for library in LIBRARIES
        for other in reachable(graph, library)
        if is_edge(other) or is_above(library, other)
    ]
    facade = [
        f"{FACADE} depends on {other}"
        for other in reachable(graph, FACADE)
        if is_command_line(other)
    ]
    return sorted(layered + facade)


def main() -> int:
    graph = dependencies(json.load(sys.stdin))
    found = violations(graph)
    for line in found:
        print(line)
    if found:
        return 1
    print(
        "the libraries depend on no OS, command-line or command crate, "
        "and on no later layer; the facade on no command-line crate"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
