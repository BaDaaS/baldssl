#!/usr/bin/env python3
"""Checks that the library crates never depend, even through another crate,
on the crates that talk to the operating system or make the command line:
the computations stay free of both.

Usage: cargo metadata --format-version 1 --no-deps | scripts/checks/layers.py
"""

import json
import sys
from typing import Any

LIBRARIES = ("baldssl-core", "baldssl-crypto", "baldssl-pkey", "baldssl-x509")
"""The crates of the computations: no IO, no command line."""

EDGE_CRATES = ("baldssl", "baldssl-cli", "baldssl-os")
"""The binary, the command line, and the operating system."""

COMMAND_PREFIX = "baldssl-cmd-"
"""The prefix of a command's crate."""


def is_edge(name: str) -> bool:
    """Whether `name` is a crate a library must not reach."""
    return name in EDGE_CRATES or name.startswith(COMMAND_PREFIX)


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
    """Each library and an edge crate it reaches, sorted."""
    return sorted(
        f"{library} depends on {edge}"
        for library in LIBRARIES
        for edge in reachable(graph, library)
        if is_edge(edge)
    )


def main() -> int:
    graph = dependencies(json.load(sys.stdin))
    found = violations(graph)
    for line in found:
        print(line)
    if found:
        return 1
    print("the libraries depend on no OS, command-line or command crate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
