#!/usr/bin/env python3
"""Prints which groups of CI jobs a change needs, from the files it changes.

Reads the changed paths, one per line, from the file given (`git diff
--name-only` output), and prints one line per group, `<group>=true` or
`<group>=false`, the format of $GITHUB_OUTPUT; each job of .github/workflows/
ci.yml runs only `if: needs.changes.outputs.<group> == 'true'`. With `--all`,
every group is true: a push to main runs everything.

A group is true when a changed path matches one of its patterns, or one of
EVERYTHING: a change to the workflow, the Makefile or these rules can change
what any job does. A pattern is an fnmatch pattern, in which `*` also matches
`/`, so `crates/*` is everything under crates/.

Usage: scripts/ci/changes.py (CHANGED_FILES | --all)
"""

import sys
from fnmatch import fnmatchcase
from pathlib import Path

# A change to one of these can change what any job does.
EVERYTHING = (
    ".github/workflows/ci.yml",
    "Makefile",
    "scripts/ci/changes.py",
)

# What every Rust build reads: the sources, the manifests, the toolchain and
# the lints, and the tests with their fixtures (`make fixtures` runs
# scripts/setup/fetch-fixtures.sh, which every test target depends on).
RUST = (
    "crates/*",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "clippy.toml",
    ".cargo/*",
    "tests/*",
    "scripts/setup/fetch-fixtures.sh",
)

# The OpenSSL builds the interop, website and golden jobs use.
OPENSSL_BUILD = (
    ".github/actions/build-openssl/*",
    "scripts/setup/build-openssl.sh",
    "scripts/setup/openssl-releases",
)

GROUPS: dict[str, tuple[str, ...]] = {
    # test, cross, wasm, coverage and profiles: build and test the workspace,
    # the WebAssembly CLI through scripts/platforms/wasmtime-baldssl.sh.
    "rust": RUST,
    # wasm: the WebAssembly builds, the golden suite through wasmtime, and
    # the website's in-memory WASI host, through Node.
    "wasm": (
        *RUST,
        "scripts/platforms/wasmtime-baldssl.sh",
        "website/src/wasi.ts",
        "website/test/*",
        "website/.nvmrc",
        "website/package.json",
    ),
    # platforms and the os-rng jobs: os_rng, which is in baldssl-os, how it
    # is built, and the versions it is tested on. The crates its tests also
    # build (baldssl-crypto, baldssl-math, baldssl-core) hold no code that
    # differs by libc or operating system, and the test matrix and the full
    # set, which runs every group, test them.
    "os-rng": (
        "crates/baldssl-os/*",
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        ".cargo/*",
        "website/src/platforms.json",
        "scripts/ci/platform_matrix.py",
        "scripts/platforms/test-os-rng-*",
    ),
    # format: rustfmt, taplo and prettier.
    "format": ("*.rs", "*.toml", "*.md", ".prettierrc.json", ".prettierignore"),
    # hygiene: the source checks, the docs, the aeneas build, shellcheck.
    "hygiene": (
        *RUST,
        "fuzz/*",
        "scripts/*",
        "pyproject.toml",
        "uv.lock",
        "README.md",
        "website/src/practices.json",
    ),
    # python: the scripts' formatting, lints, types and tests.
    "python": ("scripts/*.py", "pyproject.toml", "uv.lock"),
    # links: every URL in the sources and the rendered docs.
    "links": (
        *RUST,
        "fuzz/*",
        "scripts/*",
        "*.md",
        ".github/*",
        "website/index.html",
        "website/try.html",
        "website/vite.config.js",
        "website/src/*",
        "website/test/*",
    ),
    # interop: baldssl against OpenSSL, through the interop harness.
    "interop": (
        *RUST,
        *OPENSSL_BUILD,
        "scripts/interop/*",
        "scripts/platforms/wasmtime-baldssl.sh",
        "scripts/platforms/wasmtime-baldssl-cwd.sh",
        "scripts/setup/find-openssl.sh",
    ),
    # website-examples: every command the website shows.
    "website-examples": (
        *RUST,
        *OPENSSL_BUILD,
        "website/src/examples.json",
        "scripts/checks/website_examples.py",
        "website/src/wasi.ts",
        "website/test/baldssl-node.ts",
        "scripts/interop/lines.py",
        "scripts/interop/tools.py",
    ),
    # golden: OpenSSL's output against the pinned fixtures (no baldssl).
    "golden": (
        *OPENSSL_BUILD,
        "tests/fixtures.mk",
        "scripts/setup/fetch-fixtures.sh",
        "scripts/gen/*",
    ),
    # lean: the Lean 4 project, which is the Rust translated by Aeneas, so
    # every change to the Rust it translates asks for it as much as a change
    # to the proofs.
    "lean": (*RUST, "proofs/*"),
}


class Changed:
    """The paths a change touches."""

    def __init__(self, paths: list[str]) -> None:
        self.paths = paths

    def hits(self, patterns: tuple[str, ...]) -> bool:
        """Whether a path matches one of `patterns`."""
        return any(fnmatchcase(p, pat) for p in self.paths for pat in patterns)


def needed(paths: list[str]) -> dict[str, bool]:
    """{group: whether a path in `paths` asks for it}."""
    changed = Changed(paths)
    everything = changed.hits(EVERYTHING)
    return {g: everything or changed.hits(pats) for g, pats in GROUPS.items()}


def main(argv: list[str]) -> int:
    if argv == ["--all"]:
        groups = dict.fromkeys(GROUPS, True)
    elif len(argv) == 1:
        text = Path(argv[0]).read_text(encoding="utf-8")
        groups = needed([line for line in text.splitlines() if line])
    else:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    for group, value in groups.items():
        print(f"{group}={'true' if value else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
