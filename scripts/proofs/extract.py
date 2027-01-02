#!/usr/bin/env python3
"""Translates the verification kernel to Lean, with Charon then Aeneas.

The kernel is the list of entry points in `proofs/kernel.txt`. For each
crate it names, Charon reads the crate from those entry points (built with
`--cfg aeneas`) and writes its LLBC under `target/aeneas/`; Aeneas turns
that into one Lean file, `proofs/Baldssl/Extracted/<Crate>.lean`. The Lean
files are committed: `make lean` compiles them, and `--check` fails when
they are not what the current Rust extracts to.

The two programs are `charon` and `aeneas` on the PATH, or the values of
the environment variables CHARON and AENEAS. Their revisions are the ones
`proofs/README.md` pins.

Usage: extract.py [--check]
"""

from __future__ import annotations

import filecmp
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
KERNEL = ROOT / "proofs" / "kernel.txt"
# Where the Lean project is, and the directory of the extracted files in it.
PROOFS = ROOT / "proofs"
SUBDIR = "Baldssl/Extracted"
# The root module of the Lean project, which imports what is compiled.
ROOT_MODULE = PROOFS / "Baldssl.lean"
# Where Charon writes the LLBC files, outside the sources.
LLBC = ROOT / "target" / "aeneas"
# What `make check-aeneas` builds the crates with, so that the items Aeneas
# cannot read are compiled out.
CFG = ("--rustc-arg=--cfg", "--rustc-arg=aeneas")
# The fields of a line of the kernel's list: a directory and an entry point.
FIELDS = 2


class KernelError(Exception):
    """A line of the kernel's list that is not a crate and an entry point."""


@dataclass(frozen=True)
class Crate:
    """A crate of the kernel: its directory and its entry points, in the
    order of the list."""

    directory: str
    entry_points: tuple[str, ...]

    def name(self) -> str:
        """The crate's name as rustc spells it: `baldssl_core`."""
        return Path(self.directory).name.replace("-", "_")

    def module(self) -> str:
        """The Lean file Aeneas writes for it: `BaldsslCore`."""
        return "".join(part.capitalize() for part in self.name().split("_"))

    def llbc(self) -> Path:
        """Where Charon writes the crate."""
        return LLBC / f"{self.name()}.llbc"

    def charon(self, program: str) -> list[str]:
        """The Charon command, run in the crate's directory."""
        starts = [f"--start-from={entry}" for entry in self.entry_points]
        destination = f"--dest-file={self.llbc()}"
        return [program, "cargo", "--preset=aeneas", *CFG, *starts, destination]

    def aeneas(self, program: str, destination: Path) -> list[str]:
        """The Aeneas command that writes the Lean file under
        `destination`."""
        return [
            program,
            "-backend",
            "lean",
            "-dest",
            str(destination),
            "-subdir",
            SUBDIR,
            str(self.llbc()),
        ]

    def lean_file(self, destination: Path) -> Path:
        """The Lean file under `destination`."""
        return destination / SUBDIR / f"{self.module()}.lean"

    def import_line(self) -> str:
        """The line of the root module that compiles the file."""
        return f"import {SUBDIR.replace('/', '.')}.{self.module()}"


def crates(text: str) -> list[Crate]:
    """The crates of a kernel list, in order of first mention.

    Raises `KernelError` for a line that is not a comment, blank, or a
    directory and an entry point.
    """
    entries: dict[str, list[str]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) != FIELDS:
            message = f"line {number}: expected a directory and an entry point"
            raise KernelError(message)
        directory, entry = parts
        entries.setdefault(directory, []).append(entry)
    return [Crate(d, tuple(e)) for d, e in entries.items()]


def run(command: list[str], directory: Path) -> None:
    """Runs a program, failing with its output when it fails."""
    done = subprocess.run(  # noqa: S603 - a list of arguments, no shell
        command, cwd=directory, capture_output=True, text=True, check=False
    )
    if done.returncode != 0:
        sys.stderr.write(done.stdout)
        sys.stderr.write(done.stderr)
        program = Path(command[0]).name
        message = f"extract: {program} failed ({done.returncode})"
        raise SystemExit(message)


def extract(kernel: list[Crate], destination: Path) -> None:
    """Writes the Lean file of each crate under `destination`."""
    charon = os.environ.get("CHARON", "charon")
    aeneas = os.environ.get("AENEAS", "aeneas")
    LLBC.mkdir(parents=True, exist_ok=True)
    for crate in kernel:
        run(crate.charon(charon), ROOT / crate.directory)
        run(crate.aeneas(aeneas, destination), ROOT)


def differences(kernel: list[Crate], fresh: Path) -> list[str]:
    """What is wrong with the committed files, against the ones just
    extracted under `fresh`: a file that differs or is missing, or one the
    root module does not import."""
    found = []
    root_module = ROOT_MODULE.read_text().splitlines()
    for crate in kernel:
        committed = crate.lean_file(PROOFS)
        name = committed.relative_to(ROOT)
        if not committed.is_file():
            found.append(f"{name}: missing, run make extract")
        elif not filecmp.cmp(committed, crate.lean_file(fresh), shallow=False):
            found.append(f"{name}: not what the Rust extracts to")
        if crate.import_line() not in root_module:
            found.append(f"{ROOT_MODULE.name}: no `{crate.import_line()}`")
    return found


def main(arguments: list[str]) -> int:
    kernel = crates(KERNEL.read_text())
    if arguments == ["--check"]:
        with tempfile.TemporaryDirectory() as fresh:
            extract(kernel, Path(fresh))
            found = differences(kernel, Path(fresh))
        for problem in found:
            print(problem)
        return 1 if found else 0
    if arguments:
        print(__doc__)
        return 2
    extract(kernel, PROOFS)
    for crate in kernel:
        print(crate.lean_file(PROOFS).relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
