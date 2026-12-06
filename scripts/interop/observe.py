"""Running one program in one directory, and what it did.

Each side of a case runs in a directory of its own, holding the same input
files, so that relative names in messages are the same on both sides and no
run sees another's output. What a run did is an `Observation`: its exit
status, both output streams, and every file left in its directory.
"""

from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .tools import Tool

# The permission bits of a file mode (rwx for owner, group and others).
PERMISSION_BITS = 0o777


@dataclass(frozen=True)
class File:
    """A file a run left: its bytes and its permission bits."""

    data: bytes
    mode: int


@dataclass(frozen=True)
class Observation:
    """What one program did in one directory.

    `exit` is the exit status, negative for a signal as `subprocess` gives
    it, and None when the run was stopped at its timeout.
    """

    command: tuple[str, ...]
    cwd: Path
    exit: int | None
    stdout: bytes
    stderr: bytes
    files: Mapping[str, File]

    def exit_text(self) -> str:
        """How the run ended, for messages: its exit status, or that it
        timed out."""
        return "timed out" if self.exit is None else f"exit {self.exit}"


def snapshot(directory: Path) -> dict[str, File]:
    """Every regular file under `directory`, by its path relative to it
    with `/` separators, in sorted order."""
    files = {}
    for path in sorted(directory.rglob("*")):
        if path.is_file() and not path.is_symlink():
            files[path.relative_to(directory).as_posix()] = File(
                path.read_bytes(), path.stat().st_mode & PERMISSION_BITS
            )
    return files


def run(
    tool: Tool,
    args: Sequence[str],
    cwd: Path,
    stdin: bytes,
    timeout_s: float,
) -> Observation:
    """Runs `tool args` in `cwd` with `stdin` as standard input, and
    observes it. The environment is the harness's own, the same for both
    sides."""
    command = (*tool.command, *args)
    try:
        done = subprocess.run(  # noqa: S603 - runs the binaries under test
            command,
            cwd=cwd,
            input=stdin,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        return Observation(
            command, cwd, None, e.stdout or b"", e.stderr or b"", snapshot(cwd)
        )
    return Observation(
        command, cwd, done.returncode, done.stdout, done.stderr, snapshot(cwd)
    )
