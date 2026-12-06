"""The two programs under comparison: an OpenSSL, and baldssl built for its
release line.

`probe` refuses what the comparison would make meaningless: a binary that is
not OpenSSL 3.x or 4.x (macOS's /usr/bin/openssl is LibreSSL, whose output
differs), and a baldssl built for another line than the OpenSSL's.
`reference` gives an OpenSSL's line alone, for building baldssl for it
(`make build-for-openssl`).
"""

from __future__ import annotations

import enum
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .lines import Line

ROOT = Path(__file__).resolve().parent.parent.parent

# How long `version` may take: it prints one line and does no work.
VERSION_TIMEOUT_S = 30


class SetupError(Exception):
    """The harness cannot compare: the binaries are missing, are not what
    they must be, or do not belong together. The message says what to do."""


@dataclass(frozen=True)
class Tool:
    """A program the harness runs, as the command that starts it: an
    absolute path, so that it runs from any working directory."""

    name: str
    command: tuple[str, ...]

    @classmethod
    def at(cls, name: str, program: str) -> Tool:
        """The program named on the command line: a path, relative to the
        current directory or absolute, or a name looked up on PATH."""
        if "/" in program:
            path = Path(program).absolute()
        else:
            found = shutil.which(program)
            if found is None:
                raise SetupError(f"{program}: not found on PATH")
            path = Path(found)
        if not path.is_file():
            raise SetupError(f"{program}: no such file")
        return cls(name, (str(path),))

    def version(self) -> str:
        """What `<tool> version` prints on standard output, stripped."""
        try:
            done = subprocess.run(  # noqa: S603 - runs the binary under test
                [*self.command, "version"],
                capture_output=True,
                timeout=VERSION_TIMEOUT_S,
                check=False,
            )
        except OSError as e:
            raise SetupError(f"{self.command[0]}: cannot run: {e}") from e
        return done.stdout.decode(errors="replace").strip()


class Platform(enum.Enum):
    """What runs baldssl: a native binary, or the WASI build (wasm32-wasip1)
    under a runtime, as the website's try page runs it. A case can be
    skipped on a platform, with the reason, as on a release line."""

    NATIVE = "native"
    WASI = "wasi"


@dataclass(frozen=True)
class Pair:
    """An OpenSSL and the baldssl built for its line: what every case
    compares."""

    openssl: Tool
    baldssl: Tool
    version: str
    line: Line
    platform: Platform = Platform.NATIVE

    def describe(self) -> str:
        """What was compared, for the end of a report."""
        built = f"baldssl built with {self.line.feature}"
        if self.platform is not Platform.NATIVE:
            built += f" for {self.platform.value}"
        return f"OpenSSL {self.version} ({self.openssl.command[0]}), {built}"


def found_on_this_machine() -> str:
    """The OpenSSL binaries `scripts/setup/find-openssl.sh` lists, for a
    message."""
    try:
        done = subprocess.run(  # noqa: S603 - a script of this repository
            [str(ROOT / "scripts" / "setup" / "find-openssl.sh")],
            capture_output=True,
            timeout=VERSION_TIMEOUT_S,
            check=False,
        )
    except OSError:
        return "  (scripts/setup/find-openssl.sh could not run)\n"
    return done.stdout.decode(errors="replace")


def reference(openssl: Tool) -> tuple[str, Line]:
    """The version of `openssl` and the release line baldssl imitates for
    it, refusing a binary that is not OpenSSL 3.x or 4.x."""
    banner = openssl.version()
    path = openssl.command[0]
    words = banner.split()
    line = None
    if len(words) >= 2 and words[0] == "OpenSSL":
        try:
            line = Line.of(words[1])
        except ValueError:
            line = None
    if line is None:
        raise SetupError(
            f"{path} is {banner}: not an OpenSSL release line baldssl has a "
            "profile for (3.x or 4.x).\n"
            "Pass a real OpenSSL: make interop OPENSSL=/path/to/openssl.\n"
            "Found on this machine:\n" + found_on_this_machine()
        )
    return words[1], line


def probe(
    openssl: Tool, baldssl: Tool, platform: Platform = Platform.NATIVE
) -> Pair:
    """The pair to compare, once both binaries are checked."""
    version, line = reference(openssl)
    if f"(feature {line.feature})" not in baldssl.version():
        raise SetupError(
            f"{baldssl.command[0]} is not built for OpenSSL {version}: build "
            f"it with\n  make build-for-openssl OPENSSL={openssl.command[0]}"
        )
    return Pair(openssl, baldssl, version, line, platform)
