"""What a case requires of the two observations: checks, and the
normalizations they compare under.

A `Normalization` maps output to the part that must agree: removing
OpenSSL's error stack, which baldssl does not print. Each is idempotent
(normalizing twice is normalizing once), so it is a projection onto the
outputs it leaves unchanged, and comparing under it is equality in the
quotient it defines.

Most normalizations drop the lines that match a pattern (`DropLines`). Line
filters commute, and the composite of two is the filter for the union of
their patterns: they form a semilattice under composition, isomorphic to
their sets of patterns under union. So filters stack in any order, any
number of times, with one result. `Compose` composes any normalizations;
the composite of two idempotent normalizations is idempotent when they
commute, which `Compose` does not check, and which line filters always do.

A `Check` is a relation between the OpenSSL observation and the baldssl one,
and a case holds when every one of its checks holds. A check that compares a
part of the two observations, each normalized (`Compared`), holds exactly
when the two agree after normalization. With the same normalization on both
sides it is an equivalence relation: reflexive, symmetric and transitive. A
normalization applied to OpenSSL's side only (the error stack, which baldssl
must not print at all) makes it a one-way relation, on purpose. Some checks
are not comparisons: `OpenSSLAccepts` asks OpenSSL to accept what baldssl
wrote.

Relations between two observations form a lattice: a case's checks are
their intersection (all must hold), and `AnyOf` is their union (one must
hold), for what OpenSSL accepts in either of two ways.

Each normalization and each check is a class: its constructor takes what
configures it, and an instance is called on what it applies to.
`scripts/tests/test_interop_checks.py` tests the laws.
"""

from __future__ import annotations

import abc
import difflib
import enum
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import override

from .arguments import ByLine, Command
from .observe import Observation, run
from .tools import Pair

# The most lines of a diff a mismatch shows.
MAX_DIFF_LINES = 20


class Normalization(abc.ABC):
    """A map from output to the part of it that must agree, idempotent."""

    @abc.abstractmethod
    def __call__(self, output: bytes) -> bytes:
        """`output`, normalized."""


class Unchanged(Normalization):
    """The identity: compare the bytes as they are. It is the identity of
    `Compose`."""

    @override
    def __call__(self, output: bytes) -> bytes:
        return output


class Compose(Normalization):
    """Normalizations applied in order, first to last."""

    def __init__(self, *steps: Normalization) -> None:
        self.steps = steps

    @override
    def __call__(self, output: bytes) -> bytes:
        for step in self.steps:
            output = step(output)
        return output


class DropLines(Normalization):
    """Deletes every line (with its line ending) that `pattern` matches at
    its start."""

    def __init__(self, pattern: re.Pattern[bytes]) -> None:
        self.pattern = pattern

    @override
    def __call__(self, output: bytes) -> bytes:
        return b"".join(
            line
            for line in output.splitlines(keepends=True)
            if not self.pattern.match(line)
        )


class Mask(Normalization):
    """Replaces each match of `pattern` with `token`, for values that
    differ by design (random keys).

    It is idempotent when a replacement never lets `pattern` match anew,
    which the choice of `token` must ensure. Replacing with nothing does
    not in general: erasing `[HEX DUMP]:0` from `[HEX DU[HEX DUMP]:0MP]:1`
    leaves `[HEX DUMP]:1`, a new match."""

    def __init__(self, pattern: re.Pattern[bytes], token: bytes) -> None:
        self.pattern = pattern
        self.token = token

    @override
    def __call__(self, output: bytes) -> bytes:
        return self.pattern.sub(self.token, output)


class FirstLines(Normalization):
    """Keeps the first `n` lines, with their line endings. It is
    idempotent, but it is not a line filter: it does not commute with
    `DropLines`, so where both apply, their order is part of the
    comparison."""

    def __init__(self, n: int) -> None:
        self.n = n

    @override
    def __call__(self, output: bytes) -> bytes:
        return b"".join(output.splitlines(keepends=True)[: self.n])


class ThroughFirst(Normalization):
    """Keeps every line up to the first that `pattern` matches anywhere in,
    that one included, as `sed '/pattern/q'` prints; all of them when none
    matches. It is idempotent, and like `FirstLines` it is not a line
    filter."""

    def __init__(self, pattern: re.Pattern[bytes]) -> None:
        self.pattern = pattern

    @override
    def __call__(self, output: bytes) -> bytes:
        kept = []
        for line in output.splitlines(keepends=True):
            kept.append(line)
            if self.pattern.search(line):
                break
        return b"".join(kept)


class Between(Normalization):
    """Keeps each range of lines from one that `start` matches through the
    next that `end` matches, as `sed -n '/start/,/end/p'` prints. It is
    idempotent: what it keeps starts with a match of `start` and its ranges
    end where they ended."""

    def __init__(
        self, start: re.Pattern[bytes], end: re.Pattern[bytes]
    ) -> None:
        self.start = start
        self.end = end

    @override
    def __call__(self, output: bytes) -> bytes:
        kept, inside = [], False
        for line in output.splitlines(keepends=True):
            if not inside and self.start.search(line):
                inside = True
                kept.append(line)
                continue
            if inside:
                kept.append(line)
                if self.end.search(line):
                    inside = False
        return b"".join(kept)


class WithoutTrailingNewlines(Normalization):
    """The output without the newlines at its end, as a shell's command
    substitution reads it."""

    @override
    def __call__(self, output: bytes) -> bytes:
        return output.rstrip(b"\n")


unchanged = Unchanged()
without_trailing_newlines = WithoutTrailingNewlines()

# The bytes `openssl asn1parse` prints of a primitive value it does not
# decode, as hexadecimal (`[HEX DUMP]:` then the digits; crypto/asn1/
# asn1_parse.c): in a key, its random values.
HEX_DUMP = re.compile(rb"\[HEX DUMP\]:[0-9A-F]+")

mask_hex_dumps = Mask(HEX_DUMP, b"[HEX DUMP]:<masked>")
"""An `asn1parse` listing with its hex dumps masked: what it says of the
structure, not of the random values. The token's `<` is not a hex digit, so
no masked listing matches again."""

# A line of OpenSSL's error stack, which it prints on standard error after
# its message: `<thread id in hex>:error:<code>:<library>:<function>:...`
# (`ERR_print_errors`, crypto/err/err_prn.c).
ERROR_STACK_LINE = re.compile(rb"[0-9A-F]+:error:")

without_error_stack = DropLines(ERROR_STACK_LINE)
"""Output without the lines of OpenSSL's error stack. baldssl prints the
message OpenSSL prints, and no error stack."""


@dataclass(frozen=True)
class Mismatch:
    """Why a check does not hold: what differs; for a comparison, the two
    sides' values as compared, for a diff; and any further output that
    explains it (what OpenSSL printed when it refused baldssl's output)."""

    what: str
    openssl: bytes | None = None
    baldssl: bytes | None = None
    note: bytes = b""

    @staticmethod
    def lines(data: bytes) -> list[str]:
        """`data` as lines of text, bytes that are not UTF-8 escaped."""
        return data.decode(errors="backslashreplace").splitlines()

    def diff(self) -> list[str]:
        """The unified diff of the two values, at most `MAX_DIFF_LINES`
        lines; none when the mismatch is not a comparison."""
        if self.openssl is None or self.baldssl is None:
            return []
        lines = list(
            difflib.unified_diff(
                self.lines(self.openssl),
                self.lines(self.baldssl),
                "openssl",
                "baldssl",
                lineterm="",
            )
        )
        if len(lines) > MAX_DIFF_LINES:
            lines = [*lines[:MAX_DIFF_LINES], "..."]
        return lines


@dataclass(frozen=True)
class Context:
    """What a check may use besides the two observations: the binaries,
    for a check that runs OpenSSL on what a side wrote."""

    pair: Pair
    timeout_s: float

    def openssl_in(
        self, side: Observation, command: Command, stdin: bytes = b""
    ) -> Observation:
        """OpenSSL run with `command` in `side`'s directory."""
        return run(
            self.pair.openssl,
            command.words(self.pair.line),
            side.cwd,
            stdin,
            self.timeout_s,
        )


class Check(abc.ABC):
    """A relation the two observations of a case must satisfy. `name` says
    what it requires, for listings."""

    def __init__(self, name: str) -> None:
        self.name = name

    @abc.abstractmethod
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        """None when the check holds, else why not."""

    def __call__(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        """None when the check holds, else why not."""
        return self.holds(ctx, openssl, baldssl)


class SameExit(Check):
    """The same exit status."""

    def __init__(self) -> None:
        super().__init__("same exit status")

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        if openssl.exit == baldssl.exit:
            return None
        return Mismatch(
            f"exit status differs: OpenSSL {openssl.exit_text()}, "
            f"baldssl {baldssl.exit_text()}"
        )


class SameSuccess(Check):
    """Both succeed (exit 0) or both fail, with any nonzero status: where
    the README lets the exit codes differ."""

    def __init__(self) -> None:
        super().__init__("both succeed or both fail")

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        if (openssl.exit == 0) == (baldssl.exit == 0):
            return None
        return Mismatch(
            "one succeeds and the other fails: OpenSSL "
            f"{openssl.exit_text()}, baldssl {baldssl.exit_text()}"
        )


class BothSucceed(Check):
    """Both succeed (exit 0): stricter than `SameSuccess`, for cases where
    agreeing on a failure would hide one."""

    def __init__(self) -> None:
        super().__init__("both succeed")

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        if openssl.exit == 0 and baldssl.exit == 0:
            return None
        return Mismatch(
            f"not both succeed: OpenSSL {openssl.exit_text()}, "
            f"baldssl {baldssl.exit_text()}"
        )


class Compared(Check):
    """A part of the two observations, the same after each side's
    normalization. A subclass says which part (`part`)."""

    def __init__(
        self,
        what: str,
        openssl: Normalization = unchanged,
        baldssl: Normalization = unchanged,
    ) -> None:
        super().__init__(f"same {what}")
        self.what = what
        self.openssl = openssl
        self.baldssl = baldssl

    @abc.abstractmethod
    def part(self, observation: Observation) -> bytes | None:
        """The part compared, or None when the observation has none."""

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        left, right = self.part(openssl), self.part(baldssl)
        if left is None or right is None:
            missing = "OpenSSL" if left is None else "baldssl"
            return Mismatch(f"{self.what}: no such output from {missing}")
        left, right = self.openssl(left), self.baldssl(right)
        if left == right:
            return None
        return Mismatch(f"{self.what} differs", left, right)


class SameStdout(Compared):
    """The same standard output, after each side's normalization."""

    def __init__(
        self,
        openssl: Normalization = unchanged,
        baldssl: Normalization = unchanged,
    ) -> None:
        super().__init__("standard output", openssl, baldssl)

    @override
    def part(self, observation: Observation) -> bytes | None:
        return observation.stdout


class SameStderr(Compared):
    """The same standard error, after each side's normalization."""

    def __init__(
        self,
        openssl: Normalization = unchanged,
        baldssl: Normalization = unchanged,
    ) -> None:
        super().__init__("standard error", openssl, baldssl)

    @override
    def part(self, observation: Observation) -> bytes | None:
        return observation.stderr


class SameFile(Compared):
    """Both wrote the file `name` (relative to their directory), with the
    same contents after each side's normalization."""

    def __init__(
        self,
        name: str,
        openssl: Normalization = unchanged,
        baldssl: Normalization = unchanged,
    ) -> None:
        super().__init__(f"file {name}", openssl, baldssl)
        self.file = name

    @override
    def part(self, observation: Observation) -> bytes | None:
        f = observation.files.get(self.file)
        return None if f is None else f.data


class SameMode(Check):
    """Both wrote the file `name` with the same permission bits (a private
    key readable by its owner only, as OpenSSL's `bio_open_owner` creates
    it)."""

    def __init__(self, name: str) -> None:
        super().__init__(f"same mode of {name}")
        self.file = name

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        left, right = openssl.files.get(self.file), baldssl.files.get(self.file)
        if left is None or right is None:
            missing = "OpenSSL" if left is None else "baldssl"
            return Mismatch(f"file {self.file}: not written by {missing}")
        if left.mode == right.mode:
            return None
        return Mismatch(
            f"file {self.file}: mode {right.mode:o}, OpenSSL's is {left.mode:o}"
        )


class SameFileOrNone(Check):
    """Both wrote `name` with the same bytes, or neither wrote it."""

    def __init__(self, name: str) -> None:
        super().__init__(f"same file {name}, or none")
        self.file = name

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        left, right = openssl.files.get(self.file), baldssl.files.get(self.file)
        if left is None and right is None:
            return None
        if left is None or right is None:
            missing = "OpenSSL" if left is None else "baldssl"
            return Mismatch(f"file {self.file}: not written by {missing}")
        if left.data == right.data:
            return None
        return Mismatch(f"file {self.file} differs", left.data, right.data)


class OpenSSLAccepts(Check):
    """OpenSSL succeeds running `args` in baldssl's directory after the
    case ran: it reads back what baldssl wrote. The arguments name files
    relative to that directory."""

    def __init__(self, args: Sequence[str | ByLine]) -> None:
        self.command = Command(tuple(args))
        super().__init__(f"OpenSSL accepts: openssl {self.command}")

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        o = ctx.openssl_in(baldssl, self.command)
        if o.exit == 0:
            return None
        return Mismatch(
            f"OpenSSL refuses baldssl's output: openssl {self.command} "
            f"({o.exit_text()})",
            note=o.stderr,
        )


class SameSeenByOpenSSL(Check):
    """OpenSSL run with `args` in each side's directory, after the case
    ran, succeeds on both and prints the same after `normalize`: what each
    side wrote looks the same to OpenSSL. This compares the two through a
    view, `normalize` after OpenSSL's output, and holds exactly on the
    kernel of that view, an equivalence relation. It is the comparison for
    output that differs by design, such as a new key, whose structure must
    still be OpenSSL's."""

    def __init__(
        self,
        args: Sequence[str | ByLine],
        normalize: Normalization = unchanged,
    ) -> None:
        self.command = Command(tuple(args))
        self.normalize = normalize
        super().__init__(f"same as seen by openssl {self.command}")

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        views = []
        for who, side in (("OpenSSL", openssl), ("baldssl", baldssl)):
            v = ctx.openssl_in(side, self.command)
            if v.exit != 0:
                return Mismatch(
                    f"openssl {self.command} fails on what {who} wrote "
                    f"({v.exit_text()})",
                    note=v.stderr,
                )
            views.append(self.normalize(v.stdout))
        if views[0] == views[1]:
            return None
        return Mismatch(f"openssl {self.command} differs", views[0], views[1])


class OpenSSLPrintsStdoutBack(Check):
    """OpenSSL run with `args` on baldssl's standard output prints it back
    unchanged: baldssl's output is a fixed point of what OpenSSL makes of
    it. `genpkey -text` writes a key then its text, which must be what
    `openssl pkey -text` prints of that key."""

    def __init__(self, args: Sequence[str | ByLine]) -> None:
        self.command = Command(tuple(args))
        super().__init__(f"openssl {self.command} prints the output back")

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        v = ctx.openssl_in(baldssl, self.command, baldssl.stdout)
        if v.exit == 0 and v.stdout == baldssl.stdout:
            return None
        return Mismatch(
            f"openssl {self.command} does not print baldssl's output back "
            f"({v.exit_text()})",
            v.stdout,
            baldssl.stdout,
            v.stderr,
        )


class AnyOf(Check):
    """Holds when one of `checks` does: the union of their relations. It
    is associative, commutative and idempotent in whether it holds. When
    none holds, it reports every reason, and the diff of the last
    comparison among them."""

    def __init__(self, *checks: Check) -> None:
        if not checks:
            raise ValueError("AnyOf needs a check")
        super().__init__(" or ".join(c.name for c in checks))
        self.checks = checks

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        mismatches = []
        for check in self.checks:
            m = check(ctx, openssl, baldssl)
            if m is None:
                return None
            mismatches.append(m)
        # The values of the last comparison, for its diff.
        compared = [m for m in mismatches if m.openssl is not None]
        return Mismatch(
            "none holds: " + "; ".join(m.what for m in mismatches),
            compared[-1].openssl if compared else None,
            compared[-1].baldssl if compared else None,
            b"".join(m.note for m in mismatches),
        )


class Side(enum.Enum):
    """One side of a case: the program that ran there."""

    OPENSSL = "OpenSSL"
    BALDSSL = "baldssl"

    def of(self, openssl: Observation, baldssl: Observation) -> Observation:
        """This side's observation."""
        return openssl if self is Side.OPENSSL else baldssl


class Succeeds(Check):
    """`side` exits 0, whatever the other does: for what one program must
    do alone."""

    def __init__(self, side: Side) -> None:
        super().__init__(f"{side.value} succeeds")
        self.side = side

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        seen = self.side.of(openssl, baldssl)
        if seen.exit == 0:
            return None
        return Mismatch(
            f"{self.side.value} fails ({seen.exit_text()})", note=seen.stderr
        )


class Fails(Check):
    """`side` exits with a status other than 0, such as OpenSSL refusing
    what baldssl must refuse too."""

    def __init__(self, side: Side) -> None:
        super().__init__(f"{side.value} fails")
        self.side = side

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        if self.side.of(openssl, baldssl).exit != 0:
            return None
        return Mismatch(f"{self.side.value} succeeds, where it must fail")


class Prints(Check):
    """`side` prints a match of `pattern`, on either stream."""

    def __init__(self, side: Side, pattern: re.Pattern[bytes]) -> None:
        super().__init__(f"{side.value} prints {pattern.pattern!r}")
        self.side = side
        self.pattern = pattern

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        seen = self.side.of(openssl, baldssl)
        if self.pattern.search(seen.stdout) or self.pattern.search(seen.stderr):
            return None
        return Mismatch(
            f"{self.side.value} does not print {self.pattern.pattern!r}",
            note=seen.stdout + seen.stderr,
        )


class FilesAgree(Check):
    """Two files of `side`'s directory hold the same bytes: what it wrote,
    and a reference the case gave it (a file OpenSSL wrote in the suite's
    setup)."""

    def __init__(self, side: Side, first: str, second: str) -> None:
        super().__init__(f"{side.value}: {first} is {second}")
        self.side = side
        self.first = first
        self.second = second

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        seen = self.side.of(openssl, baldssl)
        a, c = seen.files.get(self.first), seen.files.get(self.second)
        if a is None or c is None:
            absent = self.first if a is None else self.second
            return Mismatch(f"{self.side.value} has no {absent}")
        if a.data == c.data:
            return None
        return Mismatch(
            f"{self.first} differs from {self.second}", c.data, a.data
        )


class OpenSSLViewsAgree(Check):
    """OpenSSL prints the same running `first` and `second` in `side`'s
    directory: two views of what it wrote agree, such as the public key of
    the private key it wrote and the one of its request."""

    def __init__(
        self,
        first: Sequence[str | ByLine],
        second: Sequence[str | ByLine],
        side: Side = Side.BALDSSL,
    ) -> None:
        self.first = Command(tuple(first))
        self.second = Command(tuple(second))
        self.side = side
        super().__init__(f"openssl {self.first} is openssl {self.second}")

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        seen = self.side.of(openssl, baldssl)
        views = []
        for command in (self.first, self.second):
            v = ctx.openssl_in(seen, command)
            if v.exit != 0:
                return Mismatch(f"openssl {command} fails", note=v.stderr)
            views.append(v.stdout)
        if views[0] == views[1]:
            return None
        return Mismatch(
            f"openssl {self.first} and openssl {self.second} differ",
            views[0],
            views[1],
        )
