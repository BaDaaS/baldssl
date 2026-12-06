"""What a case requires of the two observations: checks, and the
normalizations they compare under.

A `Normalization` maps output to the part that must agree: removing
OpenSSL's error stack, which baldssl does not print. Each is idempotent
(normalizing twice is normalizing once), so it is a projection onto the
outputs it leaves unchanged, and comparing under it is equality in the
quotient it defines.

Most normalizations drop the lines that match a pattern (`drop_lines`).
Line filters commute, and the composite of two is the filter for the union
of their patterns: they form a semilattice under composition, isomorphic to
their sets of patterns under union. So filters stack in any order, any
number of times, with one result. `compose` composes any normalizations;
the composite of two idempotent normalizations is idempotent when they
commute, which `compose` does not check, and which line filters always do.

A `Check` is a relation between the OpenSSL observation and the baldssl one,
and a case holds when every one of its checks holds. A check that compares a
part of the two observations, each normalized, holds exactly when the two
agree after normalization. With the same normalization on both sides it is
an equivalence relation: reflexive, symmetric and transitive. A
normalization applied to OpenSSL's side only (the error stack, which baldssl
must not print at all) makes it a one-way relation, on purpose. Some checks
are not comparisons: `openssl_accepts` asks OpenSSL to accept what baldssl
wrote.

Relations between two observations form a lattice: a case's checks are
their intersection (all must hold), and `any_of` is their union (one must
hold), for what OpenSSL accepts in either of two ways.

`scripts/tests/test_interop_checks.py` tests these laws.
"""

from __future__ import annotations

import enum
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .arguments import ByLine, words
from .observe import Observation, run
from .tools import Pair

Normalization = Callable[[bytes], bytes]


def unchanged(output: bytes) -> bytes:
    """The identity normalization: compare the bytes as they are. It is the
    identity of `compose`."""
    return output


def compose(*normalizations: Normalization) -> Normalization:
    """The normalizations applied in order, first to last."""

    def composite(output: bytes) -> bytes:
        for n in normalizations:
            output = n(output)
        return output

    return composite


def drop_lines(pattern: re.Pattern[bytes]) -> Normalization:
    """The normalization deleting every line (with its line ending) that
    `pattern` matches at its start."""

    def drop(output: bytes) -> bytes:
        return b"".join(
            line
            for line in output.splitlines(keepends=True)
            if not pattern.match(line)
        )

    return drop


def mask(pattern: re.Pattern[bytes], token: bytes) -> Normalization:
    """The normalization replacing each match of `pattern` with `token`, for
    values that differ by design (random keys).

    It is idempotent when a replacement never lets `pattern` match anew,
    which the choice of `token` must ensure. Replacing with nothing does
    not in general: erasing `[HEX DUMP]:0` from `[HEX DU[HEX DUMP]:0MP]:1`
    leaves `[HEX DUMP]:1`, a new match."""

    def masked(output: bytes) -> bytes:
        return pattern.sub(token, output)

    return masked


def first_lines(n: int) -> Normalization:
    """The normalization keeping the first `n` lines, with their line
    endings. It is idempotent, but it is not a line filter: it does not
    commute with `drop_lines`, so where both apply, their order is part of
    the comparison."""

    def first(output: bytes) -> bytes:
        return b"".join(output.splitlines(keepends=True)[:n])

    return first


def through_first(pattern: re.Pattern[bytes]) -> Normalization:
    """The normalization keeping every line up to the first that `pattern`
    matches anywhere in, that one included, as `sed '/pattern/q'` prints;
    all of them when none matches. It is idempotent, and like
    `first_lines` it is not a line filter."""

    def through(output: bytes) -> bytes:
        kept = []
        for line in output.splitlines(keepends=True):
            kept.append(line)
            if pattern.search(line):
                break
        return b"".join(kept)

    return through


def between(start: re.Pattern[bytes], end: re.Pattern[bytes]) -> Normalization:
    """The normalization keeping each range of lines from one that `start`
    matches through the next that `end` matches, as `sed -n '/start/,/end/p'`
    prints. It is idempotent: what it keeps starts with a match of `start`
    and its ranges end where they ended."""

    def ranges(output: bytes) -> bytes:
        kept, inside = [], False
        for line in output.splitlines(keepends=True):
            if not inside and start.search(line):
                inside = True
                kept.append(line)
                continue
            if inside:
                kept.append(line)
                if end.search(line):
                    inside = False
        return b"".join(kept)

    return ranges


def without_trailing_newlines(output: bytes) -> bytes:
    """`output` without the newlines at its end, as a shell's command
    substitution reads it."""
    return output.rstrip(b"\n")


# The bytes `openssl asn1parse` prints of a primitive value it does not
# decode, as hexadecimal (`[HEX DUMP]:` then the digits; crypto/asn1/
# asn1_parse.c): in a key, its random values.
HEX_DUMP = re.compile(rb"\[HEX DUMP\]:[0-9A-F]+")

mask_hex_dumps = mask(HEX_DUMP, b"[HEX DUMP]:<masked>")
"""An `asn1parse` listing with its hex dumps masked: what it says of the
structure, not of the random values. The token's `<` is not a hex digit, so
no masked listing matches again."""


# A line of OpenSSL's error stack, which it prints on standard error after
# its message: `<thread id in hex>:error:<code>:<library>:<function>:...`
# (`ERR_print_errors`, crypto/err/err_prn.c).
ERROR_STACK_LINE = re.compile(rb"[0-9A-F]+:error:")

without_error_stack = drop_lines(ERROR_STACK_LINE)
"""`output` without the lines of OpenSSL's error stack. baldssl prints the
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


@dataclass(frozen=True)
class Context:
    """What a check may use besides the two observations: the binaries,
    for a check that runs OpenSSL on baldssl's output."""

    pair: Pair
    timeout_s: float


CheckFn = Callable[[Context, Observation, Observation], Mismatch | None]
Command = Sequence[str | ByLine]
"""An OpenSSL command a check runs: words, some of which may differ by
release line."""


def _shown(args: Command) -> str:
    return " ".join(
        " ".join(a.default) if isinstance(a, ByLine) else a for a in args
    )


@dataclass(frozen=True)
class Check:
    """A relation the two observations of a case must satisfy. `name` says
    what it requires, for listings."""

    name: str
    holds: CheckFn

    def __call__(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        """None when the check holds, else why not."""
        return self.holds(ctx, openssl, baldssl)


def _exit_text(o: Observation) -> str:
    return "timed out" if o.exit is None else f"exit {o.exit}"


def same_exit() -> Check:
    """The same exit status."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        if o.exit == b.exit:
            return None
        return Mismatch(
            f"exit status differs: OpenSSL {_exit_text(o)}, "
            f"baldssl {_exit_text(b)}"
        )

    return Check("same exit status", holds)


def same_success() -> Check:
    """Both succeed (exit 0) or both fail, with any nonzero status: where
    the README lets the exit codes differ."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        if (o.exit == 0) == (b.exit == 0):
            return None
        return Mismatch(
            f"one succeeds and the other fails: OpenSSL {_exit_text(o)}, "
            f"baldssl {_exit_text(b)}"
        )

    return Check("both succeed or both fail", holds)


def both_succeed() -> Check:
    """Both succeed (exit 0): stricter than `same_success`, for cases where
    agreeing on a failure would hide one."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        if o.exit == 0 and b.exit == 0:
            return None
        return Mismatch(
            f"not both succeed: OpenSSL {_exit_text(o)}, "
            f"baldssl {_exit_text(b)}"
        )

    return Check("both succeed", holds)


def _same(
    name: str,
    part: Callable[[Observation], bytes | None],
    openssl: Normalization,
    baldssl: Normalization,
) -> Check:
    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        left, right = part(o), part(b)
        if left is None or right is None:
            missing = "OpenSSL" if left is None else "baldssl"
            return Mismatch(f"{name}: no such output from {missing}")
        left, right = openssl(left), baldssl(right)
        if left == right:
            return None
        return Mismatch(f"{name} differs", left, right)

    return Check(f"same {name}", holds)


def same_stdout(
    openssl: Normalization = unchanged, baldssl: Normalization = unchanged
) -> Check:
    """The same standard output, after each side's normalization."""
    return _same("standard output", lambda o: o.stdout, openssl, baldssl)


def same_stderr(
    openssl: Normalization = unchanged, baldssl: Normalization = unchanged
) -> Check:
    """The same standard error, after each side's normalization."""
    return _same("standard error", lambda o: o.stderr, openssl, baldssl)


def same_file(
    name: str,
    openssl: Normalization = unchanged,
    baldssl: Normalization = unchanged,
) -> Check:
    """Both wrote the file `name` (relative to their directory), with the
    same contents after each side's normalization."""

    def contents(o: Observation) -> bytes | None:
        f = o.files.get(name)
        return None if f is None else f.data

    return _same(f"file {name}", contents, openssl, baldssl)


def same_mode(name: str) -> Check:
    """Both wrote the file `name` with the same permission bits (a private
    key readable by its owner only, as OpenSSL's `bio_open_owner` creates
    it)."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        left, right = o.files.get(name), b.files.get(name)
        if left is None or right is None:
            missing = "OpenSSL" if left is None else "baldssl"
            return Mismatch(f"file {name}: not written by {missing}")
        if left.mode == right.mode:
            return None
        return Mismatch(
            f"file {name}: mode {right.mode:o}, OpenSSL's is {left.mode:o}"
        )

    return Check(f"same mode of {name}", holds)


def openssl_accepts(args: Command) -> Check:
    """OpenSSL succeeds running `args` in baldssl's directory after the
    case ran: it reads back what baldssl wrote. The arguments name files
    relative to that directory."""

    def holds(ctx: Context, _: Observation, b: Observation) -> Mismatch | None:
        o = _openssl_in(ctx, b, args, b"")
        if o.exit == 0:
            return None
        return Mismatch(
            f"OpenSSL refuses baldssl's output: openssl {_shown(args)} "
            f"({_exit_text(o)})",
            note=o.stderr,
        )

    return Check(f"OpenSSL accepts: openssl {_shown(args)}", holds)


def _openssl_in(
    ctx: Context, side: Observation, args: Command, stdin: bytes
) -> Observation:
    return run(
        ctx.pair.openssl,
        words(args, ctx.pair.line),
        Path(side.cwd),
        stdin,
        ctx.timeout_s,
    )


def same_seen_by_openssl(
    args: Command, normalize: Normalization = unchanged
) -> Check:
    """OpenSSL run with `args` in each side's directory, after the case
    ran, succeeds on both and prints the same after `normalize`: what each
    side wrote looks the same to OpenSSL. This compares the two through a
    view, `normalize` after OpenSSL's output, and holds exactly on the
    kernel of that view, an equivalence relation. It is the comparison for
    output that differs by design, such as a new key, whose structure must
    still be OpenSSL's."""
    command = _shown(args)

    def holds(ctx: Context, o: Observation, b: Observation) -> Mismatch | None:
        views = []
        for who, side in (("OpenSSL", o), ("baldssl", b)):
            v = _openssl_in(ctx, side, args, b"")
            if v.exit != 0:
                return Mismatch(
                    f"openssl {command} fails on what {who} wrote "
                    f"({_exit_text(v)})",
                    note=v.stderr,
                )
            views.append(normalize(v.stdout))
        if views[0] == views[1]:
            return None
        return Mismatch(f"openssl {command} differs", views[0], views[1])

    return Check(f"same as seen by openssl {command}", holds)


def openssl_prints_stdout_back(args: Command) -> Check:
    """OpenSSL run with `args` on baldssl's standard output prints it back
    unchanged: baldssl's output is a fixed point of what OpenSSL makes of
    it. `genpkey -text` writes a key then its text, which must be what
    `openssl pkey -text` prints of that key."""
    command = _shown(args)

    def holds(ctx: Context, _: Observation, b: Observation) -> Mismatch | None:
        v = _openssl_in(ctx, b, args, b.stdout)
        if v.exit == 0 and v.stdout == b.stdout:
            return None
        return Mismatch(
            f"openssl {command} does not print baldssl's output back "
            f"({_exit_text(v)})",
            v.stdout,
            b.stdout,
            v.stderr,
        )

    return Check(f"openssl {command} prints the output back", holds)


def any_of(*checks: Check) -> Check:
    """Holds when one of `checks` does: the union of their relations. It
    is associative, commutative and idempotent in whether it holds. When
    none holds, it reports every reason, and the diff of the last
    comparison among them."""
    if not checks:
        raise ValueError("any_of needs a check")

    def holds(ctx: Context, o: Observation, b: Observation) -> Mismatch | None:
        mismatches = []
        for check in checks:
            m = check(ctx, o, b)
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

    return Check(" or ".join(c.name for c in checks), holds)


class Side(enum.Enum):
    """One side of a case: the program that ran there."""

    OPENSSL = "OpenSSL"
    BALDSSL = "baldssl"

    def of(self, o: Observation, b: Observation) -> Observation:
        """This side's observation."""
        return o if self is Side.OPENSSL else b


def succeeds(side: Side) -> Check:
    """`side` exits 0, whatever the other does: for what one program must
    do, such as OpenSSL refusing what baldssl must refuse too."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        seen = side.of(o, b)
        if seen.exit == 0:
            return None
        return Mismatch(
            f"{side.value} fails ({_exit_text(seen)})", note=seen.stderr
        )

    return Check(f"{side.value} succeeds", holds)


def fails(side: Side) -> Check:
    """`side` exits with a status other than 0."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        seen = side.of(o, b)
        if seen.exit != 0:
            return None
        return Mismatch(f"{side.value} succeeds, where it must fail")

    return Check(f"{side.value} fails", holds)


def prints(side: Side, pattern: re.Pattern[bytes]) -> Check:
    """`side` prints a match of `pattern`, on either stream."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        seen = side.of(o, b)
        if pattern.search(seen.stdout) or pattern.search(seen.stderr):
            return None
        return Mismatch(
            f"{side.value} does not print {pattern.pattern!r}",
            note=seen.stdout + seen.stderr,
        )

    return Check(f"{side.value} prints {pattern.pattern!r}", holds)


def files_agree(side: Side, first: str, second: str) -> Check:
    """Two files of `side`'s directory hold the same bytes: what it wrote,
    and a reference the case gave it (a file OpenSSL wrote in the suite's
    setup)."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        seen = side.of(o, b)
        a, c = seen.files.get(first), seen.files.get(second)
        if a is None or c is None:
            return Mismatch(
                f"{side.value} has no {first if a is None else second}"
            )
        if a.data == c.data:
            return None
        return Mismatch(f"{first} differs from {second}", c.data, a.data)

    return Check(f"{side.value}: {first} is {second}", holds)


def openssl_views_agree(
    first: Command, second: Command, side: Side = Side.BALDSSL
) -> Check:
    """OpenSSL prints the same running `first` and `second` in `side`'s
    directory: two views of what it wrote agree, such as the public key of
    the private key it wrote and the one of its request."""
    a, b_ = _shown(first), _shown(second)

    def holds(ctx: Context, o: Observation, b: Observation) -> Mismatch | None:
        seen = side.of(o, b)
        views = []
        for args in (first, second):
            v = _openssl_in(ctx, seen, args, b"")
            if v.exit != 0:
                return Mismatch(f"openssl {_shown(args)} fails", note=v.stderr)
            views.append(v.stdout)
        if views[0] == views[1]:
            return None
        return Mismatch(
            f"openssl {a} and openssl {b_} differ", views[0], views[1]
        )

    return Check(f"openssl {a} is openssl {b_}", holds)


def same_file_or_none(name: str) -> Check:
    """Both wrote `name` with the same bytes, or neither wrote it."""

    def holds(_: Context, o: Observation, b: Observation) -> Mismatch | None:
        left, right = o.files.get(name), b.files.get(name)
        if left is None and right is None:
            return None
        if left is None or right is None:
            missing = "OpenSSL" if left is None else "baldssl"
            return Mismatch(f"file {name}: not written by {missing}")
        if left.data == right.data:
            return None
        return Mismatch(f"file {name} differs", left.data, right.data)

    return Check(f"same file {name}, or none", holds)
