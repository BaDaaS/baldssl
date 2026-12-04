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

`scripts/tests/test_interop_checks.py` tests these laws.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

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


def openssl_accepts(args: Sequence[str]) -> Check:
    """OpenSSL succeeds running `args` in baldssl's directory after the
    case ran: it reads back what baldssl wrote. The arguments name files
    relative to that directory."""

    def holds(ctx: Context, _: Observation, b: Observation) -> Mismatch | None:
        o = run(ctx.pair.openssl, args, Path(b.cwd), b"", ctx.timeout_s)
        if o.exit == 0:
            return None
        return Mismatch(
            f"OpenSSL refuses baldssl's output: openssl {' '.join(args)} "
            f"({_exit_text(o)})",
            note=o.stderr,
        )

    return Check(f"OpenSSL accepts: openssl {' '.join(args)}", holds)
