"""rand: random bytes, raw, in hexadecimal and in base64, and the counts
and errors, as `openssl rand` writes and reports them.

The bytes are random, so no two runs agree on them: each output is
compared after its random characters are masked (every byte of raw
output, the hexadecimal digits, the base64 alphabet), which keeps its
length, its line breaks, its base64 padding and its final newline.

1. Forms: counts around a base64 line (48 bytes), across padding (1 to
   3) and across baldssl's chunks of 49152 bytes, raw, with -hex and with
   -base64, to standard output and to -out; the last of -hex and -base64;
   no count; the suffixes K and M; octal and hexadecimal-looking counts.
2. Errors: a count of zero, a negative count (read as an option),
   non-numeric counts, lower-case and long suffixes, a count that
   overflows with its suffix, one above the cap, and a second operand,
   compared with their reports on standard error.
"""

from __future__ import annotations

import re

from .cases import Case, Skip, Suite, skip_on
from .checks import (
    Compose,
    DropLines,
    FirstLines,
    Mask,
    SameExit,
    SameFile,
    SameStderr,
    SameStdout,
    without_trailing_newlines,
)
from .lines import Line

# Every byte of raw output; the token is not itself random output.
ANY_BYTE = Mask(re.compile(rb"(?s)."), b"x")
# The digits of -hex, lower case.
HEX_DIGITS = Mask(re.compile(rb"[0-9a-f]"), b"x")
# The base64 alphabet without its padding, which stays to be compared.
BASE64_CHARS = Mask(re.compile(rb"[A-Za-z0-9+/]"), b"x")

# Counts: padding, around a line of base64, across a chunk of 49152 bytes,
# and a few chunks.
COUNTS = ("1", "2", "3", "47", "48", "49", "1000", "49151", "49152", "49153")
LARGE = "200000"
FORMS = (
    ((), ANY_BYTE),
    (("-hex",), HEX_DIGITS),
    (("-base64",), BASE64_CHARS),
)

ERROR_STACK = re.compile(rb".*:error:")
REPORT_LINES = 2
REPORT = Compose(
    DropLines(ERROR_STACK),
    FirstLines(REPORT_LINES),
    without_trailing_newlines,
)
# Counts OpenSSL refuses, each with its report.
BAD_COUNTS = (
    "0",
    "00",
    "-5",
    "abc",
    "0x10",
    "09",
    "1k",
    "1KB",
    "1K2",
    "K",
    "+5",
    "9223372036854775808",
    "18014398509481984K",
    "2097152T",
)
# The counts of `BAD_COUNTS` that OpenSSL 3.0 reads or reports otherwise.
BAD_COUNTS_NOT_ON_30 = frozenset(
    {
        "abc",
        "0x10",
        "1k",
        "1KB",
        "1K2",
        "K",
        "+5",
        "18014398509481984K",
        "2097152T",
    }
)
NOT_ON_30 = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0 reads the count with opt_int, without a suffix "
    "(apps/rand.c); baldssl reads it as 3.5 and later",
)
# -n is declared from OpenSSL 4.1 only.
NO_N = skip_on(
    Line.V3_0,
    Line.V3_5,
    Line.V3_6,
    Line.V4_0,
    reason="rand -n is declared from OpenSSL 4.1 (apps/rand.c)",
)
WITH_N = skip_on(
    Line.V4_1,
    reason="OpenSSL 4.1 declares rand -n (apps/rand.c)",
)


def _masked(
    name: str,
    args: tuple[str, ...],
    mask: Mask,
    skips: tuple[Skip, ...] = (),
) -> Case:
    """`rand` with `args`, standard output compared once `mask` is
    applied."""
    return Case(
        name,
        ("rand", *args),
        (SameExit(), SameStdout(mask, mask)),
        skips=skips,
    )


def form_cases() -> list[Case]:
    """Every count of `COUNTS` and `LARGE` in every form, to standard
    output and to a file, and the forms' corners."""
    out = []
    for count in (*COUNTS, LARGE):
        for flags, mask in FORMS:
            name = " ".join((*flags, count))
            out.append(_masked(name, (*flags, count), mask))
            out.append(
                Case(
                    f"{name} -out",
                    ("rand", *flags, "-out", "r.out", count),
                    (SameExit(), SameFile("r.out", mask, mask)),
                )
            )
    out += [
        _masked("no count", (), ANY_BYTE),
        _masked("-hex without a count", ("-hex",), HEX_DIGITS),
        _masked("-base64 without a count", ("-base64",), BASE64_CHARS),
        _masked("-hex -base64", ("-hex", "-base64", "30"), BASE64_CHARS),
        _masked("-base64 -hex", ("-base64", "-hex", "30"), HEX_DIGITS),
        _masked("1K", ("1K",), ANY_BYTE, (NOT_ON_30,)),
        _masked("1M", ("-hex", "1M"), HEX_DIGITS, (NOT_ON_30,)),
        _masked("octal 010", ("010",), ANY_BYTE),
        _masked("count 01", ("01",), ANY_BYTE),
        Case(
            "-n -hex",
            ("rand", "-n", "-hex", "5"),
            (SameExit(), SameStdout(HEX_DIGITS, HEX_DIGITS)),
            skips=(NO_N,),
        ),
    ]
    return out


def error_cases() -> list[Case]:
    """The counts OpenSSL refuses, and a second operand."""
    checks = (SameExit(), SameStdout(), SameStderr(REPORT, REPORT))
    out = [
        Case(
            f"count {c!r}",
            ("rand", c),
            checks,
            skips=(NOT_ON_30,) if c in BAD_COUNTS_NOT_ON_30 else (),
        )
        for c in BAD_COUNTS
    ]
    out += [
        Case("two operands", ("rand", "1", "2"), checks),
        Case("an operand after -hex", ("rand", "-hex", "3", "x"), checks),
        Case(
            "-n before 4.1",
            ("rand", "-n", "-hex", "5"),
            checks,
            skips=(WITH_N,),
        ),
    ]
    return out


def cases() -> list[Case]:
    """The forms, then the errors."""
    return form_cases() + error_cases()


SUITE = Suite("rand", cases)
