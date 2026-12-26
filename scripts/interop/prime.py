"""prime: primality tests and generated primes, as `openssl prime` writes
and reports them.

1. Tests: decimal and hexadecimal numbers, leading zeros, 0, 1 and 2,
   Carmichael numbers, a number past 64 bits, a negative number after
   `--`, and numbers that cannot be read, alone and among readable ones;
   standard output, standard error and the exit code compared exactly.
2. Files (`-in`, from 3.6): numbers a line at a time, in decimal and in
   hexadecimal, with empty, partial and over-long lines, and a file that
   does not open.
3. Generation: primes of 2 to 128 bits, safe ones, in decimal and in
   hexadecimal; the primes are random, so their digits are masked, which
   keeps their number and the form. The errors: no `-bits`, too few bits,
   `-bits` that is not a positive number, and an operand.
4. Options: `-checks`, read and ignored, and the errors without a number.
"""

from __future__ import annotations

import re

from .cases import Case, Suite, skip_on
from .checks import Mask, SameExit, SameStderr, SameStdout
from .lines import Line

EXACT = (SameExit(), SameStdout(), SameStderr())

# The digits of a generated prime, decimal or hexadecimal.
DIGITS = Mask(re.compile(rb"[0-9A-F]"), b"x")

# Numbers to test, in groups that run as one command each: small numbers,
# leading zeros, the Carmichael numbers below 10^4 and one past 2^31.
NUMBERS = (
    ("small", ("0", "1", "2", "3", "4", "7", "9", "97")),
    ("leading zeros", ("00013", "0", "000")),
    (
        "Carmichael numbers",
        ("561", "1105", "1729", "2465", "2821", "6601", "8911", "3215031751"),
    ),
    ("past 64 bits", ("18446744073709551629", "18446744073709551617")),
    (
        "a 256-bit prime",
        (
            "1157920892103562487626974469494075735300861434152903141955336"
            "31308867097853951",
        ),
    ),
)
HEX_NUMBERS = (
    ("hexadecimal", ("ff", "1F", "0", "00a", "65", "FFFFFFFFFFFFFFC5")),
)
# Numbers OpenSSL 3.0 reads by their prefix of digits, and the later
# lines refuse, alone and among readable ones.
UNREADABLE = (
    ("a letter", ("decimal",), ("12a",)),
    ("between readable ones", ("decimal",), ("7", "12a", "11")),
    ("a 0x prefix", ("-hex",), ("0x5",)),
    ("a letter past f", ("-hex",), ("1g", "ff")),
    ("a space", ("decimal",), ("1 3",)),
    ("the empty string", ("decimal",), ("",)),
)

# A file of numbers for -in: readable and unreadable lines, an empty
# line, and a last line without its newline.
NUMBERS_FILE = b"7\n12a\n\n11 x\nff\n13"
# A line past the 4096 digits of -in's buffer, then one that fits, then
# one of exactly the buffer's 4097 bytes without a newline.
LONG_FILE = b"1" * 5000 + b"\n7\n" + b"2" * 4097 + b"\n13\n"

IN_FILES = skip_on(
    Line.V3_0,
    Line.V3_5,
    reason="prime -in is declared from OpenSSL 3.6 (apps/prime.c)",
)
WITHOUT_IN = skip_on(
    Line.V3_6,
    Line.V4_0,
    Line.V4_1,
    reason="OpenSSL 3.6 and later declare prime -in (apps/prime.c)",
)


def test_cases() -> list[Case]:
    """The numbers of `NUMBERS`, `HEX_NUMBERS` and `UNREADABLE`, and a
    negative number after `--`."""
    out = [
        Case(name, ("prime", *numbers), EXACT) for name, numbers in NUMBERS
    ]
    out += [
        Case(name, ("prime", "-hex", *numbers), EXACT)
        for name, numbers in HEX_NUMBERS
    ]
    out += [
        Case(
            f"unreadable: {name}",
            ("prime", *(() if base == ("decimal",) else base), *numbers),
            EXACT,
        )
        for name, base, numbers in UNREADABLE
    ]
    out += [
        Case("a negative number after --", ("prime", "--", "-7"), EXACT),
        Case("minus zero after --", ("prime", "--", "-0"), EXACT),
    ]
    return out


def file_cases() -> list[Case]:
    """`-in` with files of numbers, standard input, and a missing file;
    and `-in` refused where it is not declared."""
    files = {"numbers.txt": NUMBERS_FILE, "long.txt": LONG_FILE}
    return [
        Case(
            "-in, decimal",
            ("prime", "-in", "numbers.txt"),
            EXACT,
            files=files,
            skips=(IN_FILES,),
        ),
        Case(
            "-in, hexadecimal",
            ("prime", "-in", "-hex", "numbers.txt"),
            EXACT,
            files=files,
            skips=(IN_FILES,),
        ),
        Case(
            "-in, over-long lines",
            ("prime", "-in", "long.txt"),
            EXACT,
            files=files,
            skips=(IN_FILES,),
        ),
        Case(
            "-in, a missing file between two",
            ("prime", "-in", "numbers.txt", "missing.txt", "long.txt"),
            EXACT,
            files=files,
            skips=(IN_FILES,),
        ),
        Case(
            "-in without a file",
            ("prime", "-in"),
            EXACT,
            skips=(IN_FILES,),
        ),
        Case(
            "-in where it is not declared",
            ("prime", "-in", "numbers.txt"),
            EXACT,
            files=files,
            skips=(WITHOUT_IN,),
        ),
    ]


def generate_cases() -> list[Case]:
    """Primes of several sizes and kinds, their digits masked, and the
    errors of `-generate`."""
    masked = (SameExit(), SameStdout(DIGITS, DIGITS), SameStderr())
    out = [
        Case(
            f"-generate -bits {bits}{' -hex' if hex_ else ''}",
            ("prime", "-generate", "-bits", bits, *(("-hex",) if hex_ else ())),
            masked,
        )
        for bits in ("2", "3", "8", "12", "64", "127", "128")
        for hex_ in (False, True)
    ]
    out += [
        Case(
            f"-generate -safe -bits {bits}",
            ("prime", "-generate", "-safe", "-bits", bits),
            masked,
        )
        for bits in ("3", "6", "64")
    ]
    out += [
        Case("-generate without -bits", ("prime", "-generate"), EXACT),
        Case("-bits 1", ("prime", "-generate", "-bits", "1"), EXACT),
        Case(
            "-safe -bits 5",
            ("prime", "-generate", "-safe", "-bits", "5"),
            EXACT,
        ),
        Case("-bits 0", ("prime", "-generate", "-bits", "0"), EXACT),
        Case("-bits -3", ("prime", "-generate", "-bits", "-3"), EXACT),
        Case("-bits abc", ("prime", "-generate", "-bits", "abc"), EXACT),
        Case("-bits 12x", ("prime", "-generate", "-bits", "12x"), EXACT),
        Case(
            "-generate with an operand",
            ("prime", "-generate", "-bits", "8", "7"),
            EXACT,
        ),
    ]
    return out


def option_cases() -> list[Case]:
    """`-checks`, ignored, `-bits` without `-generate`, and no number."""
    return [
        Case("-checks", ("prime", "-checks", "5", "7"), EXACT),
        Case("-checks x", ("prime", "-checks", "x", "7"), EXACT),
        Case("-bits without -generate", ("prime", "-bits", "8", "7"), EXACT),
        Case("no number", ("prime",), EXACT),
        Case("-hex alone", ("prime", "-hex"), EXACT),
        Case("an unknown option", ("prime", "-bogus", "7"), EXACT),
    ]


def cases() -> list[Case]:
    """The tests, the files, the generation, then the options."""
    return test_cases() + file_cases() + generate_cases() + option_cases()


SUITE = Suite("prime", cases)
