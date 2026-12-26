"""genrsa: OpenSSL accepts every RSA key baldssl generates, the key has the
structure of one OpenSSL generates, its file the same mode, and the errors
and messages are OpenSSL's.

Keys are random, so a key is compared through what OpenSSL sees of it: it
passes `pkey -check`, and its `asn1parse` listing has the same depths,
types and order (an RSA key's INTEGERs vary in their values and lengths,
as `genpkey`'s suite explains). What `-verbose` writes is compared with
each run of lines of progress masked, as in `genpkey`'s suite.

1. Keys: the default size, 512 and 1024 bits, the exponents 3 and 65537,
   three primes, `-traditional`, and the key file's mode.
2. Messages: `-verbose` and `-quiet`, the announcement, the steps and `e`.
3. Errors: sizes of 0, -5 (read as a cipher), 256, `abc`, `20000x`, a size
   above 16384 bits with too many primes, two operands, `-primes 0`, too
   many primes for the size, an unknown option, and `-out` left empty
   after a refused size; OpenSSL's error stack is dropped.
"""

from __future__ import annotations

import re

from .cases import Case, Suite, skip_on
from .checks import (
    Compose,
    DropLines,
    OpenSSLAccepts,
    SameExit,
    SameFile,
    SameMode,
    SameSeenByOpenSSL,
    SameStderr,
    SameStdout,
)
from .genpkey import PROGRESS, RSA_STRUCTURE
from .lines import Line
from .wasi import NO_FILE_MODES

PEM = "key.pem"

# OpenSSL's error stack after a failure, which baldssl does not write.
ERROR_STACK = DropLines(re.compile(rb".*:error:"))
ERRORS = (SameExit(), SameStdout(), SameStderr(ERROR_STACK, ERROR_STACK))
STEPS = Compose(ERROR_STACK, PROGRESS)

# The keys: their arguments, small sizes where the size does not matter so
# that OpenSSL and baldssl generate quickly.
KEYS = (
    ("default", ()),
    ("512 bits", ("512",)),
    ("1024 bits", ("1024",)),
    ("-3", ("-3", "512")),
    ("-F4", ("-F4", "512")),
    ("-f4 after -3", ("-3", "-f4", "512")),
    ("three primes", ("-primes", "3", "1024")),
    ("-traditional", ("-traditional", "512")),
)

# -quiet is declared from OpenSSL 3.5.
QUIET_NOT_ON_30 = skip_on(
    Line.V3_0,
    reason="genrsa -quiet is declared from OpenSSL 3.5 (apps/genrsa.c)",
)
QUIET_DECLARED = skip_on(
    Line.V3_5,
    Line.V3_6,
    Line.V4_0,
    Line.V4_1,
    reason="OpenSSL 3.5 and later declare genrsa -quiet (apps/genrsa.c)",
)


def key_cases() -> list[Case]:
    """Each key of `KEYS`: OpenSSL checks it and sees its structure; and
    the key file's mode."""
    out = []
    for name, args in KEYS:
        out.append(
            Case(
                name,
                ("genrsa", "-out", PEM, *args),
                (
                    SameExit(),
                    OpenSSLAccepts(["pkey", "-in", PEM, "-noout", "-check"]),
                    SameSeenByOpenSSL(
                        ["asn1parse", "-in", PEM, "-i"], RSA_STRUCTURE
                    ),
                ),
            )
        )
    out.append(
        Case(
            "key file mode",
            ("genrsa", "-out", PEM, "512"),
            (SameExit(), SameMode(PEM)),
            skips=(NO_FILE_MODES,),
        )
    )
    return out


def message_cases() -> list[Case]:
    """What the generation writes on standard error, by verbosity."""
    checks = (SameExit(), SameStderr(STEPS, STEPS))
    return [
        Case("quiet by default", ("genrsa", "-out", PEM, "512"), checks),
        Case("-verbose", ("genrsa", "-verbose", "-out", PEM, "512"), checks),
        Case(
            "-verbose -3",
            ("genrsa", "-verbose", "-3", "-out", PEM, "512"),
            checks,
        ),
        Case(
            "-verbose, three primes",
            ("genrsa", "-verbose", "-primes", "3", "-out", PEM, "1024"),
            checks,
        ),
        Case(
            "-verbose -quiet",
            ("genrsa", "-verbose", "-quiet", "-out", PEM, "512"),
            checks,
            skips=(QUIET_NOT_ON_30,),
        ),
        Case(
            "-quiet where it is not declared",
            ("genrsa", "-quiet", "512"),
            ERRORS,
            skips=(QUIET_DECLARED,),
        ),
    ]


def error_cases() -> list[Case]:
    """The sizes, operands and options OpenSSL refuses."""
    out = [
        Case(f"size {size}", ("genrsa", size), ERRORS)
        for size in ("0", "-5", "256", "511", "abc", "20000x")
    ]
    out += [
        Case(
            "above 16384 bits, too many primes",
            ("genrsa", "-primes", "99", "20000"),
            (SameExit(), SameStdout(), SameStderr(STEPS, STEPS)),
        ),
        Case("two operands", ("genrsa", "512", "1024"), ERRORS),
        Case("-primes 0", ("genrsa", "-primes", "0", "512"), ERRORS),
        Case("-primes x", ("genrsa", "-primes", "x", "512"), ERRORS),
        Case(
            "too many primes for the size",
            ("genrsa", "-primes", "3", "512"),
            ERRORS,
        ),
        Case(
            "-verbose, too many primes",
            ("genrsa", "-verbose", "-primes", "3", "512"),
            (SameExit(), SameStdout(), SameStderr(STEPS, STEPS)),
        ),
        Case("an unknown option", ("genrsa", "-bogus", "512"), ERRORS),
        Case(
            "-out after a refused size",
            ("genrsa", "-out", PEM, "256"),
            (*ERRORS, SameFile(PEM)),
        ),
    ]
    return out


def cases() -> list[Case]:
    """The keys, the messages, then the errors."""
    return key_cases() + message_cases() + error_cases()


SUITE = Suite("genrsa", cases)
