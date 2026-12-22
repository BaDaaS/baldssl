"""base64 and enc -base64: encoding and decoding, as OpenSSL does both.

1. Encoding: random data of lengths around a line (48 bytes), a block of
   the decoder (768 bytes) and `apps/enc.c`'s buffer (8192 bytes), in lines
   and with -A, from standard input and from -in, to standard output and to
   -out, as `base64`, `enc -a` and `enc -base64`.
2. Decoding: everything OpenSSL encodes, in both layouts; a corpus of
   malformed inputs (padding, invalid bytes, truncation, CRLF, blank lines,
   PEM armour, a last line without a newline); inputs whose result depends
   on where OpenSSL's blocks fall; and encodings changed at random, from a
   fixed seed. OpenSSL's decoding never fails: it exits 0 and writes what
   it decoded before an error, so the output is the comparison.
3. Options and errors: the last of -e and -d wins; enc without -a copies;
   an unknown option, an operand, and a missing input file.

Every case compares the exit status and standard output (the file for
-out); the error cases compare the report on standard error too, without
OpenSSL's error stack. A missing input file fails on both sides, with
baldssl's own status.
"""

from __future__ import annotations

import base64 as b64
import random
import re

from .cases import Case, Skip, Suite, skip_on
from .checks import (
    Compose,
    DropLines,
    Fails,
    FirstLines,
    SameExit,
    SameFile,
    SameStderr,
    SameStdout,
    Side,
    without_trailing_newlines,
)
from .lines import Line

# The seed of the random data and of the changed encodings, so that every
# run compares the same inputs.
SEED = 0xBA5E64
# Lengths of the data encoded: around a line of 48 bytes, a decoder block
# of 768 bytes (1024 characters) and a buffer of 8192 bytes.
LENGTHS = (0, 1, 2, 3, 47, 48, 49, 767, 768, 769, 8191, 8192, 8193, 100_000)
# How many changed encodings are decoded.
MUTATIONS = 120
# The characters a change inserts or substitutes: base64's, the whitespace
# and line ends OpenSSL skips, the `-` it stops at, and bytes it refuses.
MUTATION_ALPHABET = (
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    b" \t\r\n-*\x00\xff"
)
# Characters in a line of Python's `base64.encodebytes`, which some inputs
# use to give lines longer than OpenSSL's 64.
MIME_LINE = 76

# Malformed and unusual inputs, decoded in lines and with -A.
MALFORMED = (
    b"YWJj",
    b"YWJj\r\n",
    b"YW Jj\n",
    b"YW\tJj\n",
    b"\n\nYWJj\n\n",
    b"   YWJj\n",
    b"YWJj   \n",
    b"YWI\n",
    b"YWI=\n",
    b"YW=I\n",
    b"YWI==\n",
    b"YWI=YWJj\n",
    b"YWI=\nYWJj\n",
    b"YW*j\n",
    b"YWJj*\n",
    b"Y\n",
    b"YW\n",
    b"YWJ\n",
    b"YWJ=\n",
    b"=\n",
    b"==\n",
    b"\n",
    b"YW\x00Jj\n",
    b"YW\xffJj\n",
    b"YWJj\r",
    b"-----BEGIN X-----\nYWJj\n-----END X-----\n",
    b"YWJj\n-----END X-----\nYWJj\n",
    b"*\nYWJj\n",
    b"YWJj\nYW*j\n",
    b"QUJDREVG",
    b"QUJD" * 40,
    b"QUJD" * 40 + b"\n",
    b"*" * 1100 + b"\nYWJj\n",
)
# Tails after a long valid encoding, where what survives depends on the
# block the error falls in.
TAILS = (b"*\n", b"YW\n", b"YWJj", b"YQ==\nYWJj\n")
TRUNCATED_LENGTHS = (600, 700, 760, 3000, 8000, 50_000)

ERROR_STACK = re.compile(rb".*:error:")
REPORT_LINES = 2
REPORT = Compose(
    DropLines(ERROR_STACK),
    FirstLines(REPORT_LINES),
    without_trailing_newlines,
)
SAME = (SameExit(), SameStdout())
SAME_WITH_REPORT = (SameExit(), SameStdout(), SameStderr(REPORT, REPORT))
LAYOUTS = ((), ("-A",))
ONE_LINE_ON_30 = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0 decodes -A by whole blocks (EVP_DecodeBlock), so a "
    "line end or a space stops it; baldssl decodes as 3.5 and later",
)


class Corpus:
    """The random data and the changed encodings, from one generator."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)  # noqa: S311 - test inputs, not a secret

    def data(self, length: int) -> bytes:
        """`length` random bytes."""
        return self.rng.randbytes(length)

    def changed(self, encoded: bytes) -> bytes:
        """`encoded` with up to five bytes inserted, removed or replaced."""
        out = bytearray(encoded)
        for _ in range(self.rng.choice((0, 1, 2, 5))):
            at = self.rng.randrange(len(out) + 1)
            change = self.rng.random()
            if change < 0.4 or at == len(out):
                out.insert(at, self.rng.choice(MUTATION_ALPHABET))
            elif change < 0.7:
                del out[at]
            else:
                out[at] = self.rng.choice(MUTATION_ALPHABET)
        return bytes(out)


def openssl_lines(data: bytes) -> bytes:
    """`data` as `openssl base64` encodes it: 64 characters a line, each
    followed by a newline."""
    encoded = b64.b64encode(data)
    return b"".join(
        encoded[i : i + 64] + b"\n" for i in range(0, len(encoded), 64)
    )


def mime_lines(data: bytes) -> bytes:
    """`data` in lines of 76 characters, longer than OpenSSL writes."""
    encoded = b64.b64encode(data)
    return b"".join(
        encoded[i : i + MIME_LINE] + b"\n"
        for i in range(0, len(encoded), MIME_LINE)
    )


def _decode_cases(
    name: str, data: bytes, one_line_skips: tuple[Skip, ...] = (ONE_LINE_ON_30,)
) -> list[Case]:
    """`data` decoded in lines and with -A, from standard input; with -A,
    not where `one_line_skips` says."""
    return [
        Case(
            f"{name} -d {' '.join(layout)}".rstrip(),
            (
                "base64",
                "-d",
                *layout,
            ),
            SAME,
            stdin=data,
            skips=one_line_skips if layout else (),
        )
        for layout in LAYOUTS
    ]


def encoding_cases(corpus: Corpus) -> list[Case]:
    """Random data of every length of `LENGTHS`, encoded every way."""
    out = []
    for length in LENGTHS:
        data = corpus.data(length)
        for layout in LAYOUTS:
            flags = " ".join(layout)
            out += [
                Case(
                    f"{length} bytes {flags}".rstrip(),
                    (
                        "base64",
                        *layout,
                    ),
                    SAME,
                    stdin=data,
                ),
                Case(
                    f"{length} bytes -in {flags}".rstrip(),
                    (
                        "base64",
                        "-in",
                        "data.bin",
                        *layout,
                    ),
                    SAME,
                    files={"data.bin": data},
                ),
                Case(
                    f"{length} bytes -out {flags}".rstrip(),
                    (
                        "base64",
                        "-out",
                        "out.b64",
                        *layout,
                    ),
                    (SameExit(), SameFile("out.b64")),
                    stdin=data,
                ),
                Case(
                    f"{length} bytes enc -a {flags}".rstrip(),
                    (
                        "enc",
                        "-a",
                        *layout,
                    ),
                    SAME,
                    stdin=data,
                ),
                Case(
                    f"{length} bytes enc -base64 {flags}".rstrip(),
                    (
                        "enc",
                        "-base64",
                        *layout,
                    ),
                    SAME,
                    stdin=data,
                ),
            ]
    return out


def decoding_cases(corpus: Corpus) -> list[Case]:
    """What OpenSSL encodes, the malformed corpus, the truncations and the
    changed encodings, each decoded in both layouts."""
    out = []
    for length in LENGTHS:
        data = corpus.data(length)
        out += _decode_cases(f"{length} bytes encoded", openssl_lines(data))
        out += _decode_cases(
            f"{length} bytes on one line", b64.b64encode(data), ()
        )
    for index, data in enumerate(MALFORMED):
        out += _decode_cases(f"malformed {index}: {data[:24]!r}", data)
    for length in TRUNCATED_LENGTHS:
        encoded = mime_lines(corpus.data(length))
        for tail in TAILS:
            out += _decode_cases(
                f"{length} bytes then {tail!r}", encoded + tail
            )
    for index in range(MUTATIONS):
        length = corpus.rng.choice(LENGTHS[:-1])
        encoded = openssl_lines(corpus.data(length))
        out += _decode_cases(f"changed {index}", corpus.changed(encoded))
    return out


def option_cases() -> list[Case]:
    """The last of -e and -d, enc without -a, and the errors."""
    abc = b"abc, and more\n"
    return [
        Case("-d -e", ("base64", "-d", "-e"), SAME, stdin=abc),
        Case("-e -d", ("base64", "-e", "-d"), SAME, stdin=b"YWJj\n"),
        Case("-A -A", ("base64", "-A", "-A"), SAME, stdin=abc),
        Case("enc copies", ("enc",), SAME, stdin=abc),
        Case("enc -d copies", ("enc", "-d"), SAME, stdin=abc),
        Case("enc -A copies", ("enc", "-A"), SAME, stdin=abc),
        Case(
            "unknown option",
            ("base64", "-bogus"),
            SAME_WITH_REPORT,
            stdin=abc,
        ),
        Case("operand", ("base64", "extra"), SAME_WITH_REPORT, stdin=abc),
        Case(
            "missing input file",
            ("base64", "-in", "missing.bin"),
            (Fails(Side.OPENSSL), Fails(Side.BALDSSL), SameStdout()),
        ),
    ]


def cases() -> list[Case]:
    """Encoding, decoding, then the options and errors."""
    corpus = Corpus(SEED)
    return encoding_cases(corpus) + decoding_cases(corpus) + option_cases()


SUITE = Suite("enc", cases)
