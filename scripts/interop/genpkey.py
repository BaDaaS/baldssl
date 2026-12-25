"""genpkey: OpenSSL accepts every key baldssl generates, the key has the
structure of one OpenSSL generates, and its file the same mode.

Keys are random, so no two runs write the same bytes: a key is compared
through what OpenSSL sees of it, `asn1parse` with the hex dumps (its random
values) masked. An RSA key's INTEGERs are random in their values and in
their lengths (d, dP, dQ and qInv may be a byte shorter), so for RSA only
the depths, the types and their order are compared. The file mode is
OpenSSL's for a private key, readable by its owner only (`bio_open_owner`,
apps/lib/apps.c).

What a generation writes on standard error, by the release line's default
and -verbose and -quiet, is compared with each run of lines of progress
(one character per step, `progress_cb` in apps/lib/s_cb.c) replaced by
`PROGRESS_TOKEN`, when each line has the shape of OpenSSL's: the number of
each step is random, and so is the number of lines, as a key of more than
two primes may draw all of them again.
"""

from __future__ import annotations

import re

from .cases import Case, Suite, skip_on
from .checks import (
    Compose,
    Mask,
    Normalization,
    OpenSSLAccepts,
    OpenSSLPrintsStdoutBack,
    SameExit,
    SameMode,
    SameSeenByOpenSSL,
    SameStderr,
    mask_hex_dumps,
)
from .lines import Line
from .wasi import NO_FILE_MODES

# The key types generated: the algorithm, and its option where it has one.
# A case is named by the option, or by the algorithm without one.
KEYS = (
    ("EC", "ec_paramgen_curve:P-256"),
    ("EC", "ec_paramgen_curve:P-384"),
    ("EC", "ec_paramgen_curve:P-521"),
    ("EC", "ec_paramgen_curve:secp256k1"),
    ("ED25519", None),
    ("RSA", None),
    ("RSA", "rsa_keygen_bits:3072"),
    ("RSA", "rsa_keygen_bits:1024"),
    ("RSA", "rsa_keygen_pubexp:3"),
    ("ED448", None),
    ("X25519", None),
    ("X448", None),
    ("RSA", "rsa_keygen_primes:3"),
)
PEM = "key.pem"
DER = "key.der"
# The options that choose whether a generation is reported, in the orders
# that tell whether the last one wins.
VERBOSITY = (
    (),
    ("-verbose",),
    ("-quiet",),
    ("-quiet", "-verbose"),
    ("-verbose", "-quiet"),
)
VERBOSE_NOT_ON_30 = skip_on(
    Line.V3_0, reason="OpenSSL 3.0's genpkey has -quiet but no -verbose"
)

# A run of lines of progress, each the searches of a prime: a candidate
# (`.`) with the rounds it passed (`+`), separated by an auxiliary prime
# found or a prime drawn again (`*`), up to the end of the prime (the
# newline).
PROGRESS_LINES = re.compile(rb"^(?:(?:\.\+*)+(?:\*(?:\.\+*)+)*\n)+", re.M)
PROGRESS_TOKEN = b"<progress>\n"
PROGRESS = Mask(PROGRESS_LINES, PROGRESS_TOKEN)
"""Each run of lines of progress replaced by `PROGRESS_TOKEN`, which holds
no step, so that the replacement is idempotent."""


# An `asn1parse` line's offset, header length and length, before its depth
# (`   4:d=1  hl=2 l=   1 prim:`), which vary with an RSA key's INTEGERs.
ASN1_POSITION = re.compile(
    rb"^ *[0-9]+:d=([0-9]+) +hl= *[0-9]+ l= *[0-9]+", re.M
)
# An INTEGER's value, as `asn1parse` prints it: `INTEGER   :0123...`.
ASN1_INTEGER = re.compile(rb"(INTEGER +):[0-9A-F]+ *$", re.M)

RSA_STRUCTURE = Compose(
    mask_hex_dumps,
    Mask(ASN1_POSITION, rb"d=\1"),
    Mask(ASN1_INTEGER, rb"\1"),
)
"""An RSA key's `asn1parse` listing reduced to its depths, types and order:
neither replacement leaves a match, so it is idempotent."""


def _structure(algorithm: str) -> Normalization:
    """What of a key's `asn1parse` listing is compared."""
    return RSA_STRUCTURE if algorithm == "RSA" else mask_hex_dumps


def _args(algorithm: str, option: str | None) -> tuple[str, ...]:
    args: tuple[str, ...] = ("genpkey", "-algorithm", algorithm)
    return args if option is None else (*args, "-pkeyopt", option)


def cases() -> list[Case]:
    """For each key type: the key in PEM, in DER, with `-text`, and what
    each choice of verbosity writes on standard error."""
    out = []
    for algorithm, option in KEYS:
        name = option or algorithm
        args = _args(algorithm, option)
        out.append(
            Case(
                name,
                (*args, "-out", PEM),
                (
                    SameExit(),
                    OpenSSLAccepts(["pkey", "-in", PEM, "-noout", "-check"]),
                    SameSeenByOpenSSL(
                        ["asn1parse", "-in", PEM, "-i"], _structure(algorithm)
                    ),
                ),
            )
        )
        # The key's file is readable by its owner only, where files have
        # modes.
        out.append(
            Case(
                f"{name}: key file mode",
                (*args, "-out", PEM),
                (SameExit(), SameMode(PEM)),
                skips=(NO_FILE_MODES,),
            )
        )
        # In DER the key has the structure of OpenSSL's: the traditional
        # form or PKCS#8, by release line.
        out.append(
            Case(
                f"{name} -outform DER",
                (*args, "-outform", "DER", "-out", DER),
                (
                    SameExit(),
                    SameSeenByOpenSSL(
                        ["asn1parse", "-inform", "DER", "-in", DER, "-i"],
                        _structure(algorithm),
                    ),
                ),
            )
        )
        # -text follows the key with its text: what `openssl pkey -text`
        # prints of the key written.
        out.append(
            Case(
                f"{name} -text",
                (*args, "-text"),
                (SameExit(), OpenSSLPrintsStdoutBack(["pkey", "-text"])),
            )
        )
        for verbosity in VERBOSITY:
            out.append(
                Case(
                    " ".join((name, *verbosity)) + ": standard error",
                    (*args, *verbosity, "-out", PEM),
                    (SameExit(), SameStderr(PROGRESS, PROGRESS)),
                    skips=(
                        (VERBOSE_NOT_ON_30,) if "-verbose" in verbosity else ()
                    ),
                )
            )
    return out


SUITE = Suite("genpkey", cases)
