"""genpkey: OpenSSL accepts every key baldssl generates, the key has the
structure of one OpenSSL generates, and its file the same mode.

Keys are random, so no two runs write the same bytes: a key is compared
through what OpenSSL sees of it, `asn1parse` with the hex dumps (its random
values) masked. The file mode is OpenSSL's for a private key, readable by
its owner only (`bio_open_owner`, apps/lib/apps.c).
"""

from __future__ import annotations

from .cases import Case, Suite
from .checks import (
    OpenSSLAccepts,
    OpenSSLPrintsStdoutBack,
    SameExit,
    SameMode,
    SameSeenByOpenSSL,
    mask_hex_dumps,
)
from .wasi import NO_FILE_MODES

# The key types generated: the algorithm, and its option where it has one.
# A case is named by the option, or by the algorithm without one.
KEYS = (
    ("EC", "ec_paramgen_curve:P-256"),
    ("EC", "ec_paramgen_curve:P-384"),
    ("EC", "ec_paramgen_curve:P-521"),
    ("EC", "ec_paramgen_curve:secp256k1"),
    ("ED25519", None),
    ("ED448", None),
    ("X25519", None),
    ("X448", None),
)
PEM = "key.pem"
DER = "key.der"


def _args(algorithm: str, option: str | None) -> tuple[str, ...]:
    args: tuple[str, ...] = ("genpkey", "-algorithm", algorithm)
    return args if option is None else (*args, "-pkeyopt", option)


def cases() -> list[Case]:
    """For each key type: the key in PEM, in DER, and with `-text`."""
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
                        ["asn1parse", "-in", PEM, "-i"], mask_hex_dumps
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
                        mask_hex_dumps,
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
    return out


SUITE = Suite("genpkey", cases)
