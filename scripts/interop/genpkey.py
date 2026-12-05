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
    mask_hex_dumps,
    openssl_accepts,
    openssl_prints_stdout_back,
    same_exit,
    same_mode,
    same_seen_by_openssl,
)

# The key types generated: the algorithm, and its option where it has one.
# A case is named by the option, or by the algorithm without one.
KEYS = (
    ("EC", "ec_paramgen_curve:P-256"),
    ("EC", "ec_paramgen_curve:P-384"),
    ("EC", "ec_paramgen_curve:P-521"),
    ("ED25519", None),
)
PEM = "key.pem"
DER = "key.der"


def _args(algorithm: str, option: str | None) -> tuple[str, ...]:
    args: tuple[str, ...] = ("genpkey", "-algorithm", algorithm)
    return args if option is None else (*args, "-pkeyopt", option)


def cases() -> list[Case]:
    """For each key type: the key in PEM, in DER, and with `-text`, in the
    order of `scripts/interop.sh`."""
    out = []
    for algorithm, option in KEYS:
        name = option or algorithm
        args = _args(algorithm, option)
        out.append(
            Case(
                name,
                (*args, "-out", PEM),
                (
                    same_exit(),
                    same_mode(PEM),
                    openssl_accepts(["pkey", "-in", PEM, "-noout", "-check"]),
                    same_seen_by_openssl(
                        ["asn1parse", "-in", PEM, "-i"], mask_hex_dumps
                    ),
                ),
            )
        )
        # In DER the key has the structure of OpenSSL's: the traditional
        # form or PKCS#8, by release line.
        out.append(
            Case(
                f"{name} -outform DER",
                (*args, "-outform", "DER", "-out", DER),
                (
                    same_exit(),
                    same_seen_by_openssl(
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
                (same_exit(), openssl_prints_stdout_back(["pkey", "-text"])),
            )
        )
    return out


SUITE = Suite("genpkey", cases)
