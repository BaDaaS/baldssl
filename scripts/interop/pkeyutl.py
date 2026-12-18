"""pkeyutl -derive: the same exit code, output, standard error (without
OpenSSL's error stack) and output file as OpenSSL, on the keys of RFC 7748's
Diffie-Hellman examples (section 6.1 for X25519, 6.2 for X448), and for
every failure OpenSSL reports: a key that does not agree, a peer key of
another type or of small order, files that do not load, and the checks of
the options.

The keys are written as OpenSSL writes them (RFC 8410): a private key in
PKCS#8 (`OneAsymmetricKey`, version 0, the secret in a `CurvePrivateKey`
OCTET STRING), a public key in a SubjectPublicKeyInfo; in DER, and in PEM.
"""

from __future__ import annotations

import base64
import textwrap

from .cases import Case, Input, Suite
from .checks import (
    Check,
    SameExit,
    SameFile,
    SameMode,
    SameStderr,
    SameStdout,
    without_error_stack,
)
from .wasi import NO_FILE_MODES

# RFC 8410's encodings, by algorithm, before the key's bytes: section 7's
# PKCS#8 (SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { OCTET
# STRING secret } }) and section 4's SubjectPublicKeyInfo (SEQUENCE {
# SEQUENCE { OID }, BIT STRING with no unused bits }), with the OIDs of
# section 3: id-X25519 1.3.101.110, id-X448 1.3.101.111, id-Ed25519
# 1.3.101.112.
PKCS8_PREFIX = {
    "X25519": "302e020100300506032b656e04220420",
    "X448": "3046020100300506032b656f043a0438",
    "ED25519": "302e020100300506032b657004220420",
}
SPKI_PREFIX = {
    "X25519": "302a300506032b656e032100",
    "X448": "3042300506032b656f033900",
    "ED25519": "302a300506032b6570032100",
}

# RFC 7748 section 6.1: Alice's and Bob's private keys and public keys.
X25519_KEYS = {
    "alice": (
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    ),
    "bob": (
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    ),
}
# RFC 7748 section 6.2, the same for X448.
X448_KEYS = {
    "alice": (
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d"
        "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
        "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c"
        "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
    ),
    "bob": (
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d"
        "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
        "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430"
        "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
    ),
}
# RFC 8032 section 7.1, TEST 1: an Ed25519 secret key and its public key.
ED25519_KEY = (
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
)
# The u-coordinate 0, of small order: its shared secret with every key is
# all zeros (RFC 7748 section 6.1).
ZERO_X25519 = "00" * 32

# A PEM body's line length (RFC 7468 section 2).
PEM_LINE = 64


def pem(label: str, der: bytes) -> bytes:
    """`der` in PEM, under `label`."""
    body = textwrap.fill(base64.b64encode(der).decode(), PEM_LINE)
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n".encode()


def private_der(algorithm: str, secret: str) -> bytes:
    """The PKCS#8 of `secret`."""
    return bytes.fromhex(PKCS8_PREFIX[algorithm] + secret)


def public_der(algorithm: str, public: str) -> bytes:
    """The SubjectPublicKeyInfo of `public`."""
    return bytes.fromhex(SPKI_PREFIX[algorithm] + public)


def files() -> dict[str, Input]:
    """Every key, by file name: `<curve>-<who>.pem` and `.der` (private),
    `.pub` and `.pub.der` (public); the Ed25519 key's; the small-order
    peer's; and a file that holds no key."""
    out: dict[str, Input] = {}
    for algorithm, keys in (("X25519", X25519_KEYS), ("X448", X448_KEYS)):
        for who, (secret, public) in keys.items():
            name = f"{algorithm.lower()}-{who}"
            private = private_der(algorithm, secret)
            spki = public_der(algorithm, public)
            out[f"{name}.der"] = private
            out[f"{name}.pem"] = pem("PRIVATE KEY", private)
            out[f"{name}.pub.der"] = spki
            out[f"{name}.pub"] = pem("PUBLIC KEY", spki)
    out["ed25519.pem"] = pem(
        "PRIVATE KEY", private_der("ED25519", ED25519_KEY[0])
    )
    out["ed25519.pub"] = pem(
        "PUBLIC KEY", public_der("ED25519", ED25519_KEY[1])
    )
    out["zero.pub.der"] = public_der("X25519", ZERO_X25519)
    out["garbage.pem"] = b"no key here\n"
    return out


# The file the shared secret is written to, where a case names one.
SHARED_FILE = "secret.bin"
SAME = (SameExit(), SameStdout(), SameStderr(openssl=without_error_stack))
"""The checks of every case."""


def checks(args: tuple[str, ...]) -> tuple[Check, ...]:
    """What a case with `args` checks: the same exit code, output and
    standard error, and the same file where it names one."""
    return (*SAME, SameFile(SHARED_FILE)) if SHARED_FILE in args else SAME


# The cases: a name, and the arguments after `pkeyutl`.
CASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    *(
        (
            f"{c} derive",
            ("-derive", "-inkey", f"{c}-alice.pem", "-peerkey", f"{c}-bob.pub"),
        )
        for c in ("x25519", "x448")
    ),
    *(
        (
            f"{c} derive, the other way, in DER",
            (
                "-derive",
                "-inkey",
                f"{c}-bob.der",
                "-keyform",
                "DER",
                "-peerkey",
                f"{c}-alice.pub.der",
                "-peerform",
                "DER",
            ),
        )
        for c in ("x25519", "x448")
    ),
    *(
        (
            f"{c} -hexdump -out",
            (
                "-derive",
                "-inkey",
                f"{c}-alice.pem",
                "-peerkey",
                f"{c}-bob.pub",
                "-hexdump",
                "-out",
                SHARED_FILE,
            ),
        )
        for c in ("x25519", "x448")
    ),
    (
        "-out",
        (
            "-derive",
            "-inkey",
            "x25519-alice.pem",
            "-peerkey",
            "x25519-bob.pub",
            "-out",
            SHARED_FILE,
        ),
    ),
    (
        "peer key in a private key's file",
        ("-derive", "-inkey", "x25519-alice.pem", "-peerkey", "x25519-bob.pem"),
    ),
    (
        "peer key of another type",
        ("-derive", "-inkey", "x25519-alice.pem", "-peerkey", "x448-bob.pub"),
    ),
    (
        "Ed25519 peer key",
        ("-derive", "-inkey", "x25519-alice.pem", "-peerkey", "ed25519.pub"),
    ),
    (
        "peer key of small order",
        (
            "-derive",
            "-inkey",
            "x25519-alice.pem",
            "-peerkey",
            "zero.pub.der",
            "-out",
            SHARED_FILE,
        ),
    ),
    (
        "Ed25519 key",
        ("-derive", "-inkey", "ed25519.pem", "-peerkey", "missing.pub"),
    ),
    (
        "-pubin",
        ("-derive", "-inkey", "x25519-bob.pub", "-pubin", "-peerkey", "x"),
    ),
    (
        "-certin",
        ("-derive", "-inkey", "missing.crt", "-certin", "-peerkey", "x"),
    ),
    (
        "missing key",
        ("-derive", "-inkey", "missing.pem", "-peerkey", "x25519-bob.pub"),
    ),
    (
        "no key in the key's file",
        ("-derive", "-inkey", "garbage.pem", "-peerkey", "x25519-bob.pub"),
    ),
    (
        "PEM key read as DER",
        (
            "-derive",
            "-inkey",
            "x25519-alice.pem",
            "-keyform",
            "DER",
            "-peerkey",
            "x25519-bob.pub",
        ),
    ),
    (
        "missing peer key",
        ("-derive", "-inkey", "x25519-alice.pem", "-peerkey", "missing.pub"),
    ),
    (
        "no key in the peer's file",
        ("-derive", "-inkey", "x25519-alice.pem", "-peerkey", "garbage.pem"),
    ),
    (
        "-derive without -peerkey",
        ("-derive", "-inkey", "x25519-alice.pem"),
    ),
    (
        "-peerkey without -derive",
        ("-inkey", "x25519-alice.pem", "-peerkey", "x25519-bob.pub"),
    ),
    ("no -inkey", ("-derive", "-peerkey", "x25519-bob.pub")),
    (
        "-in, which -derive does not read",
        (
            "-derive",
            "-inkey",
            "x25519-alice.pem",
            "-peerkey",
            "x25519-bob.pub",
            "-in",
            "missing.txt",
        ),
    ),
)


def cases() -> list[Case]:
    """Each case of `CASES`, and the mode of the secret's file."""
    keys = files()
    out = [
        Case(name, ("pkeyutl", *args), checks(args), files=keys)
        for name, args in CASES
    ]
    # The secret's file has the default mode, as `bio_open_default`
    # creates it, where files have modes.
    out.append(
        Case(
            "-out file mode",
            (
                "pkeyutl",
                "-derive",
                "-inkey",
                "x25519-alice.pem",
                "-peerkey",
                "x25519-bob.pub",
                "-out",
                SHARED_FILE,
            ),
            (SameExit(), SameMode(SHARED_FILE)),
            files=keys,
            skips=(NO_FILE_MODES,),
        )
    )
    return out


SUITE = Suite("pkeyutl", cases)
