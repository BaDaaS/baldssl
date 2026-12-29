#!/usr/bin/env python3
"""Records ECDSA signatures made by OpenSSL, for baldssl to verify
(`tests/fixtures/ecdsa/openssl-signatures.txt`).

Every key of `tests/fixtures/keys/keypairs.txt` on a curve of `CURVES`
signs each message of `MESSAGES` with each hash of `Hash`
(`openssl dgst -sign`, random nonces). One line per signature, a
`Signature`:

    <curve> <hash> <message hex, - if empty> <public key hex> <signature hex>

the public key an uncompressed SEC 1 point, the signature the DER
ECDSA-Sig-Value, all hexadecimal. `baldssl-crypto`'s ECDSA tests verify
each.

Usage: scripts/gen/ecdsa_signatures.py OPENSSL \\
           > tests/fixtures/ecdsa/openssl-signatures.txt
"""

from __future__ import annotations

import enum
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent.parent
# The interop harness (scripts/interop), imported as `interop`: this script
# lives in scripts/gen, so Python does not find it from here.
sys.path.insert(0, str(ROOT / "scripts"))

from interop.keypairs import (  # noqa: E402 - needs the path above
    Algorithm,
    KeyPair,
    read,
)

# The exit codes for a wrong command line and for a signature OpenSSL did
# not make.
USAGE = 2
FAILED = 1

# How the file writes the empty message.
EMPTY = "-"
# The columns of a line: curve, hash, message, public key, signature.
COLUMNS = 5

# The curves whose keys sign: the NIST curves, whose signatures
# `baldssl-crypto`'s `openssl` test verifies (and counts). secp256k1 is
# left out: the fixture was recorded without it, and signing with it would
# change the fixture, a fixtures release and a test of its own.
CURVES = (Algorithm.P256, Algorithm.P384, Algorithm.P521)


class Hash(enum.Enum):
    """A hash the keys sign with, its value the name the file writes."""

    SHA224 = "SHA-224"
    SHA256 = "SHA-256"
    SHA384 = "SHA-384"
    SHA512 = "SHA-512"

    @property
    def option(self) -> str:
        """The `dgst` option that selects the hash."""
        return "-" + self.value.replace("-", "").lower()

    @classmethod
    def of_label(cls, label: str) -> Hash:
        """The hash the file names `label`.

        Raises `ValueError` for a name of no hash.
        """
        return cls(label)


class Messages(NamedTuple):
    """The messages every key signs."""

    # The empty message: hashing nothing is its own case.
    empty: bytes
    # A short message, within one block of every hash.
    short: bytes
    # A message longer than every hash's block (128 bytes for SHA-384 and
    # SHA-512), so that hashing it takes more than one block.
    long: bytes


MESSAGES = Messages(empty=b"", short=b"sample", long=b"a" * 300)


@dataclass(frozen=True)
class Signature:
    """One line of the file: a key's signature of a message with a hash."""

    curve: Algorithm
    hash: Hash
    message: bytes
    # The signing key's public key, an uncompressed SEC 1 point.
    public: bytes
    # The DER ECDSA-Sig-Value.
    der: bytes

    def to_line(self) -> str:
        """The line the file writes."""
        message = self.message.hex() or EMPTY
        return (
            f"{self.curve.label} {self.hash.value} {message} "
            f"{self.public.hex()} {self.der.hex()}"
        )

    @classmethod
    def from_line(cls, line: str) -> Signature:
        """The signature a line of the file writes.

        Raises `ValueError` for a line of another shape.
        """
        fields = line.split(" ")
        if len(fields) != COLUMNS:
            raise ValueError(f"not {COLUMNS} columns: {line!r}")
        curve, hash_name, message, public, der = fields
        return cls(
            Algorithm.of_label(curve),
            Hash.of_label(hash_name),
            b"" if message == EMPTY else bytes.fromhex(message),
            bytes.fromhex(public),
            bytes.fromhex(der),
        )


class Signer:
    """OpenSSL at `binary`, signing in the directory `work`."""

    def __init__(self, binary: str, work: Path) -> None:
        self.binary = binary
        self.work = work
        self.key = work / "key.der"
        self.message = work / "message"
        self.out = work / "signature"

    def arguments(self, hash_: Hash) -> list[str]:
        """The `dgst` command that signs the message file with the key file
        and `hash_`."""
        return [
            "dgst", hash_.option, "-sign", str(self.key), "-keyform", "DER",
            "-out", str(self.out), str(self.message),
        ]  # fmt: skip

    def run(self, arguments: list[str]) -> subprocess.CompletedProcess[str]:
        """OpenSSL run with `arguments`."""
        # The binary is the one named on the command line.
        return subprocess.run(  # noqa: S603
            [self.binary, *arguments],
            capture_output=True,
            text=True,
            check=False,
        )

    def version(self) -> str:
        """What `openssl version` prints."""
        return self.run(["version"]).stdout.strip()

    def sign(self, pair: KeyPair, hash_: Hash, message: bytes) -> Signature:
        """The signature of `message` by `pair` with `hash_`.

        Raises `RuntimeError` when OpenSSL does not sign.
        """
        self.key.write_bytes(pair.pkcs8)
        self.message.write_bytes(message)
        done = self.run(self.arguments(hash_))
        if done.returncode != 0:
            raise RuntimeError(f"openssl did not sign: {done.stderr.strip()}")
        der = self.out.read_bytes()
        return Signature(pair.algorithm, hash_, message, pair.public, der)


def header(version: str) -> list[str]:
    """The file's comment lines."""
    return [
        f"# ECDSA signatures made by {version}, for verification.",
        "# Format: <curve> <hash> <message hex, - if empty> <public key hex>",
        "# <signature hex>.",
        "# Generated by scripts/gen/ecdsa_signatures.py.",
    ]


def main(argv: list[str]) -> int:
    """Writes the file on standard output; the exit code."""
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return USAGE
    with tempfile.TemporaryDirectory() as tmp:
        signer = Signer(argv[0], Path(tmp))
        lines = header(signer.version())
        try:
            for pair in read():
                if pair.algorithm not in CURVES:
                    continue
                for hash_ in Hash:
                    for message in MESSAGES:
                        signature = signer.sign(pair, hash_, message)
                        lines.append(signature.to_line())
        except RuntimeError as error:
            print(f"ecdsa_signatures: {error}", file=sys.stderr)
            return FAILED
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
