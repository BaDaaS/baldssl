"""The key pairs of `tests/fixtures/keys/keypairs.txt`, and their generator.

The file records keys OpenSSL generated, as test vectors: for P-256, P-384,
P-521 and secp256k1, private scalars d and their public points Q = d G; for
Ed25519, seeds and their public keys; and each key's PKCS#8 encoding. The
tests of baldssl-math, baldssl-crypto and baldssl-pkey recompute them, and
the interop suites and the generators of `scripts/gen` read them.

One line is one [`KeyPair`]:

    <algorithm> <private hex> <public hex> <PKCS#8 hex>

the private key a big-endian scalar, or an Ed25519 seed (RFC 8032 section
5.1.5, <https://www.rfc-editor.org/rfc/rfc8032#section-5.1.5>); the public
key an uncompressed point, `04 || x || y`, big-endian (SEC 1 section 2.3.3,
<https://www.secg.org/sec1-v2.pdf>), or RFC 8032's 32-byte encoding; the
last column the private key as OpenSSL writes it, a DER `PrivateKeyInfo`
(RFC 5208 section 5, <https://www.rfc-editor.org/rfc/rfc5208#section-5>).
Lines starting with `#` are comments.

Usage:
    python3 -m scripts.interop.keypairs OPENSSL \
        > tests/fixtures/keys/keypairs.txt
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from .certificates import Eddsa, Weierstrass

ROOT = Path(__file__).resolve().parent.parent.parent
KEYPAIRS = ROOT / "tests" / "fixtures" / "keys" / "keypairs.txt"
# What starts a comment line.
COMMENT = "#"
# The columns of a line: the algorithm, the private key, the public key and
# the PKCS#8 DER.
COLUMNS = 4
# How many keys the generator makes of each algorithm.
KEYS_PER_ALGORITHM = 4
# The labels of `pkey -text` before the private and the public key.
PRIVATE_LABEL = "priv"
PUBLIC_LABEL = "pub"
# The exit codes for a wrong command line and for a key OpenSSL did not
# make.
USAGE = 2
FAILED = 1


class Algorithm(Enum):
    """A key type of the file, its value the curve or the parameter set of
    the certificates' keys."""

    P256 = Weierstrass.P256
    P384 = Weierstrass.P384
    P521 = Weierstrass.P521
    SECP256K1 = Weierstrass.SECP256K1
    ED25519 = Eddsa.ED25519

    @property
    def label(self) -> str:
        """The name the file writes: OpenSSL's name of the curve, or of the
        EdDSA parameter set in upper case, as `genpkey -algorithm` takes
        it."""
        match self.value:
            case Weierstrass():
                return self.openssl_name
            case Eddsa():
                return self.openssl_name.upper()
        raise AssertionError(self.value)

    @property
    def openssl_name(self) -> str:
        """OpenSSL's name of the curve or of the parameter set, which names
        the generator's key files."""
        match self.value:
            case Weierstrass() as curve:
                return curve.value
            case Eddsa() as eddsa:
                return eddsa.value
        raise AssertionError(self.value)

    @classmethod
    def of_label(cls, label: str) -> Algorithm:
        """The algorithm the file names `label`.

        Raises `ValueError` for a name of no algorithm."""
        for algorithm in cls:
            if algorithm.label == label:
                return algorithm
        raise ValueError(f"no key algorithm is named {label!r}")

    def is_eddsa(self) -> bool:
        """Whether the key is an EdDSA key, which signs a message whole,
        with no digest."""
        return isinstance(self.value, Eddsa)

    def has_point_forms(self) -> bool:
        """Whether the key's public point has a compressed form beside the
        uncompressed one (SEC 1, section 2.3.3): an EC key; an EdDSA key has
        one encoding."""
        match self.value:
            case Weierstrass():
                return True
            case Eddsa():
                return False
        raise AssertionError(self.value)

    def genpkey(self) -> tuple[str, ...]:
        """The `genpkey` arguments that make a key of this algorithm."""
        match self.value:
            case Weierstrass() as curve:
                paramgen = f"ec_paramgen_curve:{curve.value}"
                return ("-algorithm", "EC", "-pkeyopt", paramgen)
            case Eddsa():
                return ("-algorithm", self.label)
        raise AssertionError(self.value)


@dataclass(frozen=True)
class KeyPair:
    """A key of the file: its algorithm, its private and public keys, and
    its PKCS#8 DER."""

    algorithm: Algorithm
    private: bytes
    public: bytes
    pkcs8: bytes

    def to_line(self) -> str:
        """The key as a line of the file, without the newline."""
        return " ".join(
            (
                self.algorithm.label,
                self.private.hex(),
                self.public.hex(),
                self.pkcs8.hex(),
            )
        )

    @classmethod
    def from_line(cls, line: str) -> KeyPair:
        """The key a line of the file holds: the inverse of `to_line`.

        Raises `ValueError` for a line of another number of columns, an
        unknown algorithm or a column that is not hexadecimal."""
        columns = line.split()
        if len(columns) != COLUMNS:
            raise ValueError(f"{len(columns)} columns, not {COLUMNS}: {line!r}")
        algorithm, private, public, pkcs8 = columns
        return cls(
            Algorithm.of_label(algorithm),
            bytes.fromhex(private),
            bytes.fromhex(public),
            bytes.fromhex(pkcs8),
        )


def parse(lines: Iterable[str]) -> list[KeyPair]:
    """The keys of the file's `lines`, in order, the comments and the blank
    lines left out."""
    return [
        KeyPair.from_line(line)
        for line in lines
        if line.strip() and not line.startswith(COMMENT)
    ]


def read(path: Path = KEYPAIRS) -> list[KeyPair]:
    """The keys of the file at `path`, in order."""
    return parse(path.read_text().splitlines())


# --- The generator ----------------------------------------------------


@dataclass(frozen=True)
class PkeyText:
    """What `pkey -noout -text` writes for a private key."""

    text: str

    def block(self, label: str) -> bytes:
        """The bytes of the hexadecimal block after the line `<label>:`:
        the indented lines of colon-separated hexadecimal octets that
        follow it.

        Raises `ValueError` if there is no such line, or no octet after
        it."""
        lines = iter(self.text.splitlines())
        for line in lines:
            if line.split() == [f"{label}:"]:
                break
        else:
            raise ValueError(f"no {label}: in pkey -text")
        octets = bytearray()
        for line in lines:
            if not line.startswith(" ") or not is_hex_octets(line):
                break
            octets += bytes.fromhex(line.replace(":", "").strip())
        if not octets:
            raise ValueError(f"no octets after {label}: in pkey -text")
        return bytes(octets)


def is_hex_octets(line: str) -> bool:
    """Whether `line` holds only hexadecimal digits, colons and spaces,
    with at least one digit."""
    stripped = line.replace(":", "").strip()
    return bool(stripped) and all(c in "0123456789abcdef" for c in stripped)


@dataclass(frozen=True)
class Failure:
    """A command that failed, and what OpenSSL wrote on standard error."""

    args: tuple[str, ...]
    stderr: str

    def report(self) -> str:
        """The failure as the generator reports it."""
        return f"error running openssl {' '.join(self.args)}:\n{self.stderr}"


class CommandError(Exception):
    """An OpenSSL command exited with a failure."""

    def __init__(self, failure: Failure) -> None:
        super().__init__(failure.report())
        self.failure = failure


class Generator:
    """Makes key pairs with the OpenSSL `openssl`, in the directory
    `work`."""

    def __init__(self, openssl: str, work: Path) -> None:
        self.openssl = openssl
        self.work = work

    def run(self, *args: str) -> bytes:
        """Runs OpenSSL with `args`; its standard output.

        Raises `CommandError` if it fails."""
        done = subprocess.run(  # noqa: S603 - the OpenSSL named to test
            [self.openssl, *args], capture_output=True, check=False
        )
        if done.returncode != 0:
            stderr = done.stderr.decode(errors="replace")
            raise CommandError(Failure(args, stderr))
        return done.stdout

    def version(self) -> str:
        """What `openssl version` writes, without the newline."""
        return self.run("version").decode().strip()

    def make(self, algorithm: Algorithm, n: int) -> KeyPair:
        """The `n`th key of `algorithm`: generated in PEM (PKCS#8), its
        values read from `pkey -text`, its DER from `asn1parse`, which
        keeps the PKCS#8 form where `pkey -outform DER` writes an EC key in
        SEC 1."""
        key = str(self.work / f"{algorithm.openssl_name}-{n}.pem")
        der = self.work / "key.der"
        self.run("genpkey", *algorithm.genpkey(), "-out", key)
        text = PkeyText(
            self.run("pkey", "-in", key, "-noout", "-text").decode()
        )
        self.run("asn1parse", "-in", key, "-noout", "-out", str(der))
        return KeyPair(
            algorithm,
            text.block(PRIVATE_LABEL),
            text.block(PUBLIC_LABEL),
            der.read_bytes(),
        )

    def make_all(self) -> list[KeyPair]:
        """`KEYS_PER_ALGORITHM` keys of every algorithm, in the order of
        `Algorithm`."""
        return [
            self.make(algorithm, n)
            for algorithm in Algorithm
            for n in range(1, KEYS_PER_ALGORITHM + 1)
        ]


def header(version: str) -> list[str]:
    """The comment lines at the top of the file, for the OpenSSL that
    wrote it."""
    return [
        "# Test vectors only: private keys generated for these tests and",
        "# published here. Format: <curve> <private hex> <public hex> "
        "<PKCS#8 hex>:",
        "# the public key as an uncompressed point, or RFC 8032's encoding for",
        "# ED25519; the last column is the private key as OpenSSL writes it "
        "(DER).",
        f"# Generated by scripts/interop/keypairs.py with {version}.",
    ]


def main(argv: list[str]) -> int:
    """`OPENSSL`: writes the file on standard output."""
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return USAGE
    (openssl,) = argv
    with tempfile.TemporaryDirectory(prefix="baldssl-ec.") as work:
        generator = Generator(openssl, Path(work))
        try:
            lines = header(generator.version()) + [
                k.to_line() for k in generator.make_all()
            ]
        except CommandError as e:
            sys.stderr.write(e.failure.report())
            return FAILED
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
