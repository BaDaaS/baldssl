#!/usr/bin/env python3
"""Records how OpenSSL encodes each key of `tests/fixtures/keys/keypairs.txt`
in the other formats baldssl reads (`tests/fixtures/keys/encodings.txt`):
SEC 1 with and without the public key, and SubjectPublicKeyInfo with an
uncompressed and a compressed point (`Format`). The keys are those
keypairs.txt holds, read from their PKCS#8, so the two files describe the
same keys; `baldssl-pkey`'s tests parse each encoding.

One line per key, an `Encodings`:

    <curve> <PKCS#8> <SEC 1> <SEC 1 without the public key>
    <SubjectPublicKeyInfo> <SubjectPublicKeyInfo, compressed point>

all hexadecimal DER, `-` where a format does not apply to the key's
algorithm (SEC 1 and the compressed point for Ed25519).

Usage: scripts/gen/key_encodings.py OPENSSL \\
           > tests/fixtures/keys/encodings.txt
"""

from __future__ import annotations

import enum
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
# The interop harness (scripts/interop), imported as `interop`: this script
# lives in scripts/gen, so Python does not find it from here.
sys.path.insert(0, str(ROOT / "scripts"))

from interop.keypairs import Algorithm, read  # noqa: E402 - needs the path above

# The exit codes for a wrong command line and for an encoding OpenSSL did
# not write.
USAGE = 2
FAILED = 1

# How the file writes a format that does not apply.
ABSENT = "-"


class Format(enum.Enum):
    """An encoding of a key that the file records, in the order of its
    columns."""

    # SEC 1's ECPrivateKey (RFC 5915), with the public key.
    SEC1 = "SEC 1"
    # SEC 1's ECPrivateKey without the optional public key.
    SEC1_NO_PUBLIC = "SEC 1 without the public key"
    # The SubjectPublicKeyInfo (RFC 5280), the point uncompressed.
    SPKI = "SubjectPublicKeyInfo"
    # The SubjectPublicKeyInfo, the point compressed (SEC 1 section 2.3.3).
    SPKI_COMPRESSED = "SubjectPublicKeyInfo, compressed point"

    def arguments(self) -> tuple[str, ...]:
        """The OpenSSL command that converts a PKCS#8 key to this format,
        before its input and output options."""
        match self:
            case Format.SEC1:
                return ("ec",)
            case Format.SEC1_NO_PUBLIC:
                return ("ec", "-no_public")
            case Format.SPKI:
                return ("pkey", "-pubout")
            case Format.SPKI_COMPRESSED:
                return ("ec", "-pubout", "-conv_form", "compressed")

    def applies_to(self, algorithm: Algorithm) -> bool:
        """Whether a key of `algorithm` has this encoding: SEC 1 is EC's
        own, and only an EC point has a compressed form; every key has a
        SubjectPublicKeyInfo."""
        match self:
            case Format.SEC1 | Format.SEC1_NO_PUBLIC:
                return not algorithm.is_eddsa()
            case Format.SPKI:
                return True
            case Format.SPKI_COMPRESSED:
                return algorithm.has_point_forms()


@dataclass(frozen=True)
class Encodings:
    """One line of the file: a key's PKCS#8, and its encoding in each
    format, `None` where the format does not apply."""

    algorithm: Algorithm
    pkcs8: bytes
    by_format: Mapping[Format, bytes | None]

    def to_line(self) -> str:
        """The line the file writes."""
        columns = [self.algorithm.label, self.pkcs8.hex()]
        for format_ in Format:
            encoding = self.by_format[format_]
            columns.append(ABSENT if encoding is None else encoding.hex())
        return " ".join(columns)

    @classmethod
    def from_line(cls, line: str) -> Encodings:
        """The encodings a line of the file writes.

        Raises `ValueError` for a line of another shape, or one that gives
        an encoding where its format does not apply, or none where it does.
        """
        fields = line.split(" ")
        if len(fields) != len(Format) + 2:
            raise ValueError(f"not {len(Format) + 2} columns: {line!r}")
        algorithm = Algorithm.of_label(fields[0])
        by_format: dict[Format, bytes | None] = {}
        for format_, column in zip(Format, fields[2:], strict=True):
            encoding = None if column == ABSENT else bytes.fromhex(column)
            if (encoding is not None) != format_.applies_to(algorithm):
                raise ValueError(
                    f"{format_.value} for {algorithm.label}: {column!r}"
                )
            by_format[format_] = encoding
        return cls(algorithm, bytes.fromhex(fields[1]), by_format)


class Converter:
    """OpenSSL at `binary`, converting keys in the directory `work`."""

    def __init__(self, binary: str, work: Path) -> None:
        self.binary = binary
        self.key = work / "key.der"
        self.out = work / "out.der"

    def arguments(self, format_: Format) -> list[str]:
        """The command that converts the key file to `format_`."""
        return [
            *format_.arguments(), "-inform", "DER", "-in", str(self.key),
            "-outform", "DER", "-out", str(self.out),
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

    def convert(self, format_: Format) -> bytes:
        """The key file in `format_`.

        Raises `RuntimeError` when OpenSSL does not convert it.
        """
        done = self.run(self.arguments(format_))
        if done.returncode != 0:
            raise RuntimeError(
                f"openssl gave no {format_.value}: {done.stderr.strip()}"
            )
        return self.out.read_bytes()

    def encodings(self, algorithm: Algorithm, pkcs8: bytes) -> Encodings:
        """Every encoding of the key `pkcs8`, of `algorithm`."""
        self.key.write_bytes(pkcs8)
        by_format = {
            format_: self.convert(format_)
            if format_.applies_to(algorithm)
            else None
            for format_ in Format
        }
        return Encodings(algorithm, pkcs8, by_format)


def header(version: str) -> list[str]:
    """The file's comment lines."""
    return [
        "# How OpenSSL encodes the keys of keypairs.txt, in hexadecimal DER.",
        "# Format: <curve> <PKCS#8> <SEC 1> <SEC 1 without the public key>",
        "# <SubjectPublicKeyInfo> <SubjectPublicKeyInfo, compressed point>;",
        "# '-' where the format does not apply (SEC 1 for Ed25519).",
        f"# Generated by scripts/gen/key_encodings.py with {version}.",
    ]


def main(argv: list[str]) -> int:
    """Writes the file on standard output; the exit code."""
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return USAGE
    with tempfile.TemporaryDirectory() as tmp:
        converter = Converter(argv[0], Path(tmp))
        lines = header(converter.version())
        try:
            for pair in read():
                encodings = converter.encodings(pair.algorithm, pair.pkcs8)
                lines.append(encodings.to_line())
        except RuntimeError as error:
            print(f"key_encodings: {error}", file=sys.stderr)
            return FAILED
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
