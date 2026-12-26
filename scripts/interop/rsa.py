"""rsa: the same output as OpenSSL, byte for byte, for keys the OpenSSL
under test generates in the setup.

1. RSA keys (512, 1024 and 2048 bits): the private key read in PEM and DER
   and written in PKCS#8, PKCS#1 (`-traditional`), as its
   SubjectPublicKeyInfo (`-pubout`) or its RSAPublicKey
   (`-RSAPublicKey_out`), with `-text`, `-modulus` and `-check`; the public
   key read with `-pubin` and `-RSAPublicKey_in`, in either form and
   format.
2. An RSA-PSS public key, whose RSAPublicKey OpenSSL labels with its type.
3. Keys that are not RSA (P-256, Ed25519): "Not an RSA key".
4. Files: who may read what `-out` names, a public key input included.
5. Errors: a file that does not open, one that does not decode, on
   standard input too, a private key given to `-pubin` (3.0 reads a public
   key only), `-check` with a public key, an operand, and options that are
   not ones.

Standard output, the files, the exit code and standard error are compared,
standard error without OpenSSL's error stack, which baldssl does not write.
"""

from __future__ import annotations

import re

from .cases import Case, Input, Shared, Suite, SuiteSetup
from .checks import (
    DropLines,
    SameExit,
    SameFile,
    SameMode,
    SameStderr,
    SameStdout,
)
from .wasi import NO_FILE_MODES

# OpenSSL's error stack after a failure, which baldssl does not write.
ERROR_STACK = DropLines(re.compile(rb".*:error:"))
EXACT = (SameExit(), SameStdout(), SameStderr(ERROR_STACK, ERROR_STACK))

# The RSA keys: their directory and their size.
RSA_KEYS: tuple[tuple[str, str], ...] = (
    ("RSA-512", "512"),
    ("RSA-1024", "1024"),
    ("RSA-2048", "2048"),
)
# The keys that are not RSA: their directory, algorithm and genpkey's
# options.
OTHER_KEYS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("P-256", "EC", ("-pkeyopt", "ec_paramgen_curve:P-256")),
    ("Ed25519", "Ed25519", ()),
)

# The arguments an RSA private key is read with.
PRIVATE_ARGS = (
    "",
    "-outform DER",
    "-traditional",
    "-traditional -outform DER",
    "-pubout",
    "-pubout -outform DER",
    "-pubout -traditional",
    "-RSAPublicKey_out",
    "-RSAPublicKey_out -outform DER",
    "-pubout -RSAPublicKey_out",
    "-RSAPublicKey_out -pubout",
    "-text -noout",
    "-text",
    "-text -traditional",
    "-modulus -noout",
    "-modulus",
    "-check -noout",
    "-check",
    "-check -text -modulus",
    "-noout",
    "-inform PEM",
)
# The arguments its public key is read with (-pubin).
PUBLIC_ARGS = (
    "",
    "-outform DER",
    "-pubout",
    "-RSAPublicKey_out",
    "-RSAPublicKey_out -outform DER",
    "-text -noout",
    "-text",
    "-modulus",
    "-noout",
)
# How a public key file is read: the options and the file.
PUBLIC_INPUTS: tuple[tuple[str, str], ...] = (
    ("-pubin", "p.der -inform DER"),
    ("-pubin", "r.pem"),
    ("-pubin", "r.der -inform DER"),
    ("-pubin", "r.der"),
    ("-RSAPublicKey_in", "r.pem"),
    ("-RSAPublicKey_in", "r.der"),
    ("-RSAPublicKey_in", "r.pem -inform DER"),
    ("-RSAPublicKey_in", "r.der -inform PEM"),
    ("-RSAPublicKey_in", "p.pem"),
    ("-RSAPublicKey_in", "p.der -inform PEM"),
    ("-RSAPublicKey_in -RSAPublicKey_out", "r.pem"),
    ("-pubin -RSAPublicKey_in", "r.pem"),
    ("-RSAPublicKey_in -pubin", "p.pem"),
)
# The arguments the RSA-PSS public key is read with (-pubin).
PSS_ARGS = (
    "",
    "-outform DER",
    "-RSAPublicKey_out",
    "-RSAPublicKey_out -outform DER",
    "-text -noout",
    "-modulus -noout",
)
# The arguments a key that is not RSA is read with.
OTHER_ARGS = ("", "-pubout", "-text -noout", "-check")
# The arguments a file is written with, whose mode is its owner's only
# when it may hold the private key.
MODE_ARGS = (
    "",
    "-noout",
    "-noout -text",
    "-pubout",
    "-pubout -text",
    "-RSAPublicKey_out",
)
# The same, for a public key input.
PUBLIC_MODE_ARGS = ("", "-pubout", "-noout -text", "-text")

# A file that holds no key.
GARBAGE = b"garbage"


def _public_forms(s: SuiteSetup, name: str, *read: str) -> None:
    """The public key of what `read` reads, in both forms and formats."""
    for option, stem in (("-pubout", "p"), ("-RSAPublicKey_out", "r")):
        s.openssl(*read, option, "-out", f"{name}/{stem}.pem")
        s.openssl(
            *read, option, "-outform", "DER", "-out", f"{name}/{stem}.der"
        )


def setup(s: SuiteSetup) -> None:
    """With the OpenSSL under test: each RSA key in PEM and DER and its
    public key in both forms; the RSA-PSS public key; the other keys."""
    for name, bits in RSA_KEYS:
        (s.directory / name).mkdir()
        s.openssl(
            "genpkey",
            *("-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}"),
            *("-out", f"{name}/k.pem"),
        )
        read = ("rsa", "-in", f"{name}/k.pem")
        s.openssl(*read, "-outform", "DER", "-out", f"{name}/k.der")
        _public_forms(s, name, *read)
    (s.directory / "RSA-PSS").mkdir()
    s.openssl(
        "genpkey",
        *("-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:1024"),
        *("-out", "RSA-PSS/k.pem"),
    )
    s.openssl(
        "pkey", "-in", "RSA-PSS/k.pem", "-pubout", "-out", "RSA-PSS/p.pem"
    )
    for name, algorithm, options in OTHER_KEYS:
        (s.directory / name).mkdir()
        s.openssl(
            "genpkey",
            *("-algorithm", algorithm),
            *options,
            *("-out", f"{name}/k.pem"),
        )
        read = ("pkey", "-in", f"{name}/k.pem")
        s.openssl(*read, "-pubout", "-out", f"{name}/p.pem")


def files_of(name: str) -> dict[str, Input]:
    """The RSA key `name`'s files, as the setup wrote them."""
    return {
        file: Shared(f"{name}/{file}")
        for file in ("k.pem", "k.der", "p.pem", "p.der", "r.pem", "r.der")
    }


def rsa_cases() -> list[Case]:
    """Each RSA key, private and public, in each form."""
    out = []
    for name, _ in RSA_KEYS:
        files = files_of(name)
        for args in PRIVATE_ARGS:
            out.append(
                Case(
                    f"{name} {args or '(none)'}",
                    ("rsa", "-in", "k.pem", *args.split()),
                    EXACT,
                    files=files,
                )
            )
        for args in ("-inform DER", ""):
            out.append(
                Case(
                    f"{name} DER in {args or '(detected)'}",
                    ("rsa", "-in", "k.der", *args.split()),
                    EXACT,
                    files=files,
                )
            )
        for args in PUBLIC_ARGS:
            out.append(
                Case(
                    f"{name} -pubin {args or '(none)'}",
                    ("rsa", "-pubin", "-in", "p.pem", *args.split()),
                    EXACT,
                    files=files,
                )
            )
        for options, file in PUBLIC_INPUTS:
            out.append(
                Case(
                    f"{name} {options} -in {file}",
                    ("rsa", *options.split(), "-in", *file.split()),
                    EXACT,
                    files=files,
                )
            )
    return out


def pss_cases() -> list[Case]:
    """The RSA-PSS public key."""
    files: dict[str, Input] = {"p.pem": Shared("RSA-PSS/p.pem")}
    return [
        Case(
            f"RSA-PSS -pubin {args or '(none)'}",
            ("rsa", "-pubin", "-in", "p.pem", *args.split()),
            EXACT,
            files=files,
        )
        for args in PSS_ARGS
    ]


def other_cases() -> list[Case]:
    """Each key that is not RSA, private and public."""
    out = []
    for name, _, _ in OTHER_KEYS:
        files: dict[str, Input] = {
            "k.pem": Shared(f"{name}/k.pem"),
            "p.pem": Shared(f"{name}/p.pem"),
        }
        for args in OTHER_ARGS:
            out.append(
                Case(
                    f"{name} {args or '(none)'}",
                    ("rsa", "-in", "k.pem", *args.split()),
                    EXACT,
                    files=files,
                )
            )
        out.append(
            Case(
                f"{name} -pubin",
                ("rsa", "-pubin", "-in", "p.pem"),
                EXACT,
                files=files,
            )
        )
    return out


def file_cases() -> list[Case]:
    """What `-out` names: its bytes and its mode."""
    files = files_of("RSA-1024")
    checks = (*EXACT, SameFile("out.pem"), SameMode("out.pem"))
    out = [
        Case(
            f"-out {args or '(none)'}",
            ("rsa", "-in", "k.pem", *args.split(), "-out", "out.pem"),
            checks,
            files=files,
            skips=(NO_FILE_MODES,),
        )
        for args in MODE_ARGS
    ]
    out.extend(
        Case(
            f"-out -pubin {args or '(none)'}",
            ("rsa", "-pubin", "-in", "p.pem", *args.split(), "-out", "out.pem"),
            checks,
            files=files,
            skips=(NO_FILE_MODES,),
        )
        for args in PUBLIC_MODE_ARGS
    )
    return out


def error_cases() -> list[Case]:
    """The inputs and the command lines OpenSSL refuses."""
    files: dict[str, Input] = {**files_of("RSA-1024"), "garbage.txt": GARBAGE}
    refused = (
        ("a file that does not open", ("-in", "missing.pem")),
        ("a file that does not decode", ("-in", "garbage.txt")),
        (
            "-pubin, a file that does not decode",
            ("-pubin", "-in", "garbage.txt"),
        ),
        ("-pubin, a private key", ("-pubin", "-in", "k.pem")),
        (
            "-RSAPublicKey_in, a private key",
            ("-RSAPublicKey_in", "-in", "k.pem"),
        ),
        ("PEM read as DER", ("-in", "k.pem", "-inform", "DER")),
        (
            "-pubin, PEM read as DER",
            ("-pubin", "-in", "p.pem", "-inform", "DER"),
        ),
        ("a public key read as private", ("-in", "p.pem")),
        ("-check -pubin", ("-pubin", "-in", "p.pem", "-check")),
        (
            "-check -RSAPublicKey_in",
            ("-RSAPublicKey_in", "-in", "r.pem", "-check"),
        ),
        (
            "-check -pubin, a file that does not open",
            ("-pubin", "-check", "-in", "missing.pem"),
        ),
        ("an operand", ("-in", "k.pem", "extra")),
        ("an unknown option", ("-in", "k.pem", "-bogus")),
        ("a digest", ("-in", "k.pem", "-sha256")),
        ("-inform XYZ", ("-in", "k.pem", "-inform", "XYZ")),
        ("-in without a value", ("-in",)),
    )
    out = [
        Case(name, ("rsa", *args), EXACT, files=files) for name, args in refused
    ]
    out.append(
        Case("standard input that does not decode", ("rsa",), EXACT, GARBAGE)
    )
    return out


def cases() -> list[Case]:
    """The RSA keys, RSA-PSS, the others, the files, then the errors."""
    return (
        rsa_cases() + pss_cases() + other_cases() + file_cases() + error_cases()
    )


SUITE = Suite("rsa", cases, setup)
