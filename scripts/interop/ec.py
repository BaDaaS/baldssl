"""ec: the same output as OpenSSL, byte for byte, for keys the OpenSSL
under test generates in the setup.

1. EC keys (P-256, P-384, P-521, secp256k1): the private key read in PEM
   and DER and written as SEC 1, its public key, its curve's parameters,
   the point forms, `-no_public`, `-text` and `-check`; the public key read
   with `-pubin`; and a key without its public key, which `ec` writes with
   it unless `-no_public`.
2. Keys that are not EC (Ed25519, X25519, RSA): read as OpenSSL reads them,
   their EC parameters ignored, written as a public key, an RSA key in
   PKCS#1, and the failure to write the others as private keys or
   parameters.
3. Files: who may read what `-out` names, and a write that fails after the
   text, which leaves it with the text.
4. Errors: a file that does not open, one that does not decode, on
   standard input too, a private key given to `-pubin` (3.0 reads a public
   key only), values `opt_string` refuses, an operand, and options that
   are not ones.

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

# The EC keys: their directory and genpkey's options.
EC_KEYS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("P-256", ("-pkeyopt", "ec_paramgen_curve:P-256")),
    ("P-384", ("-pkeyopt", "ec_paramgen_curve:P-384")),
    ("P-521", ("-pkeyopt", "ec_paramgen_curve:P-521")),
    ("secp256k1", ("-pkeyopt", "ec_paramgen_curve:secp256k1")),
)
# The keys that are not EC: their directory and genpkey's options.
OTHER_KEYS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Ed25519", ()),
    ("X25519", ()),
    ("RSA", ("-pkeyopt", "rsa_keygen_bits:1024")),
)

# The arguments an EC private key is read with.
PRIVATE_ARGS = (
    "",
    "-outform DER",
    "-pubout",
    "-pubout -outform DER",
    "-conv_form compressed",
    "-conv_form compressed -pubout",
    "-conv_form compressed -outform DER",
    "-conv_form uncompressed",
    "-no_public",
    "-no_public -outform DER",
    "-param_out",
    "-param_out -outform DER",
    "-param_out -pubout",
    "-param_enc named_curve",
    "-text -noout",
    "-text",
    "-text -noout -conv_form compressed",
    "-text -param_out",
    "-check -noout",
    "-check -pubout",
    "-inform PEM",
)
# The arguments its public key is read with (-pubin).
PUBLIC_ARGS = (
    "",
    "-outform DER",
    "-conv_form compressed",
    "-text -noout",
    "-text -conv_form compressed",
    "-check",
    "-param_out",
)
# The arguments a key that is not EC is read with.
OTHER_ARGS = (
    "",
    "-outform DER",
    "-pubout",
    "-pubout -conv_form compressed",
    "-pubout -conv_form hybrid",
    "-pubout -param_enc explicit",
    "-pubout -no_public",
    "-text -noout",
    "-check -noout",
    "-param_out",
)
# The arguments a file is written with, whose mode is its owner's only
# exactly when it holds the private key, as the key or as text.
MODE_ARGS = (
    "",
    "-noout",
    "-pubout",
    "-param_out",
    "-pubout -text",
    "-param_out -text",
)

# A file that holds no key.
GARBAGE = b"garbage"


def _generate(
    s: SuiteSetup, name: str, algorithm: str, options: tuple[str, ...]
) -> None:
    """The key `name` of `algorithm` in PEM and DER, and its public key."""
    (s.directory / name).mkdir()
    s.openssl(
        "genpkey",
        *("-algorithm", algorithm),
        *options,
        *("-out", f"{name}/k.pem"),
    )
    read = ("pkey", "-in", f"{name}/k.pem")
    s.openssl(*read, "-outform", "DER", "-out", f"{name}/k.der")
    s.openssl(*read, "-pubout", "-out", f"{name}/p.pem")


def setup(s: SuiteSetup) -> None:
    """With the OpenSSL under test: each key in PEM and DER, and its public
    key; each EC key also without its public key."""
    for name, options in EC_KEYS:
        _generate(s, name, "EC", options)
        s.openssl(
            "ec",
            *("-in", f"{name}/k.pem", "-no_public"),
            *("-out", f"{name}/nopub.pem"),
        )
    for name, options in OTHER_KEYS:
        _generate(s, name, name, options)
    pkcs1 = ("rsa", "-in", "RSA/k.pem", "-RSAPublicKey_out")
    s.openssl(*pkcs1, "-out", "RSA/r.pem")
    s.openssl(*pkcs1, "-outform", "DER", "-out", "RSA/r.der")


def files_of(name: str) -> dict[str, Input]:
    """The key `name`'s files, as the setup wrote them."""
    return {
        "k.pem": Shared(f"{name}/k.pem"),
        "k.der": Shared(f"{name}/k.der"),
        "p.pem": Shared(f"{name}/p.pem"),
    }


def ec_cases() -> list[Case]:
    """Each EC key, private and public, and without its public key."""
    out = []
    for name, _ in EC_KEYS:
        files = files_of(name)
        files["nopub.pem"] = Shared(f"{name}/nopub.pem")
        for args in PRIVATE_ARGS:
            out.append(
                Case(
                    f"{name} {args or '(none)'}",
                    ("ec", "-in", "k.pem", *args.split()),
                    EXACT,
                    files=files,
                )
            )
        out.append(
            Case(
                f"{name} DER in",
                ("ec", "-in", "k.der", "-inform", "DER"),
                EXACT,
                files=files,
            )
        )
        for args in PUBLIC_ARGS:
            out.append(
                Case(
                    f"{name} -pubin {args or '(none)'}",
                    ("ec", "-pubin", "-in", "p.pem", *args.split()),
                    EXACT,
                    files=files,
                )
            )
        for args in ("", "-no_public", "-text -noout"):
            out.append(
                Case(
                    f"{name} without its public key {args or '(none)'}",
                    ("ec", "-in", "nopub.pem", *args.split()),
                    EXACT,
                    files=files,
                )
            )
    return out


def other_cases() -> list[Case]:
    """Each key that is not EC, and an RSA public key file in PKCS#1, which
    OpenSSL's decoders read too."""
    out = [
        Case(
            f"{name} {args or '(none)'}",
            ("ec", "-in", "k.pem", *args.split()),
            EXACT,
            files=files_of(name),
        )
        for name, _ in OTHER_KEYS
        for args in OTHER_ARGS
    ]
    pkcs1: dict[str, Input] = {
        "r.pem": Shared("RSA/r.pem"),
        "r.der": Shared("RSA/r.der"),
    }
    for args in (("r.pem",), ("r.der", "-inform", "DER")):
        out.append(
            Case(
                f"RSA -pubin PKCS#1 {' '.join(args)}",
                ("ec", "-pubin", "-in", *args),
                EXACT,
                files=pkcs1,
            )
        )
    return out


def file_cases() -> list[Case]:
    """What `-out` names: its bytes and its mode, and what a write that
    fails leaves in it."""
    files = files_of("P-256")
    out = [
        Case(
            f"-out {args or '(none)'}",
            ("ec", "-in", "k.pem", *args.split(), "-out", "out.pem"),
            (*EXACT, SameFile("out.pem"), SameMode("out.pem")),
            files=files,
            skips=(NO_FILE_MODES,),
        )
        for args in MODE_ARGS
    ]
    out.append(
        Case(
            "-out -pubin",
            ("ec", "-pubin", "-in", "p.pem", "-out", "out.pem"),
            (*EXACT, SameFile("out.pem"), SameMode("out.pem")),
            files=files,
            skips=(NO_FILE_MODES,),
        )
    )
    out.append(
        Case(
            "-out after a write that fails",
            ("ec", "-in", "k.pem", "-text", "-out", "out.txt"),
            (*EXACT, SameFile("out.txt")),
            files=files_of("Ed25519"),
        )
    )
    return out


def error_cases() -> list[Case]:
    """The inputs and the command lines OpenSSL refuses."""
    files: dict[str, Input] = {**files_of("P-256"), "garbage.txt": GARBAGE}
    refused = (
        ("a file that does not open", ("-in", "missing.pem")),
        ("a file that does not decode", ("-in", "garbage.txt")),
        ("-pubin, a file that does not decode", ("-pubin", "-in", "k.der")),
        ("-pubin, a private key", ("-pubin", "-in", "k.pem")),
        ("PEM read as DER", ("-in", "k.pem", "-inform", "DER")),
        ("a public key read as private", ("-in", "p.pem")),
        ("-conv_form bogus", ("-in", "k.pem", "-conv_form", "bogus")),
        ("-conv_form in capitals", ("-in", "k.pem", "-conv_form", "HYBRID")),
        ("-param_enc bogus", ("-in", "k.pem", "-param_enc", "bogus")),
        ("an operand", ("-in", "k.pem", "extra")),
        ("an unknown option", ("-in", "k.pem", "-bogus")),
        ("a digest", ("-in", "k.pem", "-sha256")),
        ("-inform XYZ", ("-in", "k.pem", "-inform", "XYZ")),
        ("-in without a value", ("-in",)),
    )
    out = [
        Case(name, ("ec", *args), EXACT, files=files) for name, args in refused
    ]
    out.append(
        Case("standard input that does not decode", ("ec",), EXACT, GARBAGE)
    )
    return out


def cases() -> list[Case]:
    """The EC keys, the others, the files, then the errors."""
    return ec_cases() + other_cases() + file_cases() + error_cases()


SUITE = Suite("ec", cases, setup)
