"""ecparam: the same output as OpenSSL, byte for byte, for the curves
baldssl implements, and keys OpenSSL accepts with the structure of its own.

1. Parameters named (`-name`, by short name in any case and by NIST name,
   `secp256r1` renamed): written in PEM and DER, printed (`-text`) and
   checked (`-check`, `-check_named`), with the options that change
   nothing for a named curve.
2. Parameters read (`-in`, PEM or DER, standard input), as the setup's
   OpenSSL wrote them.
3. `-list_curves`.
4. Keys (`-genkey`): random, so compared through what OpenSSL sees of them,
   `ec -check` and `ec -text` with the values masked, which also shows the
   point uncompressed whatever `-conv_form` says, as OpenSSL writes it;
   the parameters before the key compared as `asn1parse` lists them.
5. Files: who may read what `-out` names, and whether a failure leaves it
   (3.0 creates it first).
6. Errors: names OpenSSL does not know, inputs that do not load, values
   `opt_string` refuses, an operand, an unknown option.

Standard output, the files, the exit code and standard error are compared,
standard error without OpenSSL's error stack, which baldssl does not write.
"""

from __future__ import annotations

import re

from .cases import Case, Input, Shared, Suite, SuiteSetup
from .checks import (
    DropLines,
    Mask,
    OpenSSLAccepts,
    SameExit,
    SameFile,
    SameFileOrNone,
    SameMode,
    SameSeenByOpenSSL,
    SameStderr,
    SameStdout,
    mask_hex_dumps,
)
from .wasi import NO_FILE_MODES

# OpenSSL's error stack after a failure, which baldssl does not write.
ERROR_STACK = DropLines(re.compile(rb".*:error:"))
EXACT = (SameExit(), SameStdout(), SameStderr(ERROR_STACK, ERROR_STACK))

# The curves: their directory and the names `-name` is given.
CURVES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("P-256", ("prime256v1", "P-256", "PRIME256V1", "secp256r1")),
    ("P-384", ("secp384r1", "P-384")),
    ("P-521", ("secp521r1", "P-521")),
    ("secp256k1", ("secp256k1", "SECP256K1")),
)
# The arguments the parameters a name gives are written with.
NAMED_ARGS = (
    "",
    "-outform DER",
    "-text",
    "-text -noout",
    "-check -noout",
    "-check_named",
    "-noout",
    "-no_seed",
    "-param_enc named_curve",
    "-conv_form compressed",
    "-conv_form hybrid -text",
)
# How the parameters the setup wrote are read, and what is written.
LOADED_ARGS = (
    "-in p.pem",
    "-in p.pem -text",
    "-in p.pem -check -outform DER",
    "-in p.der -inform DER",
    "-in p.der -inform DER -outform DER -text",
)
# The arguments a key is generated with, and the file it goes to.
GENKEY_ARGS: tuple[tuple[str, str], ...] = (
    ("-genkey", "key.pem"),
    ("-genkey -noout", "key.pem"),
    ("-genkey -text -check", "key.pem"),
    ("-genkey -conv_form compressed", "key.pem"),
    ("-genkey -conv_form hybrid", "key.pem"),
    ("-genkey -outform DER", "key.der"),
)
# A line of a hex dump in `ec -text`, whose values are random.
HEX_LINE = Mask(re.compile(rb"^    [0-9a-f:]+$", re.M), b"    <masked>")

# A file that holds no parameters.
GARBAGE = b"garbage"


def setup(s: SuiteSetup) -> None:
    """With the OpenSSL under test: each curve's parameters, PEM and DER."""
    for name, names in CURVES:
        (s.directory / name).mkdir()
        named = ("ecparam", "-name", names[0])
        s.openssl(*named, "-out", f"{name}/p.pem")
        s.openssl(*named, "-outform", "DER", "-out", f"{name}/p.der")


def files_of(name: str) -> dict[str, Input]:
    """The curve `name`'s parameters, as the setup wrote them."""
    return {
        "p.pem": Shared(f"{name}/p.pem"),
        "p.der": Shared(f"{name}/p.der"),
    }


def named_cases() -> list[Case]:
    """Each name of each curve, with each argument set for the first."""
    out = []
    for _, names in CURVES:
        for n, name in enumerate(names):
            for args in NAMED_ARGS if n == 0 else ("", "-text -noout"):
                out.append(
                    Case(
                        f"-name {name} {args or '(none)'}",
                        ("ecparam", "-name", name, *args.split()),
                        EXACT,
                    )
                )
    return out


def loaded_cases() -> list[Case]:
    """The parameters of each curve, read from a file and from standard
    input."""
    out = []
    for name, _ in CURVES:
        files = files_of(name)
        for args in LOADED_ARGS:
            out.append(
                Case(
                    f"{name} {args}",
                    ("ecparam", *args.split()),
                    EXACT,
                    files=files,
                )
            )
    return out


def genkey_cases() -> list[Case]:
    """A key on each curve, written to a file: OpenSSL accepts it and sees
    its structure; in PEM, the parameters before it are the same."""
    out = []
    for name, names in CURVES:
        for args, file in GENKEY_ARGS:
            der = file.endswith(".der")
            seen = ("ec", "-in", file, *(("-inform", "DER") if der else ()))
            first_block = (
                SameSeenByOpenSSL([*seen, "-noout"])
                if der
                else SameSeenByOpenSSL(
                    ["asn1parse", "-in", file, "-i"], mask_hex_dumps
                )
            )
            out.append(
                Case(
                    f"{name} {args}",
                    ("ecparam", "-name", names[0], *args.split(), "-out", file),
                    (
                        SameExit(),
                        SameStdout(),
                        SameStderr(),
                        OpenSSLAccepts([*seen, "-noout", "-check"]),
                        SameSeenByOpenSSL([*seen, "-text", "-noout"], HEX_LINE),
                        first_block,
                    ),
                )
            )
    return out


def file_cases() -> list[Case]:
    """What `-out` names: its mode, and whether a failure leaves it."""
    out = [
        Case(
            f"-out {args}",
            ("ecparam", *args.split(), "-out", "out.pem"),
            (SameExit(), SameMode("out.pem")),
            skips=(NO_FILE_MODES,),
        )
        for args in (
            "-name prime256v1",
            "-name prime256v1 -genkey",
            "-name prime256v1 -genkey -noout",
            "-list_curves",
        )
    ]
    out.append(
        Case(
            "-out -list_curves, the list",
            ("ecparam", "-list_curves", "-out", "out.txt"),
            (*EXACT, SameFile("out.txt")),
        )
    )
    for name, args in (
        ("a name OpenSSL does not know", ("-name", "bogus")),
        ("a file that does not open", ("-in", "missing.pem")),
    ):
        out.append(
            Case(
                f"-out after {name}",
                ("ecparam", *args, "-out", "out.pem"),
                (*EXACT, SameFileOrNone("out.pem")),
            )
        )
    return out


def error_cases() -> list[Case]:
    """The names, inputs and command lines OpenSSL refuses."""
    files: dict[str, Input] = {**files_of("P-256"), "garbage.txt": GARBAGE}
    refused = (
        ("an unknown name", ("-name", "bogus")),
        ("a NIST name in lower case", ("-name", "p-256")),
        ("a dotted OID", ("-name", "1.2.840.10045.3.1.7")),
        ("a file that does not open", ("-in", "missing.pem")),
        ("a file that does not decode", ("-in", "garbage.txt")),
        ("DER read as PEM", ("-in", "p.der")),
        ("PEM read as DER", ("-in", "p.pem", "-inform", "DER")),
        ("garbage read as DER", ("-in", "garbage.txt", "-inform", "DER")),
        (
            "a file that does not open, DER",
            ("-in", "missing.pem", "-inform", "DER"),
        ),
        ("no input, DER", ("-inform", "DER")),
        ("no input", ()),
        ("-conv_form bogus", ("-name", "prime256v1", "-conv_form", "bogus")),
        ("-param_enc bogus", ("-name", "prime256v1", "-param_enc", "bogus")),
        ("an operand", ("-name", "prime256v1", "extra")),
        ("an unknown option", ("-name", "prime256v1", "-bogus")),
        ("-name without a value", ("-name",)),
    )
    out = [
        Case(name, ("ecparam", *args), EXACT, files=files)
        for name, args in refused
    ]
    out.append(
        Case(
            "standard input that does not decode",
            ("ecparam",),
            EXACT,
            GARBAGE,
        )
    )
    out.append(
        Case(
            "standard input, PEM",
            ("ecparam", "-text"),
            EXACT,
            b"-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n"
            b"-----END EC PARAMETERS-----\n",
        )
    )
    return out


def cases() -> list[Case]:
    """The named, the loaded, the list, the keys, the files, the errors."""
    listed = [Case("-list_curves", ("ecparam", "-list_curves"), EXACT)]
    return (
        named_cases()
        + loaded_cases()
        + listed
        + genkey_cases()
        + file_cases()
        + error_cases()
    )


SUITE = Suite("ecparam", cases, setup)
