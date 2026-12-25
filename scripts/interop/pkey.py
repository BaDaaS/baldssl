"""pkey: the same output as OpenSSL, and both succeeding, for every key of
`tests/fixtures/keys/keypairs.txt`: reading the PKCS#8 key (PEM or DER)
and its public key (`-pubin`), and writing, printing (`-text`, `-text_pub`)
and checking them, under the release line of the OpenSSL tested. A private
key written with `-out` is readable by its owner only, as OpenSSL creates
it. Then a secret whose first byte is zero, which no fixture key has, with
and without its public key. Then RSA keys, which the OpenSSL tested
generates in the setup by both of its generations (FIPS 186-5 at 2048 bits,
rsa_multiprime_keygen below 2048 bits, with e = 3, or with three or four
primes, `multi(1)` with otherPrimeInfos), each read
as PKCS#8 and in its traditional form (RSA PRIVATE KEY), PEM and DER, and
its public key; and an RSA key whose parts agree and whose first factor is
composite, which reads and which `-check` refuses; and a key whose
rsaEncryption has other parameters than NULL, which OpenSSL reads and
writes back with NULL. The check of an RSA public key is not supported.

The PEM and public forms of each key are what the OpenSSL under test makes
of its DER (the suite's setup), as is the zero-led key's public point.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from .cases import Case, Input, Shared, Skip, Suite, SuiteSetup, skip_on
from .checks import (
    BothSucceed,
    Fails,
    FirstLines,
    SameExit,
    SameFile,
    SameMode,
    SameStderr,
    SameStdout,
    Side,
)
from .lines import Line
from .tools import ROOT, SetupError
from .wasi import NO_FILE_MODES

KEYPAIRS = ROOT / "tests" / "fixtures" / "keys" / "keypairs.txt"
# The arguments a private key is read with, and a public key (-pubin).
PRIVATE_ARGS = (
    "",
    "-outform DER",
    "-pubout",
    "-pubout -outform DER",
    "-text -noout",
    "-text_pub -noout",
    "-check -noout",
    "-pubcheck -noout",
    "-text",
    "-pubout -text",
    "-pubout -noout -text",
)
PUBLIC_ARGS = ("", "-outform DER", "-text -noout", "-noout -pubcheck")
# The arguments a file is written with, whose mode is its owner's only
# exactly when it has the private key.
MODE_ARGS = (
    "",
    "-text_pub",
    "-noout",
    "-noout -text",
    "-noout -text_pub",
    "-pubout",
    "-pubout -text",
)
SAME = (BothSucceed(), SameStdout())


@dataclass(frozen=True)
class RsaKey:
    """An RSA key the setup generates: its directory, its size in bits,
    genpkey's further options, and its number of primes."""

    directory: str
    bits: int
    options: tuple[str, ...] = ()
    primes: int = 2

    def label(self) -> str:
        """The key in the names of its cases."""
        return " ".join(("RSA", str(self.bits), *self.options))


@dataclass(frozen=True)
class Form:
    """A form a key is read in: its name, the file the setup writes, and how
    pkey is told its encoding."""

    name: str
    file: str
    inform: tuple[str, ...] = ()


RSA_KEYS = (
    RsaKey("rsa2048", 2048),
    RsaKey("rsa1024", 1024),
    RsaKey("rsa1025", 1025),
    RsaKey("rsa2048e3", 2048, ("-pkeyopt", "rsa_keygen_pubexp:3")),
    RsaKey("rsa2048p3", 2048, ("-pkeyopt", "rsa_keygen_primes:3"), 3),
    RsaKey("rsa4096p4", 4096, ("-pkeyopt", "rsa_keygen_primes:4"), 4),
)
# The key of the traditional PEM form, from four primes: OpenSSL's
# `pkey -traditional` writes the other primes in reverse order
# (`ossl_rsa_set0_all_params` pops them off the end of their list), each
# with its coefficient for its original place, so the coefficients
# disagree with their primes. OpenSSL reads such a key; baldssl checks the
# parts of every key it reads, and refuses it.
REVERSED_FROM_PRIMES = 4
REVERSED_OTHER_PRIMES = skip_on(
    *Line,
    reason=(
        "OpenSSL's pkey -traditional reverses the other primes of a key of "
        "four or more, whose coefficients then disagree; baldssl refuses "
        "such a key as it reads it"
    ),
)
# The arguments an RSA private key is read with, and its public key.
RSA_PRIVATE_ARGS = (
    "",
    "-outform DER",
    "-pubout",
    "-pubout -outform DER",
    "-text -noout",
    "-text_pub -noout",
    "-check -noout",
    "-check -pubcheck -noout",
    "-pubcheck -check -noout",
    "-text",
    "-pubout -text",
    "-pubout -noout -text",
)
RSA_PUBLIC_ARGS = ("", "-outform DER", "-text -noout")
DER = ("-inform", "DER")
RSA_FORMS = (
    Form("PKCS#8 PEM", "r.pem"),
    Form("DER", "r.der", DER),
    Form("traditional PEM", "rt.pem"),
    Form("traditional DER", "rt.der", DER),
)
RSA_PUBLIC_FORMS = (Form("PEM", "rp.pem"), Form("DER", "rp.der", DER))
# RFC 8017's RSAPrivateKey of n = 35 * 11 and e = 3, DER: the INTEGERs 0,
# 385, 3, 57, 35, 11, 23, 7, 16. The parts agree, and 35 is not prime.
COMPOSITE_FACTOR = bytes.fromhex(
    "301c0201000202018102010302013902012302010b020117020107020110"
)

# rsaEncryption's AlgorithmIdentifier as OpenSSL writes it, with NULL
# parameters (1.2.840.113549.1.1.1), DER; and its OBJECT IDENTIFIER alone.
RSA_ENCRYPTION_NULL = bytes.fromhex("300d06092a864886f70d0101010500")
RSA_ENCRYPTION_OID = bytes.fromhex("06092a864886f70d010101")
# Other parameters, which RFC 8017 forbids and OpenSSL reads: absent, an
# empty OCTET STRING, an empty SEQUENCE, the INTEGER 0.
RSA_PARAMETERS = {
    "absent": b"",
    "OCTET STRING": bytes.fromhex("0400"),
    "SEQUENCE": bytes.fromhex("3000"),
    "INTEGER": bytes.fromhex("020100"),
}
# The key whose parameters are changed.
RSA_PARAMETERS_KEY = "rsa1024"

# A P-256 secret whose first byte is zero: 00 then 81 to 9f.
ZERO_SECRET = bytes([0, *range(0x81, 0xA0)])
# RFC 5915's ECPrivateKey with that secret and P-256's OID
# (1.2.840.10045.3.1.7), without the optional public key: SEQUENCE {
# version 1, OCTET STRING secret, [0] OID }, DER.
P256_OID = bytes.fromhex("06082a8648ce3d030107")
ZERO_NO_PUBLIC = (
    bytes.fromhex("30310201010420")
    + ZERO_SECRET
    + bytes.fromhex("a00a")
    + P256_OID
)
# The same with [1] BIT STRING of the 65-byte uncompressed public point
# appended, as OpenSSL writes every key it makes; the point is OpenSSL's.
POINT_LENGTH = 65


def zero_with_public(point: bytes) -> bytes:
    """The zero-led key with its public point."""
    return (
        bytes.fromhex("30770201010420")
        + ZERO_SECRET
        + bytes.fromhex("a00a")
        + P256_OID
        + bytes.fromhex("a144034200")
        + point
    )


def keys() -> list[tuple[str, bytes]]:
    """Each key of keypairs.txt: its curve, and its PKCS#8 DER (the last
    column, in hexadecimal)."""
    out = []
    for line in KEYPAIRS.read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        fields = line.split()
        out.append((fields[0], bytes.fromhex(fields[-1])))
    return out


def der_tlv(tag: int, contents: bytes) -> bytes:
    """The DER element of `tag` and `contents`, its length in the shortest
    form (X.690, 10.1)."""
    n = len(contents)
    if n < 0x80:
        return bytes([tag, n]) + contents
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + contents


def contents_start(der: bytes) -> int:
    """Where the contents of the DER element `der` begin: after its tag and
    its length, one byte, or 0x80 plus the number of length bytes that
    follow (X.690, 8.1.3)."""
    length = der[1]
    return 2 + (length & 0x7F if length & 0x80 else 0)


def with_rsa_parameters(der: bytes, parameters: bytes) -> bytes:
    """The SubjectPublicKeyInfo or PrivateKeyInfo `der` with the parameters
    of its rsaEncryption replaced by `parameters`, its outer SEQUENCE's
    length made to fit."""
    head, algorithm, tail = der.partition(RSA_ENCRYPTION_NULL)
    if not algorithm:
        raise SetupError("no rsaEncryption with NULL parameters in the key")
    replaced = der_tlv(0x30, RSA_ENCRYPTION_OID + parameters)
    return der_tlv(0x30, head[contents_start(der) :] + replaced + tail)


def pem_der(pem: bytes) -> bytes:
    """The DER a PEM block holds."""
    lines = pem.splitlines()
    return base64.b64decode(b"".join(lines[1:-1]))


# The EC curves of keypairs.txt: the keys whose public point has a
# compressed form (SEC 1, section 2.3.3). The others (Ed25519) have one
# encoding.
EC_CURVES = frozenset({"P-256", "P-384", "P-521", "secp256k1"})


def is_ec(curve: str) -> bool:
    """Whether a key of keypairs.txt is an EC key, whose public point has a
    compressed form."""
    return curve in EC_CURVES


def setup(s: SuiteSetup) -> None:
    """With the OpenSSL under test: each key in PEM, and its public key in
    PEM and DER; each EC key with its point compressed, and that public key;
    the zero-led key's public point, and the key in PEM with and without
    it."""
    for n, (curve, der) in enumerate(keys(), 1):
        d = s.directory / str(n)
        d.mkdir()
        (d / "k.der").write_bytes(der)
        base = ("-in", f"{n}/k.der", "-inform", "DER")
        s.openssl("pkey", *base, "-out", f"{n}/k.pem")
        s.openssl("pkey", *base, "-pubout", "-out", f"{n}/p.pem")
        s.openssl(
            "pkey", *base, "-pubout", "-outform", "DER", "-out", f"{n}/p.der"
        )
        if is_ec(curve):
            compressed = ("-conv_form", "compressed")
            s.openssl("ec", *base, *compressed, "-out", f"{n}/kc.pem")
            s.openssl(
                "ec", *base, *compressed, "-pubout", "-out", f"{n}/pc.pem"
            )
    (s.directory / "zero0.der").write_bytes(ZERO_NO_PUBLIC)
    public = s.openssl(
        "pkey",
        "-in",
        "zero0.der",
        "-inform",
        "DER",
        "-pubout",
        "-outform",
        "DER",
    )
    (s.directory / "zero.der").write_bytes(
        zero_with_public(public[-POINT_LENGTH:])
    )
    s.openssl("pkey", "-in", "zero.der", "-inform", "DER", "-out", "zero.pem")
    s.openssl("pkey", "-in", "zero0.der", "-inform", "DER", "-out", "nopub.pem")
    for key in RSA_KEYS:
        _setup_rsa(s, key)
    _setup_rsa_parameters(s)


def _setup_rsa_parameters(s: SuiteSetup) -> None:
    """`RSA_PARAMETERS_KEY` in PKCS#8 and its public key, with each of
    `RSA_PARAMETERS`."""
    d = s.directory / RSA_PARAMETERS_KEY
    private = pem_der((d / "r.pem").read_bytes())
    public = (d / "rp.der").read_bytes()
    for n, parameters in enumerate(RSA_PARAMETERS.values()):
        changed = with_rsa_parameters(private, parameters)
        (d / f"params{n}.der").write_bytes(changed)
        changed = with_rsa_parameters(public, parameters)
        (d / f"params{n}p.der").write_bytes(changed)


def _setup_rsa(s: SuiteSetup, key: RsaKey) -> None:
    """The key, generated, in each form it is read in, and its public key."""
    d = key.directory
    (s.directory / d).mkdir()
    s.openssl(
        "genpkey",
        "-quiet",
        *("-algorithm", "RSA"),
        *("-pkeyopt", f"rsa_keygen_bits:{key.bits}"),
        *key.options,
        *("-out", f"{d}/r.pem"),
    )
    read = ("pkey", "-in", f"{d}/r.pem")
    der = ("-outform", "DER")
    s.openssl(*read, *der, "-out", f"{d}/r.der")
    s.openssl(*read, "-traditional", "-out", f"{d}/rt.pem")
    s.openssl(*read, "-traditional", *der, "-out", f"{d}/rt.der")
    s.openssl(*read, "-pubout", "-out", f"{d}/rp.pem")
    s.openssl(*read, "-pubout", *der, "-out", f"{d}/rp.der")


def _case(
    name: str,
    files: dict[str, Input],
    *args: str,
    skips: tuple[Skip, ...] = (),
) -> Case:
    return Case(name, ("pkey", *args), SAME, files=files, skips=skips)


def cases() -> list[Case]:
    """For each key: the private key's and the public key's cases, in PEM
    and DER, and `-out`; then the zero-led key."""
    if not KEYPAIRS.is_file():
        # Without the fixtures, no case can be listed; this one names what
        # is missing, which `make interop` reports before running.
        return [Case("fixtures", ("pkey",), SAME, files={"keys": KEYPAIRS})]
    out = []
    for n, (curve, der) in enumerate(keys(), 1):
        files: dict[str, Input] = {
            "k.der": der,
            "k.pem": Shared(f"{n}/k.pem"),
            "p.pem": Shared(f"{n}/p.pem"),
            "p.der": Shared(f"{n}/p.der"),
        }
        for args in PRIVATE_ARGS:
            label = args or "(none)"
            extra = args.split()
            out.append(
                _case(f"{curve} {n} PEM {label}", files, "-in", "k.pem", *extra)
            )
            out.append(
                _case(
                    f"{curve} {n} DER {label}",
                    files,
                    *("-in", "k.der", "-inform", "DER", *extra),
                )
            )
        for args in PUBLIC_ARGS:
            label = args or "(none)"
            extra = args.split()
            out.append(
                _case(
                    f"{curve} {n} -pubin PEM {label}",
                    files,
                    *("-pubin", "-in", "p.pem", *extra),
                )
            )
            out.append(
                _case(
                    f"{curve} {n} -pubin DER {label}",
                    files,
                    *("-pubin", "-in", "p.der", "-inform", "DER", *extra),
                )
            )
        # The key with its point compressed: OpenSSL keeps the form in every
        # encoding of the key, and in -text.
        if is_ec(curve):
            compressed: dict[str, Input] = {
                "kc.pem": Shared(f"{n}/kc.pem"),
                "pc.pem": Shared(f"{n}/pc.pem"),
            }
            out += [
                _case(
                    f"{curve} {n} compressed {args or '(none)'}",
                    compressed,
                    *("-in", "kc.pem", *args.split()),
                )
                for args in PRIVATE_ARGS
            ]
            out += [
                _case(
                    f"{curve} {n} compressed -pubin {args or '(none)'}",
                    compressed,
                    *("-pubin", "-in", "pc.pem", *args.split()),
                )
                for args in PUBLIC_ARGS
            ]
        # A private key written with -out: OpenSSL's bytes, and its mode.
        out += [
            Case(
                f"{curve} {n}: -out",
                ("pkey", "-in", "k.pem", "-out", "written.pem"),
                (SameExit(), SameFile("written.pem")),
                files=files,
            ),
        ]
        out += [
            Case(
                f"{curve} {n}: -out file mode {args or '(none)'}",
                ("pkey", "-in", "k.pem", *args.split(), "-out", "written.pem"),
                (SameExit(), SameFile("written.pem"), SameMode("written.pem")),
                files=files,
                skips=(NO_FILE_MODES,),
            )
            for args in MODE_ARGS
        ]
    zero: dict[str, Input] = {
        "zero.pem": Shared("zero.pem"),
        "nopub.pem": Shared("nopub.pem"),
        "zero0.der": ZERO_NO_PUBLIC,
    }
    for args in ("-text -noout", "-outform DER", ""):
        out.append(
            _case(
                f"leading zero {args or '(none)'}",
                zero,
                "-in",
                "zero.pem",
                *args.split(),
            )
        )
    # The same key without its public key, which ECPrivateKey makes
    # optional: OpenSSL writes it back without it, and computes it to print
    # or export.
    for args in (
        "",
        "-outform DER",
        "-text -noout",
        "-pubout",
        "-check -noout",
    ):
        out.append(
            _case(
                f"no public key {args or '(none)'}",
                zero,
                *("-in", "nopub.pem", *args.split()),
            )
        )
    out.append(
        _case(
            "no public key, SEC 1 DER",
            zero,
            *("-in", "zero0.der", "-inform", "DER"),
        )
    )
    for key in RSA_KEYS:
        out += _rsa_cases(key)
    out += _rsa_parameters_cases()
    composite: dict[str, Input] = {"composite.der": COMPOSITE_FACTOR}
    out.append(
        Case(
            "RSA composite factor -check",
            ("pkey", "-in", "composite.der", *DER, "-check"),
            (
                Fails(Side.OPENSSL),
                SameExit(),
                SameStdout(),
                # OpenSSL's error stack follows its message.
                SameStderr(openssl=FirstLines(1)),
            ),
            files=composite,
        )
    )
    return out


def _rsa_parameters_cases() -> list[Case]:
    """A key, private and public, read with each of `RSA_PARAMETERS`, and
    written back or printed."""
    out = []
    d = RSA_PARAMETERS_KEY
    for n, name in enumerate(RSA_PARAMETERS):
        for pubin, file in (
            ((), f"params{n}.der"),
            (("-pubin",), f"params{n}p.der"),
        ):
            files: dict[str, Input] = {file: Shared(f"{d}/{file}")}
            for args in ("", "-text -noout"):
                out.append(
                    _case(
                        " ".join(
                            ("RSA parameters", name, *pubin, args)
                        ).strip(),
                        files,
                        *pubin,
                        *("-in", file, *DER, *args.split()),
                    )
                )
    return out


def _rsa_cases(key: RsaKey) -> list[Case]:
    """The key's cases, in each form, and its public key's."""
    out = []
    for form in RSA_FORMS:
        files: dict[str, Input] = {
            form.file: Shared(f"{key.directory}/{form.file}")
        }
        reversed_primes = (
            form.file == "rt.pem" and key.primes >= REVERSED_FROM_PRIMES
        )
        skips = (REVERSED_OTHER_PRIMES,) if reversed_primes else ()
        for args in RSA_PRIVATE_ARGS:
            out.append(
                _case(
                    f"{key.label()} {form.name} {args or '(none)'}",
                    files,
                    *("-in", form.file, *form.inform, *args.split()),
                    skips=skips,
                )
            )
    for form in RSA_PUBLIC_FORMS:
        files = {form.file: Shared(f"{key.directory}/{form.file}")}
        for args in RSA_PUBLIC_ARGS:
            out.append(
                _case(
                    f"{key.label()} -pubin {form.name} {args or '(none)'}",
                    files,
                    *("-pubin", "-in", form.file, *form.inform, *args.split()),
                )
            )
    return out


SUITE = Suite("pkey", cases, setup)
