"""pkey: the same output as OpenSSL, and both succeeding, for every key of
`tests/fixtures/keys/keypairs.txt`: reading the PKCS#8 key (PEM or DER)
and its public key (`-pubin`), and writing, printing (`-text`, `-text_pub`)
and checking them, under the release line of the OpenSSL tested. A private
key written with `-out` is readable by its owner only, as OpenSSL creates
it. Then a secret whose first byte is zero, which no fixture key has, with
and without its public key.

The PEM and public forms of each key are what the OpenSSL under test makes
of its DER (the suite's setup), as is the zero-led key's public point.
"""

from __future__ import annotations

from .cases import Case, Input, Shared, Suite, SuiteSetup
from .checks import (
    both_succeed,
    same_exit,
    same_file,
    same_mode,
    same_stdout,
)
from .observe import run
from .tools import ROOT, SetupError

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
)
PUBLIC_ARGS = ("", "-outform DER", "-text -noout", "-noout -pubcheck")
SAME = (both_succeed(), same_stdout())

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


def _openssl(s: SuiteSetup, *args: str) -> bytes:
    o = run(s.pair.openssl, ["pkey", *args], s.directory, b"", s.timeout_s)
    if o.exit != 0:
        raise SetupError(
            f"openssl pkey {' '.join(args)} failed:\n"
            + o.stderr.decode(errors="replace")
        )
    return o.stdout


def setup(s: SuiteSetup) -> None:
    """With the OpenSSL under test: each key in PEM, and its public key in
    PEM and DER; the zero-led key's public point, and the key in PEM with
    and without it."""
    for n, (_, der) in enumerate(keys(), 1):
        d = s.directory / str(n)
        d.mkdir()
        (d / "k.der").write_bytes(der)
        base = ("-in", f"{n}/k.der", "-inform", "DER")
        _openssl(s, *base, "-out", f"{n}/k.pem")
        _openssl(s, *base, "-pubout", "-out", f"{n}/p.pem")
        _openssl(s, *base, "-pubout", "-outform", "DER", "-out", f"{n}/p.der")
    (s.directory / "zero0.der").write_bytes(ZERO_NO_PUBLIC)
    public = _openssl(
        s, "-in", "zero0.der", "-inform", "DER", "-pubout", "-outform", "DER"
    )
    (s.directory / "zero.der").write_bytes(
        zero_with_public(public[-POINT_LENGTH:])
    )
    _openssl(s, "-in", "zero.der", "-inform", "DER", "-out", "zero.pem")
    _openssl(s, "-in", "zero0.der", "-inform", "DER", "-out", "nopub.pem")


def _case(name: str, files: dict[str, Input], *args: str) -> Case:
    return Case(name, ("pkey", *args), SAME, files=files)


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
        # A private key written with -out: OpenSSL's bytes, and its mode.
        out.append(
            Case(
                f"{curve} {n}: -out key file mode",
                ("pkey", "-in", "k.pem", "-out", "written.pem"),
                (
                    same_exit(),
                    same_file("written.pem"),
                    same_mode("written.pem"),
                ),
                files=files,
            )
        )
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
    return out


SUITE = Suite("pkey", cases, setup)
