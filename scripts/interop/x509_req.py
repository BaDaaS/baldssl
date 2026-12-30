"""x509 -req: certificates baldssl issues from requests, for one CA per
curve (the first fixture key of each) and every key of
`tests/fixtures/keys/keypairs.txt` as the subject of a request.

- OpenSSL verifies the certificate baldssl issues, and both print the same
  on standard error; with a fixed serial and validity, Ed25519-signed
  certificates are OpenSSL's and ECDSA-signed ones print the same fields
  (OpenSSL 3.0's x509 has no -not_before, so there the dates are left out:
  the validity and the fields differ by line, as `ByLine`);
- -CAcreateserial and -CAserial leave the serial file as OpenSSL does;
- a changed request, and a CA key that is not the CA's, are refused;
- extension files and -copy_extensions give the same certificates and the
  same errors.

The CAs, requests and keys are OpenSSL's, made in the suite's setup.
"""

from __future__ import annotations

import re
from typing import override

from .arguments import Arg, ByLine, Command
from .cases import Case, Input, Shared, Skip, Suite, SuiteSetup, skip_on
from .checks import (
    Between,
    Check,
    Compose,
    Context,
    DropLines,
    Fails,
    Mismatch,
    OpenSSLAccepts,
    SameExit,
    SameFile,
    SameSeenByOpenSSL,
    SameStderr,
    Side,
    Succeeds,
    without_trailing_newlines,
)
from .lines import Line
from .observe import Observation
from .tools import ROOT

KEYPAIRS = ROOT / "tests" / "fixtures" / "keys" / "keypairs.txt"
# The validity of the certificates issued, and the fields compared: OpenSSL
# 3.0's x509 has no -not_before, so there a 30-day validity, without the
# dates among the fields.
VALIDITY = ByLine(
    ("-not_before", "20261122000000Z", "-not_after", "20510101000000Z"),
    {Line.V3_0: ("-days", "30")},
)
FIELDS = ByLine(
    (
        "-noout",
        "-subject",
        "-issuer",
        "-serial",
        "-dates",
        "-pubkey",
        "-ext",
        "subjectKeyIdentifier,authorityKeyIdentifier",
    ),
    {
        Line.V3_0: (
            "-noout",
            "-subject",
            "-issuer",
            "-serial",
            "-pubkey",
            "-ext",
            "subjectKeyIdentifier,authorityKeyIdentifier",
        )
    },
)
SERIAL_STARTS = ("0A", "FF", "7F")
# Serial files as a2i_ASN1_INTEGER reads them (crypto/asn1/f_int.c): a
# carry into a 21st octet, a missing newline, CRLF, lower case, a second
# line (ignored), trailing junk, a leading 00, a continued line, and the
# files it refuses (odd digits, spaces, a sign, nothing); then 36 bytes,
# which save_serial writes on two lines that OpenSSL cannot read back.
SERIAL_FILES = (
    ("FF x20", b"FF" * 20 + b"\n"),
    ("no newline", b"0A"),
    ("CRLF", b"0A\r\n"),
    ("lower case", b"0a\n"),
    ("two lines", b"0A\n0B\n"),
    ("trailing junk", b"0A zz\n"),
    ("leading 00", b"000A\n"),
    ("continued", b"0A0\\\n0C\n"),
    ("odd digits", b"ABC\n"),
    ("spaces", b" 0A \n"),
    ("negative", b"-05\n"),
    ("not hex", b"xyz\n"),
    ("empty", b""),
    ("36 bytes", b"AB" * 36 + b"\n"),
    ("36 bytes as OpenSSL writes them", b"AB" * 35 + b"\\\nAC\n"),
)
# The report on standard error, without OpenSSL's error stack.
REPORT = Compose(
    DropLines(re.compile(rb".*:error:")), without_trailing_newlines
)
WHO = (("OPENSSL", Side.OPENSSL), ("BALDSSL", Side.BALDSSL))
CONFIGS = {
    "a.cnf": b"""basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature # a comment
[ server ]
subjectAltName = @alt
extendedKeyUsage = serverAuth
[alt]
DNS.1 = s.example
IP.1 = 10.0.0.1
""",
    "b.cnf": b"extensions = named\nkeyUsage = cRLSign\n"
    b"[ named ]\nbasicConstraints = CA:TRUE,pathlen:0\n",
    "c.cnf": b"subjectAltName = DNS:one.example\n"
    b"keyUsage = digitalSignature\nsubjectAltName = DNS:two.example\n",
}
EXTENSION_CASES = (
    "-extfile a.cnf",
    "-extfile a.cnf -extensions server",
    "-extfile b.cnf",
    "-extfile c.cnf",
    "-copy_extensions copy",
    "-copy_extensions copy -extfile a.cnf -extensions server",
    "-copy_extensions copyall -extfile a.cnf",
)
# The extensions OpenSSL's -text prints, from their heading to the
# signature algorithm that follows them.
EXTENSIONS_TEXT = Between(
    re.compile(rb"X509v3 extensions"), re.compile(rb"Signature Algorithm")
)

ON_30 = Skip(
    frozenset(line for line in Line if line is not Line.V3_0),
    "from 3.5 the certificates are compared whole, with a fixed validity",
)
NOT_ON_30 = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0's x509 has no -not_before: its certificates are "
    "compared by their fields",
)


def keys() -> list[tuple[str, bytes]]:
    out = []
    for line in KEYPAIRS.read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        fields = line.split()
        out.append((fields[0], bytes.fromhex(fields[-1])))
    return out


def authorities() -> list[tuple[str, int]]:
    """The CAs: the first key of each curve, in the order of the file."""
    seen: dict[str, int] = {}
    for n, (curve, _) in enumerate(keys(), 1):
        seen.setdefault(curve, n)
    return list(seen.items())


class SerialFileIsTheCertificates(Check):
    """baldssl's serial file `srl` holds the serial of the certificate
    `cert` it issued, as `openssl x509 -serial` prints it."""

    def __init__(self, srl: str, cert: str) -> None:
        super().__init__(f"{srl} holds the serial of {cert}")
        self.srl = srl
        self.cert = cert

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        written = baldssl.files.get(self.srl)
        if written is None:
            return Mismatch(f"baldssl wrote no {self.srl}")
        o = ctx.openssl_in(
            baldssl, Command(("x509", "-in", self.cert, "-noout", "-serial"))
        )
        expected = o.stdout.rstrip(b"\n")
        got = b"serial=" + written.data.rstrip(b"\n")
        if o.exit == 0 and expected == got:
            return None
        return Mismatch(
            f"{self.srl} is not the serial of {self.cert}", expected, got
        )


def cases() -> list[Case]:
    """For each CA: a certificate for every key, the serial files, and the
    refusals; then the extension files."""
    if not KEYPAIRS.is_file():
        # Without the fixtures, no case can be listed; this one names what
        # is missing, which `make interop` reports before running.
        return [
            Case(
                "fixtures",
                ("x509",),
                (Succeeds(Side.BALDSSL),),
                files={"keys": KEYPAIRS},
            )
        ]
    count = len(keys())
    out = []
    args: tuple[Arg, ...]
    for ca_curve, ca in authorities():
        authority: dict[str, Input] = {
            "ca.crt": Shared(f"ca/{ca}.crt"),
            "ca.der": Shared(f"keys/{ca}.der"),
        }
        for n, (curve, _) in enumerate(keys(), 1):
            label = f"CA {ca_curve}, {curve} {n}"
            files = {**authority, "r.csr": Shared(f"requests/{n}.csr")}
            args = (
                "x509",
                "-req",
                "-in",
                "r.csr",
                "-CA",
                "ca.crt",
                "-CAkey",
                "ca.der",
                "-CAkeyform",
                "DER",
                "-set_serial",
                "0x0102",
                VALIDITY,
                "-out",
                "out.pem",
            )
            out += [
                Case(
                    f"{label}: OpenSSL verifies baldssl's certificate",
                    args,
                    (
                        Succeeds(Side.BALDSSL),
                        OpenSSLAccepts(
                            ["verify", "-CAfile", "ca.crt", "out.pem"]
                        ),
                    ),
                    files=files,
                ),
                Case(
                    f"{label}: standard error",
                    args,
                    (SameStderr(),),
                    files=files,
                ),
            ]
            fields = (SameSeenByOpenSSL(["x509", "-in", "out.pem", FIELDS]),)
            if ca_curve == "ED25519":
                out += [
                    Case(
                        f"{label}: identical",
                        args,
                        (SameFile("out.pem"),),
                        files=files,
                        skips=(NOT_ON_30,),
                    ),
                    Case(
                        f"{label}: fields",
                        args,
                        fields,
                        files=files,
                        skips=(ON_30,),
                    ),
                ]
            else:
                out.append(Case(f"{label}: fields", args, fields, files=files))
        # Serial files: created, then read, incremented and written back,
        # with the last key's request.
        last: dict[str, Input] = {
            **authority,
            "r.csr": Shared(f"requests/{count}.csr"),
        }
        label = f"CA {ca_curve} serial file"
        out.append(
            Case(
                f"{label}: -CAcreateserial",
                (
                    "x509",
                    "-req",
                    "-in",
                    "r.csr",
                    "-CA",
                    "b-ca.crt",
                    "-CAkey",
                    "ca.der",
                    "-CAkeyform",
                    "DER",
                    "-CAcreateserial",
                    "-out",
                    "out.pem",
                ),
                (
                    Succeeds(Side.BALDSSL),
                    SerialFileIsTheCertificates("b-ca.srl", "out.pem"),
                ),
                files={**last, "b-ca.crt": Shared(f"ca/{ca}.crt")},
            )
        )
        for start in SERIAL_STARTS:
            out.append(
                Case(
                    f"{label}: -CAserial from {start}",
                    (
                        "x509",
                        "-req",
                        "-in",
                        "r.csr",
                        "-CA",
                        "ca.crt",
                        "-CAkey",
                        "ca.der",
                        "-CAkeyform",
                        "DER",
                        "-CAserial",
                        "serial.srl",
                        "-out",
                        "out.pem",
                    ),
                    (SameFile("serial.srl"),),
                    files={**last, "serial.srl": f"{start}\n".encode()},
                )
            )
        for name, contents in SERIAL_FILES:
            out.append(
                Case(
                    f"{label}: {name}",
                    (
                        "x509",
                        "-req",
                        "-in",
                        "r.csr",
                        "-CA",
                        "ca.crt",
                        "-CAkey",
                        "ca.der",
                        "-CAkeyform",
                        "DER",
                        "-CAserial",
                        "serial.srl",
                        "-out",
                        "out.pem",
                    ),
                    (
                        SameExit(),
                        SameFile("serial.srl"),
                        SameStderr(REPORT, REPORT),
                    ),
                    files={**last, "serial.srl": contents},
                )
            )
        out.append(
            Case(
                f"{label}: missing",
                (
                    "x509",
                    "-req",
                    "-in",
                    "r.csr",
                    "-CA",
                    "ca.crt",
                    "-CAkey",
                    "ca.der",
                    "-CAkeyform",
                    "DER",
                    "-CAserial",
                    "missing.srl",
                    "-out",
                    "out.pem",
                ),
                (SameExit(), SameStderr(REPORT, REPORT)),
                files=last,
            )
        )
        # Refusals: a changed request, and the wrong CA key (the last key).
        refusals = {
            **last,
            "bad.der": Shared(f"requests/{count}-bad.der"),
            "leaf.der": Shared(f"keys/{count}.der"),
        }
        for who, side in WHO:
            out += [
                Case(
                    f"CA {ca_curve}: {who} refuses a changed request",
                    (
                        "x509",
                        "-req",
                        "-in",
                        "bad.der",
                        "-inform",
                        "DER",
                        "-CA",
                        "ca.crt",
                        "-CAkey",
                        "ca.der",
                        "-CAkeyform",
                        "DER",
                        "-set_serial",
                        "1",
                        "-out",
                        "x.pem",
                    ),
                    (Fails(side),),
                    files=refusals,
                ),
                Case(
                    f"CA {ca_curve}: {who} refuses another CA key",
                    (
                        "x509",
                        "-req",
                        "-in",
                        "r.csr",
                        "-CA",
                        "ca.crt",
                        "-CAkey",
                        "leaf.der",
                        "-CAkeyform",
                        "DER",
                        "-set_serial",
                        "1",
                        "-out",
                        "x.pem",
                    ),
                    (Fails(side),),
                    files=refusals,
                ),
            ]
    # Extension files and copied extensions: one Ed25519 CA, one request
    # with extensions.
    ext: dict[str, Input] = {
        "edca.crt": Shared("edca.crt"),
        "edca.der": Shared("edca.der"),
        "ext.csr": Shared("ext.csr"),
        **CONFIGS,
    }
    for extra in EXTENSION_CASES:
        label = f"extensions {extra}"
        args = (
            "x509",
            "-req",
            "-in",
            "ext.csr",
            "-CA",
            "edca.crt",
            "-CAkey",
            "edca.der",
            "-CAkeyform",
            "DER",
            "-set_serial",
            "9",
            VALIDITY,
            *extra.split(),
            "-out",
            "out.pem",
        )
        out += [
            Case(f"{label}: standard error", args, (SameStderr(),), files=ext),
            Case(
                f"{label}: extensions",
                args,
                (
                    SameSeenByOpenSSL(
                        ["x509", "-in", "out.pem", "-noout", "-text"],
                        EXTENSIONS_TEXT,
                    ),
                ),
                files=ext,
                skips=(ON_30,),
            ),
            Case(
                f"{label}: identical",
                args,
                (SameFile("out.pem"),),
                files=ext,
                skips=(NOT_ON_30,),
            ),
        ]
    for who, side in WHO:
        out.append(
            Case(
                f"{who} refuses a missing section (refused)",
                (
                    "x509",
                    "-req",
                    "-in",
                    "ext.csr",
                    "-CA",
                    "edca.crt",
                    "-CAkey",
                    "edca.der",
                    "-CAkeyform",
                    "DER",
                    "-extfile",
                    "a.cnf",
                    "-extensions",
                    "nope",
                    "-out",
                    "x.pem",
                ),
                (Fails(side),),
                files=ext,
            )
        )
    out += _rsa_cases()
    return out


# An RSA CA (the setup's key and certificate) issuing for an EC request,
# with the default digest and with -sha384, and the Ed25519 CA issuing for
# a request on the RSA key: RSASSA-PKCS1-v1_5 and Ed25519 are
# deterministic, so from 3.5 the certificates are compared whole.
RSA_ISSUING = (
    ("RSA CA, P-256 request", "rsaca.crt", "rsa.der", "requests/1.csr", ()),
    (
        "RSA CA -sha384, P-256 request",
        "rsaca.crt",
        "rsa.der",
        "requests/1.csr",
        ("-sha384",),
    ),
    ("Ed25519 CA, RSA request", "edca.crt", "edca.der", "rsa.csr", ()),
)


def _rsa_cases() -> list[Case]:
    """Each of `RSA_ISSUING`: OpenSSL verifies baldssl's certificate, the
    standard errors agree, and the certificates are identical."""
    out = []
    for label, ca, ca_key, request, digest in RSA_ISSUING:
        files: dict[str, Input] = {
            "ca.crt": Shared(ca),
            "ca.der": Shared(ca_key),
            "r.csr": Shared(request),
        }
        args = (
            "x509",
            "-req",
            "-in",
            "r.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.der",
            "-CAkeyform",
            "DER",
            "-set_serial",
            "0x0102",
            *digest,
            VALIDITY,
            "-out",
            "out.pem",
        )
        out += [
            Case(
                f"{label}: OpenSSL verifies baldssl's certificate",
                args,
                (
                    Succeeds(Side.BALDSSL),
                    OpenSSLAccepts(["verify", "-CAfile", "ca.crt", "out.pem"]),
                ),
                files=files,
            ),
            Case(
                f"{label}: standard error", args, (SameStderr(),), files=files
            ),
            Case(
                f"{label}: identical",
                args,
                (SameFile("out.pem"),),
                files=files,
                skips=(NOT_ON_30,),
            ),
        ]
    return out


def setup(s: SuiteSetup) -> None:
    """With the OpenSSL under test: each key, a request on each, a changed
    copy of the last one, a CA on the first key of each curve, and the
    extension CA and request."""
    d = s.directory
    openssl = s.openssl
    for sub in ("keys", "requests", "ca"):
        (d / sub).mkdir()
    for n, (_, der) in enumerate(keys(), 1):
        (d / "keys" / f"{n}.der").write_bytes(der)
        openssl(
            "req",
            "-new",
            "-key",
            f"keys/{n}.der",
            "-keyform",
            "DER",
            "-subj",
            "/CN=leaf.example/O=Org",
            "-out",
            f"requests/{n}.csr",
        )
    count = len(keys())
    openssl(
        "req",
        "-in",
        f"requests/{count}.csr",
        "-outform",
        "DER",
        "-out",
        f"requests/{count}.der",
    )
    bad = bytearray((d / "requests" / f"{count}.der").read_bytes())
    bad[-1] ^= 1
    (d / "requests" / f"{count}-bad.der").write_bytes(bytes(bad))
    for _, ca in authorities():
        openssl(
            "req",
            "-x509",
            "-new",
            "-key",
            f"keys/{ca}.der",
            "-keyform",
            "DER",
            "-subj",
            "/CN=Example CA",
            "-days",
            "3650",
            "-out",
            f"ca/{ca}.crt",
        )
    ed = next(n for n, (c, _) in enumerate(keys(), 1) if c == "ED25519")
    (d / "edca.der").write_bytes(keys()[ed - 1][1])
    openssl(
        "req",
        "-x509",
        "-new",
        "-key",
        "edca.der",
        "-keyform",
        "DER",
        "-subj",
        "/CN=Example CA",
        "-days",
        "3650",
        "-out",
        "edca.crt",
    )
    openssl(
        "genpkey",
        "-quiet",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-outform",
        "DER",
        "-out",
        "rsa.der",
    )
    openssl(
        "req",
        "-x509",
        "-new",
        "-key",
        "rsa.der",
        "-keyform",
        "DER",
        "-subj",
        "/CN=RSA CA",
        "-days",
        "3650",
        "-out",
        "rsaca.crt",
    )
    openssl(
        "req",
        "-new",
        "-key",
        "rsa.der",
        "-keyform",
        "DER",
        "-subj",
        "/CN=leaf.example/O=Org",
        "-out",
        "rsa.csr",
    )
    openssl(
        "req",
        "-new",
        "-key",
        f"keys/{count}.der",
        "-keyform",
        "DER",
        "-subj",
        "/CN=leaf",
        "-addext",
        "subjectAltName=DNS:leaf.example",
        "-addext",
        "keyUsage=digitalSignature",
        "-out",
        "ext.csr",
    )


SUITE = Suite("x509-req", cases, setup)
