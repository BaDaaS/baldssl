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

from .arguments import Arg, ByLine
from .cases import Case, Input, Shared, Skip, Suite, SuiteSetup, skip_on
from .checks import (
    Check,
    Context,
    Mismatch,
    Side,
    between,
    fails,
    openssl_accepts,
    same_file,
    same_seen_by_openssl,
    same_stderr,
    succeeds,
)
from .lines import Line
from .observe import Observation, run
from .tools import ROOT, SetupError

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
EXTENSIONS_TEXT = between(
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


def serial_file_is_the_certificates(srl: str, cert: str) -> Check:
    """baldssl's serial file `srl` holds the serial of the certificate
    `cert` it issued, as `openssl x509 -serial` prints it."""

    def holds(ctx: Context, _: Observation, b: Observation) -> Mismatch | None:
        written = b.files.get(srl)
        if written is None:
            return Mismatch(f"baldssl wrote no {srl}")
        o = run(
            ctx.pair.openssl,
            ["x509", "-in", cert, "-noout", "-serial"],
            b.cwd,
            b"",
            ctx.timeout_s,
        )
        expected = o.stdout.rstrip(b"\n")
        got = b"serial=" + written.data.rstrip(b"\n")
        if o.exit == 0 and expected == got:
            return None
        return Mismatch(f"{srl} is not the serial of {cert}", expected, got)

    return Check(f"{srl} holds the serial of {cert}", holds)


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
                (succeeds(Side.BALDSSL),),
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
                        succeeds(Side.BALDSSL),
                        openssl_accepts(
                            ["verify", "-CAfile", "ca.crt", "out.pem"]
                        ),
                    ),
                    files=files,
                ),
                Case(
                    f"{label}: standard error",
                    args,
                    (same_stderr(),),
                    files=files,
                ),
            ]
            fields = (same_seen_by_openssl(["x509", "-in", "out.pem", FIELDS]),)
            if ca_curve == "ED25519":
                out += [
                    Case(
                        f"{label}: identical",
                        args,
                        (same_file("out.pem"),),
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
                    succeeds(Side.BALDSSL),
                    serial_file_is_the_certificates("b-ca.srl", "out.pem"),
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
                    (same_file("serial.srl"),),
                    files={**last, "serial.srl": f"{start}\n".encode()},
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
                    (fails(side),),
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
                    (fails(side),),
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
            Case(f"{label}: standard error", args, (same_stderr(),), files=ext),
            Case(
                f"{label}: extensions",
                args,
                (
                    same_seen_by_openssl(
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
                (same_file("out.pem"),),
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
                (fails(side),),
                files=ext,
            )
        )
    return out


def setup(s: SuiteSetup) -> None:
    """With the OpenSSL under test: each key, a request on each, a changed
    copy of the last one, a CA on the first key of each curve, and the
    extension CA and request."""
    d = s.directory

    def openssl(*args: str) -> None:
        o = run(s.pair.openssl, list(args), d, b"", s.timeout_s)
        if o.exit != 0:
            raise SetupError(
                f"openssl {' '.join(args)} failed:\n"
                + o.stderr.decode(errors="replace")
            )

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
