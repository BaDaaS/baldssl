"""req, both directions, for every key of
`tests/fixtures/keys/keypairs.txt` and a few subjects:

- OpenSSL verifies the request baldssl writes, and baldssl verifies the one
  OpenSSL writes; Ed25519 requests are identical (Ed25519 is
  deterministic), ECDSA ones have the same subject and key;
- reading, converting and printing OpenSSL's request prints what OpenSSL
  prints, and a changed request fails -verify in both (OpenSSL 3.0 prints
  "verify failure" but exits 0 there; baldssl exits 1 under every
  profile, so that a script trusting the exit code refuses a forgery);
- self-signed certificates (-x509) verify as their own CA in OpenSSL, and
  match OpenSSL's for a fixed serial and validity;
- -addext, -days in every spelling, -newkey, -verify's streams, a Latin-1
  -subj=, and the digests ECDSA signs with or refuses.

What only OpenSSL makes (its requests, keys and certificates) and the CA
certificates baldssl issues are the suite's shared inputs.
"""

from __future__ import annotations

import calendar
import re
import time
from typing import override

from .arguments import Command
from .cases import Case, Input, Shared, Skip, Suite, SuiteSetup, skip_on
from .checks import (
    AnyOf,
    BothSucceed,
    Check,
    Compose,
    Context,
    DropLines,
    Fails,
    FilesAgree,
    FirstLines,
    Mismatch,
    OpenSSLAccepts,
    OpenSSLViewsAgree,
    Prints,
    SameExit,
    SameFile,
    SameFileOrNone,
    SameMode,
    SameSeenByOpenSSL,
    SameStderr,
    SameStdout,
    Side,
    Succeeds,
    without_error_stack,
)
from .genpkey import PROGRESS
from .lines import Line
from .observe import Observation
from .tools import ROOT
from .wasi import NO_FILE_MODES, UTF8_ARGUMENTS

KEYPAIRS = ROOT / "tests" / "fixtures" / "keys" / "keypairs.txt"
SUBJECTS = (
    "/CN=test.example",
    "/C=BE/O=Org/CN=x",
    "/CN=a+O=b/emailAddress=x@y.example",
)
PRINTS = ("", "-outform DER", "-noout", "-text", "-noout -text")
# A fixed serial and validity, for certificates to compare byte for byte.
FIXED = (
    "-set_serial",
    "0x0102",
    "-not_before",
    "20261122000000Z",
    "-not_after",
    "20510101000000Z",
)
EXTENSIONS = "subjectKeyIdentifier,authorityKeyIdentifier,basicConstraints"
FIELDS = (
    "-noout",
    "-subject",
    "-issuer",
    "-serial",
    "-dates",
    "-pubkey",
    "-ext",
    EXTENSIONS,
)
ADDEXTS = (
    "subjectAltName=DNS:a.example,DNS:b.example,IP:10.0.0.1,IP:2001:db8::1",
    "subjectAltName=email:x@y.example, URI:https://u.example.com/p?q",
    "subjectAltName = DNS:a , DNS:bc ,DNS: d",
    "keyUsage=critical,digitalSignature,keyEncipherment",
    "keyUsage=keyCertSign, cRLSign, decipherOnly",
    "keyUsage=Digital Signature, keyCertSign",
    "extendedKeyUsage=serverAuth,clientAuth,1.3.6.1.5.5.7.3.3",
    # bf-cbc names 1.3.6.1.4.1.3029.1.2 in OpenSSL 3.0 and 3.6, and
    # 1.3.6.1.4.1.3029.1.1.2 in 3.5, 4.0 and 4.1 (Profile::BF_CBC): the name
    # is read as the line's identifier, and each identifier printed as the
    # line names it.
    "extendedKeyUsage=bf-cbc",
    "extendedKeyUsage=1.3.6.1.4.1.3029.1.2,1.3.6.1.4.1.3029.1.1.2",
    "basicConstraints=critical,CA:TRUE,pathlen:2",
    "basicConstraints=CA:FALSE",
)
BAD_ADDEXTS = (
    "keyUsage=badName",
    "fooBar=x",
    "keyUsage=critical ,digitalSignature",
    "X509v3 Key Usage=digitalSignature",
)
# A field of basicConstraints given twice: the last one up to OpenSSL 4.0,
# refused from 4.1.
TWICE = (
    "basicConstraints=CA:TRUE,CA:FALSE",
    "basicConstraints=CA:TRUE,pathlen:1,pathlen:2",
)
DAYS = (
    "1",
    "010",
    "0x10",
    "0X10",
    " 5",
    "+7",
    "0",
    "-1",
    "-2",
    "-0x2",
    "abc",
    "12x",
    "2147483648",
    "99999999999999999999",
)
# -set_serial values OpenSSL writes, as s2i_ASN1_INTEGER reads them: zero,
# negative ones (either sign), 20 octets once encoded, 21 octets (the top
# bit set) and longer, which RFC 5280 forbids and OpenSSL writes anyway.
SERIALS = (
    "0",
    "-0",
    "-1",
    "-0x5",
    "--5",
    "0x-5",
    "-0x80",
    "00012",
    "0x7f" + "ff" * 19,
    "0x" + "ff" * 20,
    "0x" + "ff" * 21,
    "18446744073709551616",
)
# -set_serial values s2i_ASN1_INTEGER does not read.
BAD_SERIALS = ("", "-", "0x", "+5", " 5", "5 ", "0x 5", "12a")
# Validities at the edges: from a leap day, and ending either side of the
# switch from UTCTime to GeneralizedTime (RFC 5280 section 4.1.2.5).
EDGE_VALIDITIES = (
    ("20280229000000Z", "20290228000000Z"),
    ("20260101000000Z", "20491231235959Z"),
    ("20491231235959Z", "20500101000000Z"),
)
# -days that keep the end before 9999 from now, and one that passes it,
# which OpenSSL refuses ("Error setting notAfter certificate field").
FAR_DAYS = ("2900000", "2914000")
NEWKEYS = (
    "ec -pkeyopt ec_paramgen_curve:P-256",
    "ec -pkeyopt ec_paramgen_curve:secp384r1",
    "ec -pkeyopt ec_paramgen_curve:P-521",
    "ec -pkeyopt ec_paramgen_curve:secp256k1",
    "ec:p384.pem",
    "ed25519",
)
# ECDSA with MD5, SHA-512/224, SHA-512/256, RIPEMD-160, SM3 or BLAKE2 has no
# algorithm identifier (RFC 3279 and RFC 5758 name SHA-1 and SHA-224 to
# SHA-512 only, and OpenSSL's obj_xref.txt has no row for the others; it
# pairs SM3 with SM2 only).
UNSIGNABLE = (
    "-md5",
    "-sha512-224",
    "-sha512-256",
    "-ripemd160",
    "-sm3",
    "-blake2b512",
    "-blake2s256",
)
# ECDSA with SHA-3 has (id-ecdsa-with-sha3-224 to -512).
SHA3 = ("-sha3-224", "-sha3-256", "-sha3-384", "-sha3-512")
# A Latin-1 subject (not UTF-8): é is 0xe9, passed as a surrogate escape.
LATIN1 = "/CN=\udce9t\udce9"
WHO = (("OPENSSL", Side.OPENSSL), ("BALDSSL", Side.BALDSSL))

NO_DATES_ON_30 = skip_on(
    Line.V3_0, reason="OpenSSL 3.0's req has no -not_before and -not_after"
)
VERIFY_FAILURE_30 = skip_on(
    *(line for line in Line if line is not Line.V3_0),
    reason="from 3.5 OpenSSL exits 1 on a changed request; 3.0 exits 0 and "
    "only prints verify failure",
)
EXITS_ON_FAILURE = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0 exits 0 on a changed request, printing verify failure",
)
NO_SHA3_ON_30 = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0 signs with ECDSA and SHA-3 but cannot verify it "
    "(obj_xref.txt has no ecdsa_with_SHA3 rows before 3.2.0), and baldssl "
    "does not imitate 3.0 in new behaviour",
)
SIGNATURE_ALGORITHM = re.compile(rb"(?!.*Signature Algorithm)")
ONLY_SIGNATURE_ALGORITHMS = DropLines(SIGNATURE_ALGORITHM)
"""The lines naming a signature algorithm: a line filter, dropping those
that do not."""
FIRST_REPORT_LINE = Compose(DropLines(re.compile(rb".*:error:")), FirstLines(1))


def validity(output: bytes) -> bytes:
    """`notBefore=...` and `notAfter=...`, as `openssl x509 -startdate
    -enddate` prints them, as the seconds between them; any other output as
    it is, so that the map is idempotent."""
    lines = output.decode(errors="replace").splitlines()
    if len(lines) != 2 or not all("=" in line for line in lines):
        return output
    try:
        bounds = [
            calendar.timegm(
                time.strptime(
                    " ".join(line.split("=", 1)[1].split()[:4]),
                    "%b %d %H:%M:%S %Y",
                )
            )
            for line in lines
        ]
    except ValueError:
        return output
    return str(bounds[1] - bounds[0]).encode()


# OpenSSL's validity may be this much longer than baldssl's, in seconds.
CLOCK_TICK = 1


def race_allows(openssl: int, baldssl: int) -> bool:
    """Whether a validity of `openssl` seconds is OpenSSL's for one of
    `baldssl` seconds. OpenSSL sets notBefore and notAfter through two
    functions that each read the clock (`set_cert_times`, apps/lib/apps.c;
    `X509_time_adj_ex` calls `time()`, crypto/x509/x509_vfy.c), so when a
    second ticks between them its validity is a second longer than -days
    asks. baldssl reads the clock once, so it is never the longer one: the
    relation holds when OpenSSL's is baldssl's or one second more, and is
    not symmetric."""
    return openssl - baldssl in (0, CLOCK_TICK)


class SameValidity(Check):
    """Both wrote the certificate `der` (DER), and OpenSSL's validity is
    baldssl's, or a second longer (`race_allows`)."""

    def __init__(self, der: str) -> None:
        super().__init__(
            f"same validity of {der}, OpenSSL's a second longer at most"
        )
        self.view = Command(
            (
                "x509",
                "-in",
                der,
                "-inform",
                "DER",
                "-noout",
                "-startdate",
                "-enddate",
            )
        )

    def length(self, ctx: Context, side: Observation) -> int | None:
        """The validity of what `side` wrote, in seconds: negative where
        notAfter precedes notBefore (3.0's x509 takes -days -1); None if
        OpenSSL cannot read it."""
        v = ctx.openssl_in(side, self.view)
        try:
            return int(validity(v.stdout)) if v.exit == 0 else None
        except ValueError:
            return None

    @override
    def holds(
        self, ctx: Context, openssl: Observation, baldssl: Observation
    ) -> Mismatch | None:
        seconds = []
        for who, side in (("OpenSSL", openssl), ("baldssl", baldssl)):
            n = self.length(ctx, side)
            if n is None:
                return Mismatch(
                    f"openssl {self.view} fails on what {who} wrote"
                )
            seconds.append(n)
        if race_allows(seconds[0], seconds[1]):
            return None
        return Mismatch(
            "validity differs",
            str(seconds[0]).encode(),
            str(seconds[1]).encode(),
        )


def keys() -> list[tuple[str, bytes]]:
    out = []
    for line in KEYPAIRS.read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        fields = line.split()
        out.append((fields[0], bytes.fromhex(fields[-1])))
    return out


def first_ed25519() -> int:
    return next(n for n, (c, _) in enumerate(keys(), 1) if c == "ED25519")


def _needed(files: dict[str, Input], args: tuple[str, ...]) -> dict[str, Input]:
    return {n: v for n, v in files.items() if any(n in a for a in args)}


def _case(
    name: str,
    args: tuple[str, ...],
    checks: tuple[Check, ...],
    files: dict[str, Input],
    skips: tuple[Skip, ...] = (),
) -> Case:
    return Case(name, args, checks, files=_needed(files, args), skips=skips)


def _key_cases(n: int, curve: str, s: int, subject: str) -> list[Case]:
    label = f"{curve} {n} {subject}"
    k = f"keys/{n}"
    files: dict[str, Input] = {
        "key.der": Shared(f"{k}/key.der"),
        "o.pem": Shared(f"{k}/{s}/o.pem"),
        "o.der": Shared(f"{k}/{s}/o.der"),
        "bad.der": Shared(f"{k}/{s}/bad.der"),
    }
    new = (
        "req",
        "-new",
        "-key",
        "key.der",
        "-keyform",
        "DER",
        "-subj",
        subject,
    )
    ed = curve == "ED25519"
    out = [
        _case(
            f"{label}: OpenSSL verifies baldssl's",
            (*new, "-out", "out.pem"),
            (
                Succeeds(Side.BALDSSL),
                OpenSSLAccepts(["req", "-in", "out.pem", "-verify", "-noout"]),
            ),
            files,
        ),
        _case(
            f"{label}: baldssl verifies OpenSSL's",
            ("req", "-in", "o.pem", "-verify", "-noout"),
            (Succeeds(Side.BALDSSL),),
            files,
        ),
    ]
    if ed:
        out += [
            _case(
                f"{label}: identical",
                (*new, "-out", "out.pem"),
                (SameFile("out.pem"),),
                files,
            ),
            # Ed25519 fixes its hash: a digest option changes nothing.
            # OpenSSL's request without the option is the reference the
            # check reads, so it is an input though no argument names it.
            Case(
                f"{label}: -sha384 ignored",
                (*new, "-sha384", "-out", "out.pem"),
                (FilesAgree(Side.BALDSSL, "out.pem", "o.pem"),),
                files={n: files[n] for n in ("key.der", "o.pem")},
            ),
        ]
    else:
        out.append(
            _case(
                f"{label}: subject and key",
                (*new, "-out", "out.pem"),
                (
                    SameSeenByOpenSSL(
                        [
                            "req",
                            "-in",
                            "out.pem",
                            "-noout",
                            "-subject",
                            "-pubkey",
                        ]
                    ),
                ),
                files,
            )
        )
    for args in PRINTS:
        out.append(
            _case(
                f"{label}: req {args or '(PEM)'}",
                ("req", "-in", "o.pem", *args.split()),
                (BothSucceed(), SameStdout()),
                files,
            )
        )
    out.append(
        _case(
            f"{label}: -inform DER",
            ("req", "-in", "o.der", "-inform", "DER"),
            (BothSucceed(), SameStdout()),
            files,
        )
    )
    changed = ("req", "-in", "bad.der", "-inform", "DER", "-verify", "-noout")
    out += [
        _case(
            label,
            changed,
            (Prints(Side.OPENSSL, re.compile(rb"verify failure")),),
            files,
            (VERIFY_FAILURE_30,),
        ),
        _case(
            f"{label}: OpenSSL refuses a changed request (refused)",
            changed,
            (Fails(Side.OPENSSL),),
            files,
            (EXITS_ON_FAILURE,),
        ),
        _case(
            f"{label}: baldssl refuses a changed request (refused)",
            changed,
            (Fails(Side.BALDSSL),),
            files,
        ),
    ]
    x509 = (
        "req",
        "-x509",
        "-key",
        "key.der",
        "-keyform",
        "DER",
        "-subj",
        subject,
    )
    out.append(
        _case(
            f"{label}: OpenSSL verifies baldssl's certificate",
            (*x509, "-out", "out.pem"),
            (
                Succeeds(Side.BALDSSL),
                OpenSSLAccepts(["verify", "-CAfile", "out.pem", "out.pem"]),
            ),
            files,
        )
    )
    skips = (NO_DATES_ON_30,)
    if ed:
        out += [
            _case(
                f"{label}: identical certificates",
                (*x509, *FIXED, "-out", "out.pem"),
                (SameFile("out.pem"),),
                files,
                skips,
            ),
            _case(
                f"{label}: -x509 -text",
                (*x509, *FIXED, "-text", "-noout"),
                (BothSucceed(), SameStdout()),
                files,
                skips,
            ),
        ]
    else:
        out.append(
            _case(
                f"{label}: certificate fields",
                (*x509, *FIXED, "-out", "out.pem"),
                (SameSeenByOpenSSL(["x509", "-in", "out.pem", *FIELDS]),),
                files,
                skips,
            )
        )
    return out


def _addext_cases() -> list[Case]:
    files: dict[str, Input] = {"ed.der": Shared("ed.der")}
    new = ("req", "-new", "-key", "ed.der", "-keyform", "DER", "-subj", "/CN=x")
    out = []
    for i, line in enumerate(ADDEXTS):
        out.append(
            _case(
                f"-addext {line}: identical",
                (*new, "-addext", line, "-outform", "DER", "-out", "out.der"),
                (SameFile("out.der"),),
                files,
            )
        )
        out.append(
            _case(
                f"-addext {line}: -text",
                (
                    "req",
                    "-in",
                    f"addext{i}.der",
                    "-inform",
                    "DER",
                    "-noout",
                    "-text",
                ),
                (BothSucceed(), SameStdout()),
                {f"addext{i}.der": Shared(f"addext/{i}.der")},
            )
        )
    # An attribute named bf-cbc is the line's identifier, as the extended
    # key usage above.
    out.append(
        _case(
            "-subj with bf-cbc: identical",
            (
                "req",
                "-new",
                "-key",
                "ed.der",
                "-keyform",
                "DER",
                "-subj",
                "/CN=x/bf-cbc=y",
                "-outform",
                "DER",
                "-out",
                "out.der",
            ),
            (SameFile("out.der"),),
            files,
        )
    )
    out.append(
        _case(
            "-x509 -addext: identical",
            (
                "req",
                "-x509",
                "-key",
                "ed.der",
                "-keyform",
                "DER",
                "-subj",
                "/CN=x",
                "-set_serial",
                "7",
                "-not_before",
                "20261122000000Z",
                "-not_after",
                "20271122000000Z",
                "-addext",
                "basicConstraints=CA:FALSE",
                "-addext",
                "subjectAltName=DNS:x.example",
                "-outform",
                "DER",
                "-out",
                "out.der",
            ),
            (SameFile("out.der"),),
            files,
            (NO_DATES_ON_30,),
        )
    )
    for bad in BAD_ADDEXTS:
        for who, side in WHO:
            out.append(
                _case(
                    f"{who} refuses -addext {bad} (refused)",
                    (*new, "-addext", bad, "-out", "x.csr"),
                    (Fails(side),),
                    files,
                )
            )
    for line in TWICE:
        out.append(
            _case(
                f"-addext {line}: twice",
                (*new, "-addext", line, "-outform", "DER", "-out", "out.der"),
                (SameExit(), SameFileOrNone("out.der")),
                files,
            )
        )
    for who, side in WHO:
        out.append(
            _case(
                f"{who} refuses a duplicate -addext (refused)",
                (
                    *new,
                    "-addext",
                    "keyUsage=digitalSignature",
                    "-addext",
                    "keyUsage=cRLSign",
                    "-out",
                    "x.csr",
                ),
                (Fails(side),),
                files,
            )
        )
    return out


def _days_cases() -> list[Case]:
    """-days in each spelling, for req -x509 and x509 -req: the exit
    status, the first line of the report, and the validity's length when
    it succeeds. OpenSSL 4.0 and before read the value with atoi (0x10 is
    0 days, 010 is 10), 4.1 as checked (16 and 8); x509 takes 0 and -1 to
    4.0, a positive number only from 4.1."""
    files: dict[str, Input] = {
        "ed.pem": Shared("ed.pem"),
        "days.csr": Shared("days.csr"),
        "days-ca.pem": Shared("days-ca.pem"),
    }
    checks = (
        SameExit(),
        SameStderr(FIRST_REPORT_LINE, FIRST_REPORT_LINE),
        AnyOf(Fails(Side.OPENSSL), SameValidity("out.der")),
    )
    commands = (
        ("req", ("req", "-x509", "-new", "-subj", "/CN=x", "-key", "ed.pem")),
        (
            "x509",
            (
                "x509",
                "-req",
                "-in",
                "days.csr",
                "-CA",
                "days-ca.pem",
                "-CAkey",
                "ed.pem",
            ),
        ),
    )
    out = []
    for days in DAYS:
        for name, command in commands:
            out.append(
                _case(
                    f"{name} -days '{days}'",
                    (
                        *command,
                        "-set_serial",
                        "7",
                        "-days",
                        days,
                        "-outform",
                        "DER",
                        "-out",
                        "out.der",
                    ),
                    checks,
                    files,
                )
            )
    return out


def _issuing_commands() -> tuple[tuple[str, tuple[str, ...]], ...]:
    """req -x509 and x509 -req, each signing with the shared Ed25519
    key, which signs deterministically."""
    return (
        ("req", ("req", "-x509", "-new", "-subj", "/CN=x", "-key", "ed.pem")),
        (
            "x509",
            (
                "x509",
                "-req",
                "-in",
                "days.csr",
                "-CA",
                "days-ca.pem",
                "-CAkey",
                "ed.pem",
            ),
        ),
    )


def _serial_cases() -> list[Case]:
    """-set_serial and the validity's edges, for req -x509 and x509
    -req: the serials OpenSSL writes and the validities at the edges, byte
    for byte with a fixed validity; the values it refuses, a second
    -set_serial, and a -days past 9999, by their reports."""
    files: dict[str, Input] = {
        "ed.pem": Shared("ed.pem"),
        "days.csr": Shared("days.csr"),
        "days-ca.pem": Shared("days-ca.pem"),
    }
    out_der = ("-outform", "DER", "-out", "out.der")
    identical = (SameExit(), SameFile("out.der"))
    refused = (SameExit(), SameStderr(FIRST_REPORT_LINE, FIRST_REPORT_LINE))
    out = []
    for name, command in _issuing_commands():
        fixed = (
            "-not_before",
            "20261122000000Z",
            "-not_after",
            "20271122000000Z",
        )
        for serial in SERIALS:
            out.append(
                _case(
                    f"{name} -set_serial {serial!r}: identical",
                    (*command, "-set_serial", serial, *fixed, *out_der),
                    identical,
                    files,
                    (NO_DATES_ON_30,),
                )
            )
        for serial in BAD_SERIALS:
            out.append(
                _case(
                    f"{name} -set_serial {serial!r} (refused)",
                    (*command, "-set_serial", serial, *out_der),
                    refused,
                    files,
                )
            )
        out.append(
            _case(
                f"{name} -set_serial twice (refused)",
                (*command, "-set_serial", "1", "-set_serial", "2", *out_der),
                refused,
                files,
            )
        )
        for start, end in EDGE_VALIDITIES:
            out.append(
                _case(
                    f"{name} from {start} to {end}: identical",
                    (
                        *command,
                        "-set_serial",
                        "7",
                        "-not_before",
                        start,
                        "-not_after",
                        end,
                        *out_der,
                    ),
                    identical,
                    files,
                    (NO_DATES_ON_30,),
                )
            )
        for days in FAR_DAYS:
            out.append(
                _case(
                    f"{name} -days {days}",
                    (*command, "-set_serial", "7", "-days", days, *out_der),
                    (
                        *refused,
                        AnyOf(Fails(Side.OPENSSL), SameValidity("out.der")),
                    ),
                    files,
                )
            )
    return out


def _newkey_cases() -> list[Case]:
    files: dict[str, Input] = {"p384.pem": Shared("p384.pem")}
    out = []
    for spec in NEWKEYS:
        label = f"-newkey {spec}"
        args = (
            "req",
            "-newkey",
            *spec.split(),
            "-noenc",
            "-subj",
            "/CN=new.example",
            "-out",
            "r.csr",
        )
        out += [
            _case(
                f"{label}: OpenSSL verifies the request",
                args,
                (OpenSSLAccepts(["req", "-in", "r.csr", "-verify", "-noout"]),),
                files,
            ),
            _case(
                f"{label}: the key is the request's",
                args,
                (
                    OpenSSLViewsAgree(
                        ["pkey", "-in", "privkey.pem", "-pubout"],
                        ["req", "-in", "r.csr", "-noout", "-pubkey"],
                    ),
                ),
                files,
            ),
            _case(f"{label}: standard error", args, (SameStderr(),), files),
            _case(
                f"{label}: key file mode",
                args,
                (SameMode("privkey.pem"),),
                files,
                (NO_FILE_MODES,),
            ),
        ]
    args = (
        "req",
        "-x509",
        "-newkey",
        "ed25519",
        "-noenc",
        "-keyout",
        "ca-key.pem",
        "-subj",
        "/CN=ca.example",
        "-out",
        "ca.pem",
    )
    out += [
        _case(
            "-x509 -newkey: OpenSSL verifies the certificate",
            args,
            (OpenSSLAccepts(["verify", "-CAfile", "ca.pem", "ca.pem"]),),
            {},
        ),
        _case(
            "-x509 -newkey: the key is the certificate's",
            args,
            (
                OpenSSLViewsAgree(
                    ["pkey", "-in", "ca-key.pem", "-pubout"],
                    ["x509", "-in", "ca.pem", "-noout", "-pubkey"],
                ),
            ),
            {},
        ),
    ]
    for who, side in WHO:
        out.append(
            _case(
                f"{who} refuses an EC key without a curve (refused)",
                (
                    "req",
                    "-newkey",
                    "ec",
                    "-noenc",
                    "-keyout",
                    "x.pem",
                    "-subj",
                    "/CN=x",
                    "-out",
                    "x.csr",
                ),
                (Fails(side),),
                {},
            )
        )
    return out


def _last_cases() -> list[Case]:
    files: dict[str, Input] = {
        "v.csr": Shared("v.csr"),
        "ed-new.pem": Shared("ed-new.pem"),
        "ec.pem": Shared("ec.pem"),
    }
    verify = ("req", "-in", "v.csr", "-verify", "-noout")
    out = [
        # -verify: the same lines on the same streams (standard error in
        # 3.0, standard output for the success from 3.2).
        _case("-verify: standard output", verify, (SameStdout(),), files),
        _case("-verify: standard error", verify, (SameStderr(),), files),
        # -subj=<value>: the value is bytes, as with -subj <value>.
        _case(
            "-subj=<Latin-1>",
            (
                "req",
                "-new",
                "-key",
                "ed-new.pem",
                f"-subj={LATIN1}",
                "-outform",
                "DER",
                "-out",
                "out.der",
            ),
            (SameFile("out.der"),),
            files,
            (UTF8_ARGUMENTS,),
        ),
    ]
    for who, side in WHO:
        for d in UNSIGNABLE:
            out += [
                _case(
                    f"{who} refuses req {d} (refused)",
                    (
                        "req",
                        "-new",
                        "-key",
                        "ec.pem",
                        "-subj",
                        "/CN=x",
                        d,
                        "-out",
                        "x.pem",
                    ),
                    (Fails(side),),
                    files,
                ),
                _case(
                    f"{who} refuses req -x509 {d} (refused)",
                    (
                        "req",
                        "-new",
                        "-x509",
                        "-key",
                        "ec.pem",
                        "-subj",
                        "/CN=x",
                        d,
                        "-out",
                        "x.pem",
                    ),
                    (Fails(side),),
                    files,
                ),
            ]
    skips = (NO_SHA3_ON_30,)
    for d in SHA3:
        sha3: dict[str, Input] = {
            **files,
            f"o{d}.pem": Shared(f"sha3/o{d}.pem"),
            f"o{d}.crt": Shared(f"sha3/o{d}.crt"),
            f"b{d}.crt": Shared(f"sha3/b{d}.crt"),
        }
        new = (
            "req",
            "-new",
            "-key",
            "ec.pem",
            "-subj",
            "/CN=x",
            d,
            "-out",
            "out.pem",
        )
        out += [
            _case(
                f"req {d}: OpenSSL verifies baldssl's",
                new,
                (
                    Succeeds(Side.BALDSSL),
                    OpenSSLAccepts(
                        ["req", "-in", "out.pem", "-verify", "-noout"]
                    ),
                ),
                sha3,
                skips,
            ),
            _case(
                f"req {d}: baldssl verifies OpenSSL's",
                ("req", "-in", f"o{d}.pem", "-verify", "-noout"),
                (Succeeds(Side.BALDSSL),),
                sha3,
                skips,
            ),
            _case(
                f"req {d}: the same signature algorithm",
                new,
                (
                    SameSeenByOpenSSL(
                        ["req", "-in", "out.pem", "-noout", "-text"],
                        ONLY_SIGNATURE_ALGORITHMS,
                    ),
                ),
                sha3,
                skips,
            ),
            _case(
                f"req {d}: -text of OpenSSL's request",
                ("req", "-in", f"o{d}.pem", "-noout", "-text"),
                (BothSucceed(), SameStdout()),
                sha3,
                skips,
            ),
            # The CA's name differs from the request's: a certificate whose
            # issuer is its subject is self-issued.
            _case(
                f"req -x509 {d}: OpenSSL verifies baldssl's",
                (
                    "req",
                    "-new",
                    "-x509",
                    "-key",
                    "ec.pem",
                    "-subj",
                    "/CN=ca",
                    d,
                    "-out",
                    "out.crt",
                ),
                (
                    Succeeds(Side.BALDSSL),
                    OpenSSLAccepts(["verify", "-CAfile", "out.crt", "out.crt"]),
                ),
                sha3,
                skips,
            ),
            _case(
                f"req -x509 {d}: -text of OpenSSL's certificate",
                ("x509", "-in", f"o{d}.crt", "-noout", "-text"),
                (BothSucceed(), SameStdout()),
                sha3,
                skips,
            ),
            _case(
                f"x509 -req {d}: OpenSSL verifies the certificate baldssl "
                "issues",
                (
                    "x509",
                    "-req",
                    "-in",
                    f"o{d}.pem",
                    "-CA",
                    f"b{d}.crt",
                    "-CAkey",
                    "ec.pem",
                    d,
                    "-out",
                    "i.crt",
                ),
                (
                    Succeeds(Side.BALDSSL),
                    OpenSSLAccepts(["verify", "-CAfile", f"b{d}.crt", "i.crt"]),
                ),
                sha3,
                skips,
            ),
        ]
    return out


def cases() -> list[Case]:
    """Every key and subject, then -addext, -days, -newkey and the rest."""
    if not KEYPAIRS.is_file():
        # Without the fixtures, no case can be listed; this one names what
        # is missing, which `make interop` reports before running.
        return [
            Case("fixtures", ("req",), (SameExit(),), files={"keys": KEYPAIRS})
        ]
    out = []
    for n, (curve, _) in enumerate(keys(), 1):
        for s, subject in enumerate(SUBJECTS):
            out += _key_cases(n, curve, s, subject)
    return [
        *out,
        *_addext_cases(),
        *_days_cases(),
        *_serial_cases(),
        *_newkey_cases(),
        *_rsa_cases(),
        *_newkey_rsa_cases(),
        *_last_cases(),
    ]


# The RSA key the setup generates, in PKCS#8 PEM as genpkey writes it, in
# PKCS#1 (`RSA PRIVATE KEY`) and in DER, and the digest options it signs
# with: RSASSA-PKCS1-v1_5 is deterministic, so what both sides sign with
# one key is compared byte for byte.
RSA_KEYS = (
    ("rsa.pem",),
    ("rsa-pkcs1.pem",),
    ("rsa.der", "-keyform", "DER"),
)
RSA_DIGESTS = ((), ("-sha384",), ("-sha3-256",))


def _rsa_cases() -> list[Case]:
    """A request and a self-signed certificate with an RSA key, in each
    form, and with each digest."""
    files: dict[str, Input] = {
        name: Shared(name) for name in ("rsa.pem", "rsa-pkcs1.pem", "rsa.der")
    }
    out = []
    for key in RSA_KEYS:
        for digest in RSA_DIGESTS:
            label = " ".join((*key, *digest))
            signing = ("-key", *key, "-subj", "/CN=x", *digest)
            written = ("-outform", "DER", "-out", "out.der")
            checks = (SameExit(), SameStderr(), SameFile("out.der"))
            out.append(
                _case(
                    f"RSA {label}: request",
                    ("req", "-new", *signing, *written),
                    checks,
                    files,
                )
            )
            out.append(
                _case(
                    f"RSA {label}: self-signed certificate",
                    ("req", "-x509", *signing, *FIXED, *written),
                    checks,
                    files,
                    (NO_DATES_ON_30,),
                )
            )
    return out


# -newkey with an RSA key, which req generates with its steps on standard
# error (`progress_cb`): those runs of lines are masked (`PROGRESS`).
NEWKEY_RSA = (
    "rsa",
    "rsa:1024",
    "1024",
    "RSA:1024",
    "rsa:1024 -pkeyopt rsa_keygen_bits:1536",
    "rsa:1024 -pkeyopt rsa_keygen_pubexp:3",
)
# What req refuses: a size the key generation refuses (below
# RSA_MIN_MODULUS_BITS, which a later -pkeyopt does not save), an option
# the key type refuses, and options the generation refuses. OpenSSL's
# error stack is not compared.
NEWKEY_RSA_REFUSED = (
    "rsa:256",
    "rsa:100 -pkeyopt rsa_keygen_bits:2048",
    "rsa:1024 -pkeyopt rsa_keygen_bits:abc",
    "rsa:1024 -pkeyopt rsa_keygen_primes:9",
    "Rsa:1024 -pkeyopt rsa_keygen_pubexp:4",
)


def _newkey_rsa_cases() -> list[Case]:
    """-newkey with an RSA key: OpenSSL verifies the request, the key is
    the request's, the standard errors agree once the steps are masked,
    and the key file's mode; then what req refuses, by its report."""
    out = []
    for spec in NEWKEY_RSA:
        label = f"-newkey {spec}"
        args = (
            "req",
            "-newkey",
            *spec.split(),
            "-noenc",
            "-subj",
            "/CN=new.example",
            "-out",
            "r.csr",
        )
        out += [
            _case(
                f"{label}: OpenSSL verifies the request",
                args,
                (OpenSSLAccepts(["req", "-in", "r.csr", "-verify", "-noout"]),),
                {},
            ),
            _case(
                f"{label}: the key is the request's",
                args,
                (
                    OpenSSLViewsAgree(
                        ["pkey", "-in", "privkey.pem", "-pubout"],
                        ["req", "-in", "r.csr", "-noout", "-pubkey"],
                    ),
                ),
                {},
            ),
            _case(
                f"{label}: standard error",
                args,
                (SameExit(), SameStderr(PROGRESS, PROGRESS)),
                {},
            ),
            _case(
                f"{label}: key file mode",
                args,
                (SameMode("privkey.pem"),),
                {},
                (NO_FILE_MODES,),
            ),
        ]
    for spec in NEWKEY_RSA_REFUSED:
        out.append(
            _case(
                f"-newkey {spec} (refused)",
                (
                    "req",
                    "-newkey",
                    *spec.split(),
                    "-noenc",
                    "-subj",
                    "/CN=x",
                    "-out",
                    "r.csr",
                ),
                (
                    SameExit(),
                    SameStderr(
                        Compose(PROGRESS, without_error_stack), PROGRESS
                    ),
                ),
                {},
            )
        )
    args = (
        "req",
        "-x509",
        "-newkey",
        "rsa:1024",
        "-noenc",
        "-keyout",
        "ca-key.pem",
        "-subj",
        "/CN=ca.example",
        "-out",
        "ca.pem",
    )
    out.append(
        _case(
            "-x509 -newkey rsa:1024: OpenSSL verifies the certificate",
            args,
            (OpenSSLAccepts(["verify", "-CAfile", "ca.pem", "ca.pem"]),),
            {},
        )
    )
    return out


def setup(s: SuiteSetup) -> None:
    """OpenSSL's requests for every key and subject, with their DER and a
    changed copy; OpenSSL's -addext requests; the keys, request and CA of
    the -days cases; P-384 parameters; a key and request for -verify; an
    ECDSA key, OpenSSL's SHA-3 requests and certificates, and the SHA-3 CA
    certificates baldssl issues."""
    openssl, d = s.pair.openssl, s.directory
    for n, (_, der) in enumerate(keys(), 1):
        k = d / "keys" / str(n)
        k.mkdir(parents=True)
        (k / "key.der").write_bytes(der)
        for i, subject in enumerate(SUBJECTS):
            (k / str(i)).mkdir()
            p = f"keys/{n}/{i}"
            s.run(
                openssl,
                "req",
                "-new",
                "-key",
                f"keys/{n}/key.der",
                "-keyform",
                "DER",
                "-subj",
                subject,
                "-out",
                f"{p}/o.pem",
            )
            s.run(
                openssl,
                "req",
                "-in",
                f"{p}/o.pem",
                "-outform",
                "DER",
                "-out",
                f"{p}/o.der",
            )
            bad = bytearray((d / p / "o.der").read_bytes())
            bad[-1] ^= 1
            (d / p / "bad.der").write_bytes(bytes(bad))
    (d / "ed.der").write_bytes(keys()[first_ed25519() - 1][1])
    s.run(
        openssl,
        "genpkey",
        "-quiet",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        "rsa.pem",
    )
    s.run(
        openssl,
        "pkey",
        "-in",
        "rsa.pem",
        "-traditional",
        "-out",
        "rsa-pkcs1.pem",
    )
    s.run(
        openssl, "pkey", "-in", "rsa.pem", "-outform", "DER", "-out", "rsa.der"
    )
    (d / "addext").mkdir()
    for i, line in enumerate(ADDEXTS):
        s.run(
            openssl,
            "req",
            "-new",
            "-key",
            "ed.der",
            "-keyform",
            "DER",
            "-subj",
            "/CN=x",
            "-addext",
            line,
            "-outform",
            "DER",
            "-out",
            f"addext/{i}.der",
        )
    s.run(
        openssl,
        "req",
        "-new",
        "-key",
        "ed.der",
        "-keyform",
        "DER",
        "-subj",
        "/CN=x",
        "-out",
        "days.csr",
    )
    s.run(openssl, "pkey", "-inform", "DER", "-in", "ed.der", "-out", "ed.pem")
    s.run(
        openssl,
        "req",
        "-x509",
        "-new",
        "-key",
        "ed.pem",
        "-subj",
        "/CN=CA",
        "-days",
        "30",
        "-out",
        "days-ca.pem",
    )
    s.run(openssl, "ecparam", "-name", "secp384r1", "-out", "p384.pem")
    s.run(openssl, "genpkey", "-algorithm", "ed25519", "-out", "ed-new.pem")
    s.run(
        openssl,
        "req",
        "-new",
        "-key",
        "ed-new.pem",
        "-subj",
        "/CN=v.example",
        "-out",
        "v.csr",
    )
    s.run(
        openssl,
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-out",
        "ec.pem",
    )
    if s.pair.line is Line.V3_0:
        return
    (d / "sha3").mkdir()
    for dg in SHA3:
        s.run(
            openssl,
            "req",
            "-new",
            "-key",
            "ec.pem",
            "-subj",
            "/CN=x",
            dg,
            "-out",
            f"sha3/o{dg}.pem",
        )
        s.run(
            openssl,
            "req",
            "-new",
            "-x509",
            "-key",
            "ec.pem",
            "-subj",
            "/CN=ca",
            dg,
            "-out",
            f"sha3/o{dg}.crt",
        )
        s.run(
            s.pair.baldssl,
            "req",
            "-new",
            "-x509",
            "-key",
            "ec.pem",
            "-subj",
            "/CN=ca",
            dg,
            "-out",
            f"sha3/b{dg}.crt",
        )


SUITE = Suite("req", cases, setup)
