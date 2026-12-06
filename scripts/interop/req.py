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

from .cases import Case, Input, Shared, Skip, Suite, SuiteSetup, skip_on
from .checks import (
    Check,
    Context,
    Mismatch,
    Side,
    any_of,
    both_succeed,
    compose,
    drop_lines,
    fails,
    files_agree,
    first_lines,
    openssl_accepts,
    openssl_views_agree,
    prints,
    same_exit,
    same_file,
    same_file_or_none,
    same_mode,
    same_seen_by_openssl,
    same_stderr,
    same_stdout,
    succeeds,
)
from .lines import Line
from .observe import Observation, run
from .tools import ROOT, SetupError, Tool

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
NEWKEYS = (
    "ec -pkeyopt ec_paramgen_curve:P-256",
    "ec -pkeyopt ec_paramgen_curve:secp384r1",
    "ec -pkeyopt ec_paramgen_curve:P-521",
    "ec:p384.pem",
    "ed25519",
)
# ECDSA with MD5, SHA-512/224 or SHA-512/256 has no algorithm identifier
# (RFC 3279 and RFC 5758 name SHA-1 and SHA-224 to SHA-512 only).
UNSIGNABLE = ("-md5", "-sha512-224", "-sha512-256")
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
ONLY_SIGNATURE_ALGORITHMS = drop_lines(SIGNATURE_ALGORITHM)
"""The lines naming a signature algorithm: a line filter, dropping those
that do not."""
FIRST_REPORT_LINE = compose(
    drop_lines(re.compile(rb".*:error:")), first_lines(1)
)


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


class SameValidity:
    """Both wrote the certificate `der` (DER), and OpenSSL's validity is
    baldssl's, or a second longer (`race_allows`)."""

    def __init__(self, der: str) -> None:
        self.view = [
            "x509",
            "-in",
            der,
            "-inform",
            "DER",
            "-noout",
            "-startdate",
            "-enddate",
        ]

    def length(self, ctx: Context, side: Observation) -> int | None:
        """The validity of what `side` wrote, in seconds: negative where
        notAfter precedes notBefore (3.0's x509 takes -days -1); None if
        OpenSSL cannot read it."""
        v = run(ctx.pair.openssl, self.view, side.cwd, b"", ctx.timeout_s)
        try:
            return int(validity(v.stdout)) if v.exit == 0 else None
        except ValueError:
            return None

    def holds(
        self, ctx: Context, o: Observation, b: Observation
    ) -> Mismatch | None:
        """None when the validities agree as `race_allows` says, else why
        not."""
        seconds = []
        for who, side in (("OpenSSL", o), ("baldssl", b)):
            n = self.length(ctx, side)
            if n is None:
                return Mismatch(
                    f"openssl {' '.join(self.view)} fails on what {who} wrote"
                )
            seconds.append(n)
        if race_allows(seconds[0], seconds[1]):
            return None
        return Mismatch(
            "validity differs",
            str(seconds[0]).encode(),
            str(seconds[1]).encode(),
        )


def same_validity(der: str) -> Check:
    """The check of `SameValidity`."""
    return Check(
        f"same validity of {der}, OpenSSL's a second longer at most",
        SameValidity(der).holds,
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
                succeeds(Side.BALDSSL),
                openssl_accepts(["req", "-in", "out.pem", "-verify", "-noout"]),
            ),
            files,
        ),
        _case(
            f"{label}: baldssl verifies OpenSSL's",
            ("req", "-in", "o.pem", "-verify", "-noout"),
            (succeeds(Side.BALDSSL),),
            files,
        ),
    ]
    if ed:
        out += [
            _case(
                f"{label}: identical",
                (*new, "-out", "out.pem"),
                (same_file("out.pem"),),
                files,
            ),
            # Ed25519 fixes its hash: a digest option changes nothing.
            # OpenSSL's request without the option is the reference the
            # check reads, so it is an input though no argument names it.
            Case(
                f"{label}: -sha384 ignored",
                (*new, "-sha384", "-out", "out.pem"),
                (files_agree(Side.BALDSSL, "out.pem", "o.pem"),),
                files={n: files[n] for n in ("key.der", "o.pem")},
            ),
        ]
    else:
        out.append(
            _case(
                f"{label}: subject and key",
                (*new, "-out", "out.pem"),
                (
                    same_seen_by_openssl(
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
                (both_succeed(), same_stdout()),
                files,
            )
        )
    out.append(
        _case(
            f"{label}: -inform DER",
            ("req", "-in", "o.der", "-inform", "DER"),
            (both_succeed(), same_stdout()),
            files,
        )
    )
    changed = ("req", "-in", "bad.der", "-inform", "DER", "-verify", "-noout")
    out += [
        _case(
            label,
            changed,
            (prints(Side.OPENSSL, re.compile(rb"verify failure")),),
            files,
            (VERIFY_FAILURE_30,),
        ),
        _case(
            f"{label}: OpenSSL refuses a changed request (refused)",
            changed,
            (fails(Side.OPENSSL),),
            files,
            (EXITS_ON_FAILURE,),
        ),
        _case(
            f"{label}: baldssl refuses a changed request (refused)",
            changed,
            (fails(Side.BALDSSL),),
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
                succeeds(Side.BALDSSL),
                openssl_accepts(["verify", "-CAfile", "out.pem", "out.pem"]),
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
                (same_file("out.pem"),),
                files,
                skips,
            ),
            _case(
                f"{label}: -x509 -text",
                (*x509, *FIXED, "-text", "-noout"),
                (both_succeed(), same_stdout()),
                files,
                skips,
            ),
        ]
    else:
        out.append(
            _case(
                f"{label}: certificate fields",
                (*x509, *FIXED, "-out", "out.pem"),
                (same_seen_by_openssl(["x509", "-in", "out.pem", *FIELDS]),),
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
                (same_file("out.der"),),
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
                (both_succeed(), same_stdout()),
                {f"addext{i}.der": Shared(f"addext/{i}.der")},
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
            (same_file("out.der"),),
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
                    (fails(side),),
                    files,
                )
            )
    for line in TWICE:
        out.append(
            _case(
                f"-addext {line}: twice",
                (*new, "-addext", line, "-outform", "DER", "-out", "out.der"),
                (same_exit(), same_file_or_none("out.der")),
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
                (fails(side),),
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
        same_exit(),
        same_stderr(FIRST_REPORT_LINE, FIRST_REPORT_LINE),
        any_of(fails(Side.OPENSSL), same_validity("out.der")),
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
                (
                    openssl_accepts(
                        ["req", "-in", "r.csr", "-verify", "-noout"]
                    ),
                ),
                files,
            ),
            _case(
                f"{label}: the key is the request's",
                args,
                (
                    openssl_views_agree(
                        ["pkey", "-in", "privkey.pem", "-pubout"],
                        ["req", "-in", "r.csr", "-noout", "-pubkey"],
                    ),
                ),
                files,
            ),
            _case(f"{label}: standard error", args, (same_stderr(),), files),
            _case(
                f"{label}: key file mode",
                args,
                (same_mode("privkey.pem"),),
                files,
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
            (openssl_accepts(["verify", "-CAfile", "ca.pem", "ca.pem"]),),
            {},
        ),
        _case(
            "-x509 -newkey: the key is the certificate's",
            args,
            (
                openssl_views_agree(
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
                (fails(side),),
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
        _case("-verify: standard output", verify, (same_stdout(),), files),
        _case("-verify: standard error", verify, (same_stderr(),), files),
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
            (same_file("out.der"),),
            files,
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
                    (fails(side),),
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
                    (fails(side),),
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
                    succeeds(Side.BALDSSL),
                    openssl_accepts(
                        ["req", "-in", "out.pem", "-verify", "-noout"]
                    ),
                ),
                sha3,
                skips,
            ),
            _case(
                f"req {d}: baldssl verifies OpenSSL's",
                ("req", "-in", f"o{d}.pem", "-verify", "-noout"),
                (succeeds(Side.BALDSSL),),
                sha3,
                skips,
            ),
            _case(
                f"req {d}: the same signature algorithm",
                new,
                (
                    same_seen_by_openssl(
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
                (both_succeed(), same_stdout()),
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
                    succeeds(Side.BALDSSL),
                    openssl_accepts(
                        ["verify", "-CAfile", "out.crt", "out.crt"]
                    ),
                ),
                sha3,
                skips,
            ),
            _case(
                f"req -x509 {d}: -text of OpenSSL's certificate",
                ("x509", "-in", f"o{d}.crt", "-noout", "-text"),
                (both_succeed(), same_stdout()),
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
                    succeeds(Side.BALDSSL),
                    openssl_accepts(
                        ["verify", "-CAfile", f"b{d}.crt", "i.crt"]
                    ),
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
            Case("fixtures", ("req",), (same_exit(),), files={"keys": KEYPAIRS})
        ]
    out = []
    for n, (curve, _) in enumerate(keys(), 1):
        for s, subject in enumerate(SUBJECTS):
            out += _key_cases(n, curve, s, subject)
    return [
        *out,
        *_addext_cases(),
        *_days_cases(),
        *_newkey_cases(),
        *_last_cases(),
    ]


def _run(s: SuiteSetup, tool: Tool, *args: str) -> None:
    o = run(tool, list(args), s.directory, b"", s.timeout_s)
    if o.exit != 0:
        raise SetupError(
            f"{tool.name} {' '.join(args)} failed:\n"
            + o.stderr.decode(errors="replace")
        )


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
            _run(
                s,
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
            _run(
                s,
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
    (d / "addext").mkdir()
    for i, line in enumerate(ADDEXTS):
        _run(
            s,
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
    _run(
        s,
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
    _run(
        s, openssl, "pkey", "-inform", "DER", "-in", "ed.der", "-out", "ed.pem"
    )
    _run(
        s,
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
    _run(s, openssl, "ecparam", "-name", "secp384r1", "-out", "p384.pem")
    _run(s, openssl, "genpkey", "-algorithm", "ed25519", "-out", "ed-new.pem")
    _run(
        s,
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
    _run(
        s,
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
        _run(
            s,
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
        _run(
            s,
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
        _run(
            s,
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
