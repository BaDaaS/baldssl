"""x509: the same output as OpenSSL for every certificate and every argument
set, OpenSSL reading back what baldssl writes, and the same failures.

The certificates are the ones `certificates` makes with the OpenSSL under
test (the suite's setup), and the fixture certificates
(`tests/fixtures/certs`). A case is named by where its certificate comes
from, `generated/` or `fixtures/`, as both hold certificates of the same
names. Each is read with every argument set of `tests/fixtures/cases.txt`,
as DER, and written as DER; then OpenSSL must read back the DER and PEM
baldssl writes, and verify a generated (self-signed) certificate baldssl
re-encoded.

Where OpenSSL and baldssl both fail, their exit statuses may differ (README,
"Exit codes"), so these cases compare success, not the status.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path

from . import certificates as generator
from .cases import Case, Input, Shared, Suite, SuiteSetup, skip_on
from .checks import (
    AnyOf,
    Check,
    OpenSSLAccepts,
    SameExit,
    SameFile,
    SameSeenByOpenSSL,
    SameStderr,
    SameStdout,
    SameSuccess,
    without_error_stack,
)
from .lines import Line
from .tools import ROOT, SetupError
from .wasi import utf8_skips

FIXTURES = ROOT / "tests" / "fixtures" / "certs"
ARGUMENT_SETS = ROOT / "tests" / "fixtures" / "cases.txt"
CERT = "cert.crt"
CERT_DER = "cert.der"
OUT_DER = "out.der"
OUT_PEM = "out.pem"
# Bytes that are no certificate in any encoding: 300 bytes of SHAKE256
# output, fixed so that a failure can be rerun.
GARBAGE = hashlib.shake_256(b"baldssl interop garbage").digest(300)
BAD_PEM = (
    b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"
)
# Digest names of the default provider, in any case: the fingerprint's
# label is the name as typed.
DIGEST_NAMES = (
    "SHA-256",
    "sha2-256",
    "2.16.840.1.101.3.4.2.1",
    "SSL3-MD5",
    "sha-1",
    "SHA2-512/256",
    "sha512-224",
    "ripemd160",
    "RMD160",
    "sm3",
    "blake2b512",
    "BLAKE2S-256",
)
SAME = (SameSuccess(), SameStdout())

# The options that print the public key, alone and in both orders, and one
# given twice, which prints once, at its last place.
KEY_ARGUMENTS = (
    ("-pubkey",),
    ("-modulus",),
    ("-pubkey", "-modulus"),
    ("-modulus", "-subject", "-pubkey", "-modulus"),
)
# The options that print a hash of a name, every one at once, the two
# spellings of one, which print once, and the hashes and e-mail addresses.
HASH_ARGUMENTS = (
    ("-subject_hash", "-issuer_hash", "-subject_hash_old", "-issuer_hash_old"),
    ("-hash", "-issuer_hash_old", "-subject_hash"),
    ("-ocspid", "-email"),
)
# Subjects whose hashes depend on how names are canonicalized: case and
# spacing, two attributes in one RDN out of DER order, an e-mail address
# (an IA5String), a letter outside ASCII, and no attribute at all.
HASHED_SUBJECTS = {
    "plain": "/C=BE/O=Example Org/CN=example.com",
    "spaced": "/C=be/O=  example   ORG /CN=EXAMPLE.com",
    "multi": "/O=Zed+CN=alpha/OU=x",
    "email": "/emailAddress=Me@Example.COM/CN=x",
    "accent": "/CN=\u00c9lan \u00c9t\u00e9",
    "empty": "/",
}
# E-mail addresses in the subject and the subjectAltName, none in the order
# of its bytes, and some given twice.
EMAIL_SUBJECT = "/emailAddress=q@x/CN=y/emailAddress=b@x/emailAddress=q@x"
EMAIL_NAMES = "subjectAltName=email:z@x,DNS:d,email:b@x,email:a@x,email:z@x"
EMAILS = "names/emails.crt"
EMAILS_SORTED = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0 sorts the addresses before each search for a "
    "duplicate (crypto/stack/stack.c); baldssl keeps their order, as 3.5 "
    "and later",
)
# A certificate of a P-256 key whose point is compressed, made by `setup`.
COMPRESSED = "keys/compressed.crt"
# The same certificate with an x-coordinate of 2^256 - 1, above p, which
# no point of P-256 has.
OFF_CURVE = "keys/off-curve.der"
# The offsets of -checkend, against a certificate valid for ten years from
# the run (`COMPRESSED`), all years away from its bounds, so that the time
# between the two runs does not matter: within the validity, after its end,
# before its start, past the year 9999, and where adding the time wraps.
END_OFFSETS = (
    "0",
    "3600",
    "0x10",
    "010",
    "-0",
    "400000000",
    "-100000000",
    "9000000000000",
    "-9000000000000",
    "9223372036854775807",
    "-9223372036854775808",
)
# Offsets OpenSSL does not read, each with its report.
BAD_OFFSETS = ("", "abc", "1x", "09", "0xg", "9223372036854775808")
# An uncompressed point is 04 || x || y, a compressed one 02 or 03 || x: the
# length of x on P-256, and what comes before the point in the key: a BIT
# STRING of 34 bytes, none of its last bits unused.
P256_COORDINATE = 32
COMPRESSED_POINT_HEADER = b"\x03\x22\x00"
# -dateopt: each format, in any case, before and after the dates it
# applies to, the last one winning, and -text, which it leaves alone.
DATE_ARGUMENTS = (
    ("-dateopt", "iso_8601", "-dates"),
    ("-startdate", "-dateopt", "ISO_8601", "-enddate"),
    ("-dateopt", "iso_8601", "-dateopt", "Rfc_822", "-dates"),
    ("-dateopt", "iso_8601", "-text"),
)
# Validities whose times print differently: UTCTime on both sides of 2000,
# GeneralizedTime with and without a fraction of a second, and a year below
# 1000, which ISO 8601 pads with spaces (`%4d` in `crypto/asn1/a_time.c`).
TIMES = {
    "utc": (b"200305080910Z", b"500305080910Z"),
    "generalized": (b"19500101000000Z", b"20491231235959Z"),
    "fraction": (b"20500305080910Z", b"20501231235959.25Z"),
    "extremes": (b"09990305080910Z", b"99991231235959.123456789Z"),
}
BAD_DATE_FORMATS = ("bogus", "", "rfc822", "iso_8601 ")
# The DER tags of a SEQUENCE, a UTCTime and a GeneralizedTime (X.680, 8.4).
SEQUENCE, UTC_TIME, GENERALIZED_TIME = 0x30, 0x17, 0x18
# The length of a UTCTime's contents: YYMMDDHHMMSSZ (RFC 5280, 4.1.2.5.1).
UTC_TIME_LENGTH = 13
# A context-specific constructed tag 0: the version of a TBSCertificate.
EXPLICIT_VERSION = 0xA0


# A certificate for host names (one a wildcard), IP addresses and an e-mail
# address, and one whose only identities are in its subject, for
# -checkhost, -checkemail and -checkip.
IDENTITY_NAMES = (
    "subjectAltName=DNS:example.com,DNS:*.example.org,IP:192.0.2.1,"
    "IP:2001:db8::1,email:User@Example.COM"
)
IDENTITIES = "identity/names.crt"
SUBJECT_IDENTITIES = "identity/subject.crt"
SUBJECT_ONLY = "/CN=client.example/emailAddress=user@example.com"
# The arguments of the identity checks on `IDENTITIES`: matches and
# mismatches of each kind, an IP address with leading zeros (read by 3.0
# only) and one that is no address (said to match by OpenSSL's bug in
# 3.0 to 4.0),
# values OpenSSL 4 refuses, the three at once, an empty host, a repeated
# option, the place of the lines among the other outputs, and -checkend,
# which skips them.
IDENTITY_ARGUMENTS = (
    ("-noout", "-checkhost", "example.com"),
    ("-noout", "-checkhost", "EXAMPLE.COM"),
    ("-noout", "-checkhost", "a.example.org"),
    ("-noout", "-checkhost", "a.b.example.org"),
    ("-noout", "-checkhost", ".example.org"),
    ("-noout", "-checkhost", "other.example"),
    ("-noout", "-checkhost", "192.0.2.1"),
    ("-noout", "-checkip", "192.0.2.1"),
    ("-noout", "-checkip", "2001:DB8:0:0:0:0:0:1"),
    ("-noout", "-checkip", "::ffff:192.0.2.1"),
    ("-noout", "-checkip", "192.0.2.9"),
    ("-noout", "-checkip", "192.000.2.1"),
    ("-noout", "-checkip", "not-an-ip"),
    ("-noout", "-checkemail", "User@example.com"),
    ("-noout", "-checkemail", "user@example.com"),
    ("-noout", "-checkhost", "a"),
    ("-noout", "-checkhost", "*.example.org"),
    ("-noout", "-checkemail", "user"),
    ("-noout", "-checkhost", ""),
    (
        "-noout",
        *("-checkhost", "other.example", "-checkemail", "a@b.example"),
        *("-checkip", "192.0.2.9"),
    ),
    ("-noout", "-checkhost", "example.com", "-checkip", "192.0.2.1"),
    ("-noout", "-checkhost", "first.example", "-checkhost", "example.com"),
    ("-subject", "-checkhost", "example.com"),
    ("-subject", "-checkhost", "other.example"),
    ("-checkhost", "example.com"),
    ("-noout", "-checkend", "0", "-checkhost", "other.example"),
)
# On `SUBJECT_IDENTITIES`: the subject is consulted up to 4.0, not in 4.1.
SUBJECT_ARGUMENTS = (
    ("-noout", "-checkhost", "client.example"),
    ("-noout", "-checkemail", "user@example.com"),
)
# A certificate with an `SmtpUTF8Mailbox` name and `SUBJECT_ONLY`, and one
# with a mailbox before a Latin-1 `rfc822Name`, asked the same addresses.
MAILBOX_IDENTITIES = "identity/mailbox.crt"
LATIN1_IDENTITIES = "identity/latin1.crt"
MAILBOX_ARGUMENTS = tuple(
    ("-noout", "-checkemail", query) for query in generator.MAILBOX_QUERIES
)


def generated() -> list[str]:
    """The names of the certificates `certificates` makes, sorted: its
    list is the one source."""
    return generator.names()


def argument_sets() -> list[tuple[str, tuple[str, ...]]]:
    """The argument sets of `cases.txt`: `<name>|<arguments>` per line,
    `#` comments and blank lines skipped."""
    out = []
    for line in ARGUMENT_SETS.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, _, args = line.partition("|")
        out.append((name, tuple(args.split())))
    return out


def certificates() -> list[tuple[str, str, Path | Shared]]:
    """Each certificate: where it comes from, its name, and the input."""
    out: list[tuple[str, str, Path | Shared]] = [
        ("generated", n, Shared(f"generated/{n}.crt")) for n in generated()
    ]
    out += [("fixtures", p.stem, p) for p in sorted(FIXTURES.glob("*.crt"))]
    return out


def setup(s: SuiteSetup) -> None:
    """Makes the generated certificates with the OpenSSL under test, and
    the DER form of every certificate, with OpenSSL."""
    made_in = s.directory / "generated"
    openssl = s.pair.openssl.command[0]
    made = generator.Generator(openssl, made_in)
    failures = made.make(generator.CERTIFICATES)
    if failures:
        raise SetupError("".join(f.report() for f in failures))
    for source, name, cert in certificates():
        path = cert if isinstance(cert, Path) else s.directory / cert.name
        (s.directory / "der" / source).mkdir(parents=True, exist_ok=True)
        args = ["x509", "-in", str(path), "-outform", "DER"]
        der = s.directory / "der" / source / f"{name}.der"
        s.openssl(*args, "-out", str(der))
    _make_keys(s)
    _make_names(s)
    _make_times(s)
    _make_identities(s)


def off_curve(der: bytes) -> bytes:
    """The certificate `der`, of a compressed P-256 point, with every byte
    of its x-coordinate 0xff."""
    head, header, tail = der.partition(COMPRESSED_POINT_HEADER)
    if not header:
        raise SetupError("no compressed P-256 point in the certificate")
    sign, rest = tail[:1], tail[1 + P256_COORDINATE :]
    return head + header + sign + b"\xff" * P256_COORDINATE + rest


def der_element(data: bytes, i: int) -> tuple[int, int]:
    """Where the contents of the DER element at `i` start and end in
    `data`: its length is one byte, or 0x80 plus the number of big-endian
    length bytes that follow (X.690, 8.1.3)."""
    length = data[i + 1]
    start = i + 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[start : start + n], "big")
        start += n
    return start, start + length


def der_tlv(tag: int, contents: bytes) -> bytes:
    """The DER element of `tag` and `contents`, its length in the shortest
    form (X.690, 10.1)."""
    n = len(contents)
    if n < 0x80:
        return bytes([tag, n]) + contents
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + contents


def der_time(text: bytes) -> bytes:
    """A UTCTime of 13 characters, a GeneralizedTime otherwise."""
    tag = UTC_TIME if len(text) == UTC_TIME_LENGTH else GENERALIZED_TIME
    return der_tlv(tag, text)


def with_validity(der: bytes, not_before: bytes, not_after: bytes) -> bytes:
    """The certificate `der` with its validity replaced, and its signature
    kept: printing does not check it."""
    certificate, certificate_end = der_element(der, 0)
    tbs, tbs_end = der_element(der, certificate)
    fields = []
    i = tbs
    while i < tbs_end:
        _, end = der_element(der, i)
        fields.append(der[i:end])
        i = end
    validity = 4 if fields[0][0] == EXPLICIT_VERSION else 3
    fields[validity] = der_tlv(
        SEQUENCE, der_time(not_before) + der_time(not_after)
    )
    rest = der[tbs_end:certificate_end]
    return der_tlv(SEQUENCE, der_tlv(SEQUENCE, b"".join(fields)) + rest)


def _make_times(s: SuiteSetup) -> None:
    """Makes a certificate of each validity of `TIMES`."""
    base = (s.directory / "keys" / "compressed.der").read_bytes()
    times = s.directory / "times"
    times.mkdir(exist_ok=True)
    for name, (not_before, not_after) in TIMES.items():
        der = with_validity(base, not_before, not_after)
        (times / f"{name}.der").write_bytes(der)


def _make_keys(s: SuiteSetup) -> None:
    """Makes `COMPRESSED` and `OFF_CURVE`."""
    compressed = s.directory / COMPRESSED
    compressed.parent.mkdir(exist_ok=True)
    whole = str(compressed.with_suffix(".whole.key"))
    key = str(compressed.with_suffix(".key"))
    s.openssl(
        *("ecparam", "-name", "prime256v1", "-genkey", "-noout"),
        *("-out", whole),
    )
    # `ecparam -genkey` writes the point uncompressed, whatever -conv_form.
    s.openssl("ec", "-in", whole, "-conv_form", "compressed", "-out", key)
    s.openssl(
        *("req", "-x509", "-key", key, "-subj", "/CN=Compressed"),
        *("-days", "3650", "-out", str(compressed)),
    )
    der = s.directory / "keys" / "compressed.der"
    s.openssl(
        *("x509", "-in", str(compressed), "-outform", "DER"),
        *("-out", str(der)),
    )
    (s.directory / OFF_CURVE).write_bytes(off_curve(der.read_bytes()))


def _make_names(s: SuiteSetup) -> None:
    """Makes a certificate for each of `HASHED_SUBJECTS`."""
    names = s.directory / "names"
    names.mkdir(exist_ok=True)
    key = str(names / "key.pem")
    s.openssl("genpkey", "-algorithm", "ED25519", "-out", key)
    for name, subject in HASHED_SUBJECTS.items():
        s.openssl(
            *("req", "-x509", "-key", key, "-utf8", "-multivalue-rdn"),
            *("-subj", subject, "-days", "30"),
            *("-out", str(names / f"{name}.crt")),
        )
    s.openssl(
        *("req", "-x509", "-key", key, "-subj", EMAIL_SUBJECT),
        *("-addext", EMAIL_NAMES, "-days", "30"),
        *("-out", str(s.directory / EMAILS)),
    )


def _make_identities(s: SuiteSetup) -> None:
    """Makes `IDENTITIES`, `SUBJECT_IDENTITIES`, `MAILBOX_IDENTITIES` and
    `LATIN1_IDENTITIES`."""
    identity = s.directory / "identity"
    identity.mkdir(exist_ok=True)
    key = str(identity / "key.pem")
    s.openssl("genpkey", "-algorithm", "ED25519", "-out", key)
    s.openssl(
        *("req", "-x509", "-key", key, "-subj", "/CN=names"),
        *("-addext", IDENTITY_NAMES, "-days", "30"),
        *("-out", str(s.directory / IDENTITIES)),
    )
    s.openssl(
        *("req", "-x509", "-key", key, "-subj", SUBJECT_ONLY, "-days", "30"),
        *("-out", str(s.directory / SUBJECT_IDENTITIES)),
    )
    for subject, names, out in (
        (SUBJECT_ONLY, generator.MAILBOX_NAMES, MAILBOX_IDENTITIES),
        ("/CN=latin1", generator.LATIN1_AFTER_MAILBOX, LATIN1_IDENTITIES),
    ):
        s.openssl(
            *("req", "-x509", "-key", key, "-subj", subject, "-days", "30"),
            *("-addext", names, "-out", str(s.directory / out)),
        )


def identity_cases() -> list[Case]:
    """-checkhost, -checkemail and -checkip: the lines, the exit status and
    what OpenSSL 4.1 prints on standard error."""
    checks = (
        SameExit(),
        SameStdout(),
        SameStderr(openssl=without_error_stack),
    )
    return [
        Case(
            f"identity/{name} {' '.join(args)!r}",
            ("x509", "-in", CERT, *args),
            checks,
            files={CERT: Shared(cert)},
            skips=utf8_skips(args),
        )
        for name, cert, sets in (
            ("names", IDENTITIES, IDENTITY_ARGUMENTS),
            ("subject", SUBJECT_IDENTITIES, SUBJECT_ARGUMENTS),
            ("mailbox", MAILBOX_IDENTITIES, MAILBOX_ARGUMENTS),
            ("latin1", LATIN1_IDENTITIES, MAILBOX_ARGUMENTS),
        )
        for args in sets
    ]


def _verifies(pem: str) -> Check:
    """OpenSSL verifies the self-signed certificate `pem` against itself,
    as a full chain or, where it is not a CA, as a partial one."""
    return AnyOf(
        OpenSSLAccepts(["verify", "-CAfile", pem, pem]),
        OpenSSLAccepts(["verify", "-partial_chain", "-CAfile", pem, pem]),
    )


def _certificate_cases(source: str, name: str, cert: Input) -> list[Case]:
    der: Input = Shared(f"der/{source}/{name}.der")
    files = {CERT: cert, CERT_DER: der}
    prefix = f"{source}/{name}"
    out = [
        Case(
            f"{prefix}/{case}", ("x509", "-in", CERT, *args), SAME, files=files
        )
        for case, args in argument_sets()
    ]
    out += _printing_cases(
        prefix, cert, (*KEY_ARGUMENTS, *HASH_ARGUMENTS, *DATE_ARGUMENTS)
    )
    out += [
        Case(
            f"{prefix}/der-explicit",
            ("x509", "-in", CERT_DER, "-inform", "DER", "-noout", "-text"),
            SAME,
            files=files,
        ),
        Case(
            f"{prefix}/der-detect",
            ("x509", "-in", CERT_DER, "-noout", "-text"),
            SAME,
            files=files,
        ),
        Case(
            f"{prefix}/to-der",
            ("x509", "-in", CERT, "-outform", "DER"),
            SAME,
            files=files,
        ),
        # The reverse direction: baldssl's DER is OpenSSL's, byte for byte,
        # and OpenSSL reads it back to the same; baldssl's PEM of the DER
        # reads back to the same DER.
        Case(
            f"{prefix}/reverse-der",
            ("x509", "-in", CERT, "-outform", "DER", "-out", OUT_DER),
            (
                SameExit(),
                SameFile(OUT_DER),
                SameSeenByOpenSSL(
                    [
                        "x509",
                        "-in",
                        OUT_DER,
                        "-inform",
                        "DER",
                        "-outform",
                        "DER",
                    ]
                ),
            ),
            files=files,
        ),
        Case(
            f"{prefix}/reverse-pem",
            ("x509", "-in", CERT_DER, "-out", OUT_PEM),
            (
                SameExit(),
                SameSeenByOpenSSL(["x509", "-in", OUT_PEM, "-outform", "DER"]),
            ),
            files=files,
        ),
    ]
    if source == "generated":
        out.append(
            Case(
                f"{prefix}/verify",
                ("x509", "-in", CERT_DER, "-out", OUT_PEM),
                (SameExit(), _verifies(OUT_PEM)),
                files=files,
            )
        )
    return out


def _printing_cases(
    prefix: str, cert: Input, argument_sets: Sequence[tuple[str, ...]]
) -> list[Case]:
    """What `cert` prints, by each of `argument_sets`."""
    return [
        Case(
            f"{prefix}/{' '.join(args)}",
            ("x509", "-in", CERT, "-noout", *args),
            SAME,
            files={CERT: cert},
        )
        for args in argument_sets
    ]


def end_cases() -> list[Case]:
    """-checkend: every offset, its place among the other outputs, and the
    values refused."""
    files: dict[str, Input] = {CERT: Shared(COMPRESSED)}
    same = (SameExit(), SameStdout())
    report = SameStderr(openssl=without_error_stack)
    return [
        *(
            Case(
                f"checkend {offset}",
                ("x509", "-in", CERT, "-noout", "-checkend", offset),
                same,
                files=files,
            )
            for offset in END_OFFSETS
        ),
        *(
            Case(
                f"checkend {' '.join(args)}",
                ("x509", "-in", CERT, *args),
                same,
                files=files,
            )
            for args in (
                ("-checkend", "0", "-subject"),
                ("-checkend", "400000000", "-subject"),
                ("-checkend", "0", "-checkend", "400000000"),
            )
        ),
        Case(
            "checkend -out",
            ("x509", "-in", CERT, "-checkend", "400000000", "-out", OUT_PEM),
            (*same, SameFile(OUT_PEM)),
            files=files,
        ),
        *(
            Case(
                f"err/checkend {offset!r}",
                ("x509", "-in", CERT, "-noout", "-checkend", offset),
                (*same, report),
                files=files,
            )
            for offset in BAD_OFFSETS
        ),
    ]


def cases() -> list[Case]:
    """Every certificate's cases, then the fingerprints and the error
    paths."""
    if not ARGUMENT_SETS.is_file():
        # Without the fixtures, no case can be listed; this one names what
        # is missing, which `make interop` reports before running.
        return [
            Case("fixtures", ("x509",), SAME, files={"cases": ARGUMENT_SETS})
        ]
    out = []
    for source, name, cert in certificates():
        out += _certificate_cases(source, name, cert)
    first: dict[str, Input] = {CERT: Shared(f"generated/{generated()[0]}.crt")}
    for d in DIGEST_NAMES:
        out.append(
            Case(
                f"fingerprint -{d}",
                ("x509", "-in", CERT, "-noout", "-fingerprint", f"-{d}"),
                SAME,
                files=first,
            )
        )
    out += _printing_cases("compressed", Shared(COMPRESSED), KEY_ARGUMENTS)
    for name in HASHED_SUBJECTS:
        subject = Shared(f"names/{name}.crt")
        out += _printing_cases(f"names/{name}", subject, HASH_ARGUMENTS)
    out.append(
        Case(
            "names/emails -email",
            ("x509", "-in", CERT, "-noout", "-email"),
            SAME,
            files={CERT: Shared(EMAILS)},
            skips=(EMAILS_SORTED,),
        )
    )
    for name in TIMES:
        time = Shared(f"times/{name}.der")
        out += _printing_cases(
            f"times/{name}", time, (("-dates",), *DATE_ARGUMENTS)
        )
    out += [
        Case(
            f"err/dateopt {value!r}",
            ("x509", "-in", CERT, "-noout", "-dateopt", value, "-dates"),
            (SameExit(), SameStdout(), SameStderr()),
            files=first,
        )
        for value in BAD_DATE_FORMATS
    ]
    out += end_cases()
    out += identity_cases()
    out += [
        Case(
            f"err/off-curve {option}",
            ("x509", "-in", CERT_DER, "-noout", "-subject", option),
            (SameExit(), SameStdout(), SameStderr(openssl=without_error_stack)),
            files={CERT_DER: Shared(OFF_CURVE)},
        )
        for option in ("-pubkey", "-modulus")
    ]
    out += [
        Case(
            "err/missing", ("x509", "-in", "does-not-exist.pem", "-noout"), SAME
        ),
        Case(
            "err/garbage",
            ("x509", "-in", "garbage.bin", "-noout"),
            SAME,
            files={"garbage.bin": GARBAGE},
        ),
        Case(
            "err/badpem",
            ("x509", "-in", "badpem.pem", "-noout"),
            SAME,
            files={"badpem.pem": BAD_PEM},
        ),
        Case(
            "err/unknown-option",
            ("x509", "-in", CERT, "-no-such-option"),
            SAME,
            files=first,
            skips=(
                skip_on(
                    Line.V3_0,
                    reason="OpenSSL 3.0 ignores unknown options",
                ),
            ),
        ),
        Case(
            "err/extra-arg", ("x509", "-in", CERT, "extra"), SAME, files=first
        ),
        Case("err/missing-value", ("x509", "-in"), SAME),
    ]
    return out


SUITE = Suite("x509", cases, setup)
