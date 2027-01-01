"""verify: the same verdict, output and report as OpenSSL for certificate
chains the OpenSSL under test issues (the suite's setup).

- Valid chains: a root and an intermediate on one key, leaves on every key
  of `tests/fixtures/keys/keypairs.txt`, for four roots.
- Failures, on an Ed25519 chain (its signatures are deterministic): a
  missing intermediate, an untrusted root, dates, a bad signature, an
  issuer that is no CA or cannot sign certificates, a path too long, an
  unhandled critical extension, and an extension given twice.
- `-attime` around the bounds of every certificate of the chain, at the
  ends of the years 0 to 9999 and past them, in each spelling OpenSSL reads
  numbers in, and the values it refuses.
- RSA chains, for each hash and for RSASSA-PSS's parameters, the weak hashes
  included, which OpenSSL accepts as its security level is not set by
  default; RSA and EC mixed; and roots of one name on keys of three types,
  of which a certificate's issuer is the one its signature algorithm fits.
- Files that do not load.
- Name constraints: intermediates and roots constrained on each kind of
  name, over leaves whose names are inside, outside, or not comparable.

The report compared is standard error up to the line that says
verification failed, without OpenSSL's error stack, which it prints after
it or after a file it could not load. Cases where 4.1's x509 refuses a
certificate it verifies against itself compare x509's exit status and
output.
"""

from __future__ import annotations

import base64
import calendar
import random
import re
import time
from dataclasses import dataclass

from .arguments import Arg, Value
from .cases import (
    Case,
    Input,
    Link,
    Shared,
    Skip,
    Suite,
    SuiteSetup,
    skip_on,
)
from .certificates import (
    LATIN1_AFTER_MAILBOX,
    MAILBOX_NAMES,
    MAILBOX_QUERIES,
    name_hash,
)
from .checks import (
    Compose,
    SameExit,
    SameStderr,
    SameStdout,
    ThroughFirst,
    without_error_stack,
)
from .lines import Line
from .tools import ROOT
from .wasi import utf8_skips

KEYPAIRS = ROOT / "tests" / "fixtures" / "keys" / "keypairs.txt"

# The report: standard error through the line saying verification failed;
# on OpenSSL's side, without its error stack (removed after).
FAILED = re.compile(rb"verification failed")
REPORT_OPENSSL = Compose(ThroughFirst(FAILED), without_error_stack)
REPORT_BALDSSL = ThroughFirst(FAILED)
SAME = (
    SameExit(),
    SameStdout(),
    SameStderr(REPORT_OPENSSL, REPORT_BALDSSL),
)

# The configurations certificates are issued with.
CONFIGS = {
    "ca.cnf": b"basicConstraints=critical,CA:TRUE\n"
    b"keyUsage=keyCertSign,cRLSign\n",
    "ca0.cnf": b"basicConstraints=critical,CA:TRUE,pathlen:0\n",
    "leaf.cnf": b"basicConstraints=CA:FALSE\n",
    "noks.cnf": b"basicConstraints=critical,CA:TRUE\n"
    b"keyUsage=digitalSignature\n",
    "crit.cnf": b"basicConstraints=CA:FALSE\n1.2.3.4=critical,DER:0500\n",
    "noid.cnf": b"basicConstraints=CA:FALSE\n"
    b"subjectKeyIdentifier=none\nauthorityKeyIdentifier=none\n",
    "dup.cnf": b"1.2.3.4=DER:0500\n1.2.3.5=DER:0500\n",
    "identity.cnf": b"basicConstraints=CA:FALSE\n"
    b"subjectAltName=DNS:example.com,DNS:*.example.org,IP:192.0.2.1,"
    b"IP:2001:db8::1,email:User@Example.COM\n",
    "mailbox.cnf": b"basicConstraints=CA:FALSE\n"
    + f"{MAILBOX_NAMES}\n".encode(),
    "latin1.cnf": b"basicConstraints=CA:FALSE\n"
    + f"{LATIN1_AFTER_MAILBOX}\n".encode(),
}
# Name constraints. Each constrained CA is issued by `root.pem` with
# `ca.cnf` and one `nameConstraints`; a DER value writes what the
# configuration cannot: a `minimum` of 1, a `maximum`, a `minimum` of 0
# written out, and empty bases.
CA_EXTENSIONS = CONFIGS["ca.cnf"]
NC_CONSTRAINTS = {
    "dns": "permitted;DNS:example.com",
    "dns-dot": "permitted;DNS:.example.com",
    "dns-excl": "permitted;DNS:example.com,excluded;DNS:bad.example.com",
    "email": "permitted;email:example.com",
    "email-local": "permitted;email:user@example.com",
    "email-dot": "permitted;email:.example.com",
    "email-at": "permitted;email:@example.com",
    "uri": "permitted;URI:example.com",
    "uri-dot": "permitted;URI:.example.com",
    "ip": "permitted;IP:192.0.2.0/255.255.255.0",
    "ip-excl": "excluded;IP:192.0.2.128/255.255.255.128",
    "ip6": "permitted;IP:2001:db8::/ffff:ffff::",
    "dir": "permitted;dirName:nc_dir\n[nc_dir]\nC=XX\nO=Example",
    "other": "permitted;otherName:1.2.3.4;UTF8:x",
    "rid": "permitted;RID:1.2.3.4",
    "min": "critical,DER:3014a0123010820b6578616d706c652e636f6d800101",
    "max": "critical,DER:3014a0123010820b6578616d706c652e636f6d810105",
    "min0": "critical,DER:3014a0123010820b6578616d706c652e636f6d800100",
    "dns-empty": "critical,DER:3006a00430028200",
    "dns-empty-excl": "critical,DER:3006a10430028200",
    "uri-empty": "critical,DER:3006a00430028600",
}
# The subject and the subjectAltName of each leaf.
NC_LEAVES = {
    "www": ("/CN=leaf", "DNS:www.example.com"),
    "apex": ("/CN=leaf", "DNS:example.com"),
    "upper": ("/CN=leaf", "DNS:WWW.EXAMPLE.COM"),
    "glued": ("/CN=leaf", "DNS:wwwexample.com"),
    "bad": ("/CN=leaf", "DNS:x.bad.example.com"),
    "other": ("/CN=leaf", "DNS:other.test"),
    "two": ("/CN=leaf", "DNS:www.example.com,DNS:other.test"),
    "mail": ("/CN=leaf", "email:user@example.com"),
    "mail-sub": ("/CN=leaf", "email:user@sub.example.com"),
    "mail-other": ("/CN=leaf", "email:other@example.com"),
    "mail-case": ("/CN=leaf", "email:user@EXAMPLE.com"),
    "mail-noat": ("/CN=leaf", "email:user.example.com"),
    "subject-mail": ("/CN=leaf/emailAddress=user@example.com", None),
    "subject-mail-out": ("/CN=leaf/emailAddress=user@other.test", None),
    "uri": ("/CN=leaf", "URI:http://example.com/"),
    "uri-user": ("/CN=leaf", "URI:https://user@www.example.com:8443/p?q#f"),
    "uri-noscheme": ("/CN=leaf", "URI:example.com"),
    "uri-bigport": ("/CN=leaf", "URI:http://example.com:99999/"),
    "uri-wrapport": ("/CN=leaf", "URI:http://example.com:4294967296/"),
    "uri-colon": ("/CN=leaf", "URI:http://example.com:/"),
    "uri-path": ("/CN=leaf", "URI:http://example.com/a:b"),
    "uri-v6": ("/CN=leaf", "URI:http://[2001:db8::1]/"),
    "uri-nohost": ("/CN=leaf", "URI:http:///x"),
    "ip": ("/CN=leaf", "IP:192.0.2.5"),
    "ip-high": ("/CN=leaf", "IP:192.0.2.200"),
    "ip-out": ("/CN=leaf", "IP:198.51.100.1"),
    "ip6": ("/CN=leaf", "IP:2001:db8::1"),
    "dir-in": ("/C=XX/O=Example/CN=leaf", None),
    "dir-out": ("/C=XX/O=Other/CN=leaf", None),
    "dir-case": ("/C=xx/O=EXAMPLE/CN=leaf", None),
    "othername": ("/CN=leaf", "otherName:1.2.3.4;UTF8:x"),
    "othername-5": ("/CN=leaf", "otherName:1.2.3.5;UTF8:x"),
    "rid": ("/CN=leaf", "RID:1.2.3.4"),
    "cn-in": ("/CN=www.example.com", None),
    "cn-out": ("/CN=other.test", None),
    "cn-out-dns": ("/CN=other.test", "DNS:www.example.com"),
    "cn-out-mail": ("/CN=other.test", "email:user@example.com"),
    "cn-one-label": ("/CN=localhost", None),
    "cn-two-dots": ("/CN=a..test", None),
}
# The pairs verified: a constrained CA (`nc-<name>.pem`) and a leaf under
# it (`nc-<name>-<leaf>.pem`).
NC_CASES = (
    *(("dns", leaf) for leaf in ("www", "apex", "upper", "glued", "other")),
    *(("dns", leaf) for leaf in ("two", "mail", "uri", "ip", "dir-in")),
    *(("dns", leaf) for leaf in ("cn-in", "cn-out", "cn-out-dns")),
    *(("dns", leaf) for leaf in ("cn-out-mail", "cn-one-label")),
    ("dns", "cn-two-dots"),
    *(("dns-dot", leaf) for leaf in ("www", "apex", "glued")),
    *(("dns-excl", leaf) for leaf in ("www", "bad", "other")),
    *(("email", leaf) for leaf in ("mail", "mail-sub", "mail-case")),
    *(("email", leaf) for leaf in ("mail-noat", "subject-mail")),
    *(("email", leaf) for leaf in ("subject-mail-out", "www")),
    *(("email-local", leaf) for leaf in ("mail", "mail-other", "mail-case")),
    *(("email-dot", leaf) for leaf in ("mail", "mail-sub")),
    *(("email-at", leaf) for leaf in ("mail", "mail-sub")),
    *(("uri", leaf) for leaf in ("uri", "uri-user", "uri-noscheme")),
    *(("uri", leaf) for leaf in ("uri-bigport", "uri-wrapport")),
    *(("uri", leaf) for leaf in ("uri-colon", "uri-path", "uri-v6")),
    ("uri", "uri-nohost"),
    *(("uri-dot", leaf) for leaf in ("uri", "uri-user")),
    *(("ip", leaf) for leaf in ("ip", "ip-high", "ip-out", "ip6")),
    *(("ip-excl", leaf) for leaf in ("ip", "ip-high")),
    *(("ip6", leaf) for leaf in ("ip6", "ip")),
    *(("dir", leaf) for leaf in ("dir-in", "dir-out", "dir-case", "www")),
    *(("other", leaf) for leaf in ("othername", "othername-5", "www")),
    *(("rid", leaf) for leaf in ("rid", "www")),
    *(("min", leaf) for leaf in ("www", "mail")),
    ("max", "www"),
    ("min0", "www"),
    *(("dns-empty", leaf) for leaf in ("www", "cn-out")),
    ("dns-empty-excl", "www"),
    *(("uri-empty", leaf) for leaf in ("uri", "uri-nohost")),
)
# A root constrained to `dirName` C=XX, O=Example (a PrintableString and a
# UTF8String, in DER), with an intermediate
# inside and one outside, each over a leaf inside; and a root constrained
# to example.com over a leaf outside.
NC_ROOT_DIR = (
    "critical,DER:"
    "3027a0253023a421301f310b30090603550406130258583110300e06"
    "0355040a0c074578616d706c65"
)
# More names times more subtrees than OpenSSL compares (`NAME_CHECK_MAX`,
# 2^20): 1000 subtrees over a leaf of 1100 names.
NC_MANY_SUBTREES = 1000
NC_MANY_NAMES = 1100


def nc_file(ca: str, leaf: str | None = None) -> str:
    """The file of a constrained CA, or of a leaf under it."""
    return f"nc-{ca}.pem" if leaf is None else f"nc-{ca}-{leaf}.pem"


# The leaves of -verify_hostname, -verify_email and -verify_ip: one for the
# names of `identity.cnf`, one whose identities are only in its subject.
IDENTITY_LEAF = "identity.pem"
SUBJECT_LEAF = "subject-identity.pem"
SUBJECT_IDENTITIES = "/CN=client.example/emailAddress=user@example.com"
# The identities asked of `IDENTITY_LEAF`: matches and mismatches of each
# kind, values OpenSSL 4 refuses, an empty host and email, IP addresses
# with leading zeros (read by 3.0 only), IPv4-mapped and invalid, repeated
# options (the last wins), and two mismatches (the first is reported).
IDENTITY_ARGUMENTS = (
    ("-verify_hostname", "example.com"),
    ("-verify_hostname", "EXAMPLE.COM"),
    ("-verify_hostname", "a.example.org"),
    ("-verify_hostname", ".example.org"),
    ("-verify_hostname", "other.example"),
    ("-verify_hostname", "a"),
    ("-verify_hostname", "*.example.org"),
    ("-verify_hostname", ""),
    ("-verify_hostname", "x", "-verify_hostname", "example.com"),
    ("-verify_hostname", "example.com", "-verify_hostname", "other.test"),
    ("-verify_email", "User@example.com"),
    ("-verify_email", "user@example.com"),
    ("-verify_email", "user"),
    ("-verify_email", ""),
    ("-verify_ip", "192.0.2.1"),
    ("-verify_ip", "2001:DB8:0:0:0:0:0:1"),
    ("-verify_ip", "192.0.2.9"),
    ("-verify_ip", "::ffff:192.0.2.1"),
    ("-verify_ip", "192.000.2.1"),
    ("-verify_ip", "not-an-ip"),
    ("-verify_ip", "192.0.2.9", "-verify_ip", "192.0.2.1"),
    ("-verify_hostname", "other.example", "-verify_ip", "192.0.2.9"),
)
# On `SUBJECT_LEAF`: the subject is consulted up to 4.0, not in 4.1.
SUBJECT_ARGUMENTS = (
    ("-verify_hostname", "client.example"),
    ("-verify_email", "user@example.com"),
)
# A leaf with an `SmtpUTF8Mailbox` name and the subject of `SUBJECT_LEAF`,
# and one with a mailbox before a Latin-1 `rfc822Name`, asked the same
# addresses.
MAILBOX_LEAF = "mailbox-identity.pem"
LATIN1_LEAF = "latin1-identity.pem"
MAILBOX_ARGUMENTS = tuple(("-verify_email", query) for query in MAILBOX_QUERIES)
# The keys roots are made on: each root's intermediate is on the next key.
ROOTS = (1, 5, 9, 13)
# How long the certificates the setup makes are valid.
DAYS = "30"
# The OIDs 1.2.3.5 and 1.2.3.4 in DER, to give a certificate two
# extensions of one type after OpenSSL wrote it with two types.
OID_1235 = bytes.fromhex("06032a0305")
OID_1234 = bytes.fromhex("06032a0304")
# The largest serial `-set_serial` gets, as Bash's $RANDOM gives.
MAX_SERIAL = 32767

NOT_ON_30 = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0 cannot set notBefore and notAfter of a certificate "
    "it issues (-not_before, -not_after)",
)
# Certificates whose bounds -attime is tried around, in the failures' chain.
CHAIN = ("root.pem", "mid.pem", "leaf.pem")
# -attime values around the year bounds, and the largest and smallest
# 64-bit numbers.
ATTIMES = (
    "0",
    "-1",
    "-62167219200",
    "-62167219201",
    "253402300799",
    "253402300800",
    "9223372036854775807",
    "-9223372036854775808",
)
# The leaf's notBefore plus a minute, in each spelling OpenSSL reads.
SPELLINGS = (("hex", "0x{:x}"), ("octal", "0{:o}"), ("signed", " +{}"))
MINUTE = 60
REFUSED_ATTIMES = (
    "abc",
    "12x",
    "",
    "5 ",
    "08",
    "-08",
    "0x",
    "0X1g",
    "99999999999999999999",
)
# Around RFC 5280's notAfter of 99991231235959Z, "no well-defined
# expiration date" (section 4.1.2.5).
FOREVER_ATTIMES = (
    "253402300798",
    "253402300799",
    "253402300800",
    "9223372036854775807",
)


@dataclass(frozen=True)
class RsaSignature:
    """How an RSA chain is signed: the hash, and RSASSA-PSS's `-sigopt`s,
    none for PKCS#1 v1.5."""

    md: str
    sigopts: tuple[str, ...] = ()

    def arguments(self) -> tuple[str, ...]:
        """The options x509 signs with."""
        return (
            f"-{self.md}",
            *(w for o in self.sigopts for w in ("-sigopt", o)),
        )

    def label(self) -> str:
        """The chain's name."""
        return " ".join(("RSA", self.md, *self.arguments()[1:]))


PSS = "rsa_padding_mode:pss"
# The chains. With SHA-512/256, which OpenSSL pairs with RSA from 4.1 only
# (crypto/objects/obj_xref.txt), the lines before find no issuer.
RSA_SIGNATURES = (
    RsaSignature("sha256"),
    RsaSignature("sha384"),
    RsaSignature("sha512"),
    RsaSignature("sha224"),
    RsaSignature("sha1"),
    RsaSignature("md5"),
    RsaSignature("ripemd160"),
    RsaSignature("sha3-256"),
    RsaSignature("sha512-224"),
    RsaSignature("sha512-256"),
    RsaSignature("sha1", (PSS,)),
    RsaSignature("sha256", (PSS, "rsa_pss_saltlen:32")),
    RsaSignature("sha384", (PSS, "rsa_pss_saltlen:digest")),
    RsaSignature("sha256", (PSS, "rsa_pss_saltlen:max")),
    RsaSignature("sha256", (PSS, "rsa_mgf1_md:sha1")),
)
# The RSA chain the mixed chains and the corrupted signature use: the last.
LAST_RSA = len(RSA_SIGNATURES) - 1
# Roots of one name, by key type: the directory's key file of each. What
# each issued has no key identifiers, so that only its signature algorithm
# tells its issuer from the others.
NAMESAKES = ("rsa", "ec", "ed25519")


def keys() -> list[bytes]:
    """The PKCS#8 DER of each key of keypairs.txt."""
    return [
        bytes.fromhex(line.split()[-1])
        for line in KEYPAIRS.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]


def ed25519() -> int:
    """The number (from 1) of the first Ed25519 key."""
    lines = [
        line
        for line in KEYPAIRS.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    return next(
        i for i, line in enumerate(lines, 1) if line.startswith("ED25519")
    )


def _case(
    name: str, *args: Arg, files: dict[str, Input], skips: tuple[Skip, ...] = ()
) -> Case:
    needed = {n: v for n, v in files.items() if n in args}
    return Case(name, ("verify", *args), SAME, files=needed, skips=skips)


def _shared(*names: str) -> dict[str, Input]:
    return {n: Shared(n) for n in names}


def cases() -> list[Case]:
    """The valid chains, the failures, -attime, and files that do not
    load."""
    if not KEYPAIRS.is_file():
        # Without the fixtures, no case can be listed; this one names what
        # is missing, which `make interop` reports before running.
        return [Case("fixtures", ("verify",), SAME, files={"keys": KEYPAIRS})]
    count = len(keys())
    out = []
    for i in ROOTS:
        files = _shared(f"root{i}.pem", f"mid{i}.pem", f"both{i}.pem")
        for j in range(1, count + 1):
            leaf = f"leaf{i}-{j}.pem"
            out.append(
                _case(
                    f"root {i} leaf {j}",
                    *(
                        "-CAfile",
                        f"root{i}.pem",
                        "-untrusted",
                        f"mid{i}.pem",
                        leaf,
                    ),
                    files={**files, **_shared(leaf)},
                )
            )
        out.append(
            _case(
                f"root {i}, both trusted",
                *("-CAfile", f"both{i}.pem", f"leaf{i}-{count}.pem"),
                files={**files, **_shared(f"leaf{i}-{count}.pem")},
            )
        )
    files = _shared(
        "root.pem",
        "mid.pem",
        "leaf.pem",
        "future.pem",
        "old.pem",
        "oldmid.pem",
        "under-old.pem",
        "bad.der",
        "notca.pem",
        "under-notca.pem",
        "noks.pem",
        "under-noks.pem",
        "mid0.pem",
        "mid1.pem",
        "deep.pem",
        "crit.pem",
        "dup-root.pem",
        "dup-leaf.der",
        "forever.pem",
    )
    files |= {"garbage.txt": b"not a certificate\n", "empty.pem": b""}
    chain = ("-CAfile", "root.pem", "-untrusted", "mid.pem")
    out += [
        _case("valid", *chain, "leaf.pem", files=files),
        _case(
            "missing intermediate",
            "-CAfile",
            "root.pem",
            "leaf.pem",
            files=files,
        ),
        _case(
            "untrusted root",
            "-untrusted",
            "mid.pem",
            "-untrusted",
            "root.pem",
            "leaf.pem",
            files=files,
        ),
        _case(
            "trusted intermediate only",
            "-CAfile",
            "mid.pem",
            "leaf.pem",
            files=files,
        ),
        _case("untrusted self-signed", "root.pem", files=files),
        _case(
            "two files",
            "-CAfile",
            "root.pem",
            "root.pem",
            "mid.pem",
            files=files,
        ),
        _case(
            "not yet valid",
            *chain,
            "future.pem",
            files=files,
            skips=(NOT_ON_30,),
        ),
        _case("expired", *chain, "old.pem", files=files, skips=(NOT_ON_30,)),
        _case(
            "expired intermediate",
            *(
                "-CAfile",
                "root.pem",
                "-untrusted",
                "oldmid.pem",
                "under-old.pem",
            ),
            files=files,
            skips=(NOT_ON_30,),
        ),
        _case("bad signature", *chain, "bad.der", files=files),
        _case(
            "issuer not a CA",
            *(
                "-CAfile",
                "root.pem",
                "-untrusted",
                "notca.pem",
                "under-notca.pem",
            ),
            files=files,
        ),
        _case(
            "issuer without keyCertSign",
            *(
                "-CAfile",
                "root.pem",
                "-untrusted",
                "noks.pem",
                "under-noks.pem",
            ),
            files=files,
        ),
        _case(
            "path length exceeded",
            *(
                "-CAfile",
                "root.pem",
                "-untrusted",
                "mid0.pem",
                "-untrusted",
                "mid1.pem",
                "deep.pem",
            ),
            files=files,
        ),
        _case("unhandled critical extension", *chain, "crit.pem", files=files),
        _case(
            "duplicate extension, trusted root",
            *("-CAfile", "dup-root.pem", "dup-root.pem"),
            files=files,
        ),
        _case("duplicate extension, leaf", *chain, "dup-leaf.der", files=files),
    ]
    # OpenSSL 4.1's x509 verifies the certificate it writes against itself
    # (check_cert_might_be_valid in apps/lib/apps.c), and refuses these,
    # after the printing options, with the error on its output.
    for f in ("dup-root", "dup-leaf", "leaf"):
        for args in ("-noout -subject", "-subject -outform DER", "-noout"):
            out.append(
                Case(
                    f"x509 {f} {args}",
                    (
                        "x509",
                        "-in",
                        f"{f}.der",
                        "-inform",
                        "DER",
                        *args.split(),
                    ),
                    (SameExit(), SameStdout()),
                    files=_shared(f"{f}.der"),
                )
            )
    # -attime around the bounds of every certificate of the chain (OpenSSL 3
    # counts a certificate expired at its notAfter, OpenSSL 4 includes it).
    for cert in CHAIN:
        for bound in ("startdate", "enddate"):
            for offset in (-1, 0, 1):
                out.append(
                    _case(
                        f"-attime {cert} {bound} {offset:+d}",
                        "-attime",
                        Value(f"{cert} {bound}", offset),
                        *chain,
                        "leaf.pem",
                        files=files,
                    )
                )
    for at in ATTIMES:
        out.append(
            _case(
                f"-attime '{at}'",
                "-attime",
                at,
                *chain,
                "leaf.pem",
                files=files,
            )
        )
    for spelling, form in SPELLINGS:
        out.append(
            _case(
                f"-attime 'leaf startdate +60, {spelling}'",
                "-attime",
                Value("leaf.pem startdate", MINUTE, form),
                *chain,
                "leaf.pem",
                files=files,
            )
        )
    for at in REFUSED_ATTIMES:
        out.append(
            _case(
                f"-attime refuses '{at}'",
                "-attime",
                at,
                "-CAfile",
                "root.pem",
                "leaf.pem",
                files=files,
            )
        )
    out.append(
        _case(
            "-attime given twice",
            *("-attime", "0", "-attime"),
            Value("leaf.pem startdate", MINUTE),
            *chain,
            "leaf.pem",
            files=files,
        )
    )
    # A notAfter of 99991231235959Z: OpenSSL 4 never expires it.
    for at in FOREVER_ATTIMES:
        out.append(
            _case(
                f"-attime {at}, no well-defined expiration",
                *("-attime", at, "-CAfile", "forever.pem", "forever.pem"),
                files=files,
                skips=(NOT_ON_30,),
            )
        )
    # Files that do not load: a certificate to verify is reported and the
    # others verified; intermediates (loaded when their option is read) and
    # trust anchors (loaded after) end the command.
    out += [
        _case(
            "load: missing target",
            "-CAfile",
            "root.pem",
            "missing.pem",
            files=files,
        ),
        _case(
            "load: garbage target",
            "-CAfile",
            "root.pem",
            "garbage.txt",
            files=files,
        ),
        _case(
            "load: empty target",
            "-CAfile",
            "root.pem",
            "empty.pem",
            files=files,
        ),
        _case(
            "load: one of several",
            *chain,
            *("missing.pem", "garbage.txt", "leaf.pem"),
            files=files,
        ),
        _case(
            "load: missing untrusted",
            "-CAfile",
            "root.pem",
            "-untrusted",
            "missing.pem",
            "leaf.pem",
            files=files,
        ),
        _case(
            "load: garbage untrusted",
            "-CAfile",
            "root.pem",
            "-untrusted",
            "garbage.txt",
            "leaf.pem",
            files=files,
        ),
        _case(
            "load: empty untrusted",
            "-CAfile",
            "root.pem",
            "-untrusted",
            "empty.pem",
            "leaf.pem",
            files=files,
        ),
        _case(
            "load: missing CAfile",
            "-CAfile",
            "missing.pem",
            "leaf.pem",
            files=files,
        ),
        _case(
            "load: garbage CAfile",
            "-CAfile",
            "garbage.txt",
            "leaf.pem",
            files=files,
        ),
        _case(
            "load: empty CAfile",
            "-CAfile",
            "empty.pem",
            "leaf.pem",
            files=files,
        ),
        _case(
            "load: untrusted before CAfile",
            *(
                "-CAfile",
                "missing.pem",
                "-untrusted",
                "missing.pem",
                "leaf.pem",
            ),
            files=files,
        ),
    ]
    out += rsa_cases()
    out += identity_cases()
    out += order_cases()
    out += capath_cases()
    out += ca_file_cases()
    out += name_constraint_cases()
    return out


def name_constraint_cases() -> list[Case]:
    """Each constrained CA over its leaves, and the constrained roots."""
    out = [
        _case(
            f"name constraints {ca} {leaf}",
            *(
                "-CAfile",
                "root.pem",
                "-untrusted",
                nc_file(ca),
                nc_file(ca, leaf),
            ),
            files=_shared("root.pem", nc_file(ca), nc_file(ca, leaf)),
        )
        for ca, leaf in NC_CASES
    ]
    for name, args in (
        (
            "root dir inside",
            ("-untrusted", "nc-mid-in.pem", "nc-root-dir-leaf.pem"),
        ),
        (
            "root dir outside",
            ("-untrusted", "nc-mid-out.pem", "nc-root-dir-leaf-out.pem"),
        ),
    ):
        out.append(
            _case(
                f"name constraints {name}",
                *("-CAfile", "nc-root-dir.pem", *args),
                files=_shared("nc-root-dir.pem", *args[1::2]),
            )
        )
    out.append(
        _case(
            "name constraints root dns outside",
            *("-CAfile", "nc-root-dns.pem", "nc-root-dns-leaf.pem"),
            files=_shared("nc-root-dns.pem", "nc-root-dns-leaf.pem"),
        )
    )
    for name, bundle in (
        ("self-issued", "nc-self-chain.pem"),
        ("intermediate outside", "nc-outmid-chain.pem"),
    ):
        leaf = bundle.replace("-chain", "-leaf")
        out.append(
            _case(
                f"name constraints {name}",
                *("-CAfile", "root.pem", "-untrusted", bundle, leaf),
                files=_shared("root.pem", bundle, leaf),
            )
        )
    out.append(
        _case(
            "name constraints too many",
            *("-CAfile", "root.pem", "-untrusted", "nc-many.pem"),
            "nc-many-leaf.pem",
            files=_shared("root.pem", "nc-many.pem", "nc-many-leaf.pem"),
        )
    )
    return out


def identity_cases() -> list[Case]:
    """-verify_hostname, -verify_email and -verify_ip on the leaves made
    for them, below `root.pem` and `mid.pem`."""
    files = _shared(
        *("root.pem", "mid.pem", IDENTITY_LEAF, SUBJECT_LEAF),
        *(MAILBOX_LEAF, LATIN1_LEAF),
    )
    chain = ("-CAfile", "root.pem", "-untrusted", "mid.pem")
    return [
        _case(
            f"identity {leaf} {' '.join(args)!r}",
            *chain,
            *args,
            leaf,
            files=files,
            skips=utf8_skips(args),
        )
        for leaf, sets in (
            (IDENTITY_LEAF, IDENTITY_ARGUMENTS),
            (SUBJECT_LEAF, SUBJECT_ARGUMENTS),
            (MAILBOX_LEAF, MAILBOX_ARGUMENTS),
            (LATIN1_LEAF, MAILBOX_ARGUMENTS),
        )
        for args in sets
    ]


# Options applied as they are read, as `verify_main`'s `opt_next` loop
# applies them: a value refused (an IP address that does not read, from
# OpenSSL 4 a host name that does not validate), an untrusted file that
# does not load or an -attime that does not read ends the command before a
# later unknown option or a missing value is seen; an unknown option first
# ends it before them.
ORDER_ARGUMENTS = (
    ("-verify_ip", "not-an-ip", "-unknown"),
    ("-verify_ip", "not-an-ip", "-CAfile"),
    ("-verify_hostname", "a", "-unknown"),
    ("-untrusted", "missing.pem", "-unknown"),
    ("-attime", "x", "-unknown"),
    ("-unknown", "-verify_ip", "not-an-ip"),
)


# -CApath: the directory `certs`, filed by the hash of each subject as
# `openssl rehash` files it, and `empty`, a directory with no certificate.
CAPATH = "certs"
EMPTY = "empty"
ROOT_FILE = f"{CAPATH}/{name_hash('Root')}"
MID_FILE = f"{CAPATH}/{name_hash('Mid')}"
# A PEM block whose base64 does not decode, which ends the file it is in
# whatever its label.
BROKEN_BLOCK = b"-----BEGIN X-----\nZm9\n-----END X-----\n"
# The chain to verify, its intermediate given.
WITH_MID = ("-untrusted", "mid.pem", "leaf.pem")


@dataclass(frozen=True)
class CaPath:
    """A -CApath case: its name, the files of its directory, and the
    arguments after `-CApath certs`."""

    name: str
    directory: dict[str, Input]
    args: tuple[str, ...] = WITH_MID


ROOT_PEM = Shared("root.pem")
CAPATH_CASES = (
    CaPath("the root", {f"{ROOT_FILE}.0": ROOT_PEM}),
    CaPath(
        "the root after a broken link",
        {f"{ROOT_FILE}.0": Link("missing.pem"), f"{ROOT_FILE}.1": ROOT_PEM},
    ),
    CaPath("the root after a missing number", {f"{ROOT_FILE}.1": ROOT_PEM}),
    CaPath(
        "the root after a file with no certificate",
        {f"{ROOT_FILE}.0": b"not a certificate\n", f"{ROOT_FILE}.1": ROOT_PEM},
    ),
    CaPath(
        "the root after a directory",
        {f"{ROOT_FILE}.0/x": b"", f"{ROOT_FILE}.1": ROOT_PEM},
    ),
    CaPath(
        "the root before a broken block",
        {f"{ROOT_FILE}.0": Shared("root-then-broken.pem")},
    ),
    CaPath(
        "the root after a broken block",
        {f"{ROOT_FILE}.0": Shared("broken-then-root.pem")},
    ),
    CaPath("the root in DER", {f"{ROOT_FILE}.0": Shared("root.der")}),
    CaPath(
        "a namesake of the root, then the root",
        {
            f"{ROOT_FILE}.0": Shared("root-other.pem"),
            f"{ROOT_FILE}.1": ROOT_PEM,
        },
    ),
    CaPath(
        "the root and the intermediate",
        {f"{ROOT_FILE}.0": ROOT_PEM, f"{MID_FILE}.0": Shared("mid.pem")},
        ("leaf.pem",),
    ),
    CaPath(
        "the root and the intermediate, three certificates",
        {f"{ROOT_FILE}.0": ROOT_PEM, f"{MID_FILE}.0": Shared("mid.pem")},
        ("leaf.pem", "mid.pem", "root.pem"),
    ),
    CaPath(
        "the root, which verifies itself",
        {f"{ROOT_FILE}.0": ROOT_PEM},
        ("root.pem",),
    ),
    CaPath(
        "the root, and a namesake in -CAfile",
        {f"{ROOT_FILE}.0": ROOT_PEM},
        ("-CAfile", "root-other.pem", *WITH_MID),
    ),
    CaPath(
        "the root, and the root in -CAfile",
        {f"{ROOT_FILE}.0": ROOT_PEM},
        ("-CAfile", "root.pem", *WITH_MID),
    ),
    CaPath("nothing", {f"{CAPATH}/x": b""}),
    CaPath(
        "the root, then an empty directory last",
        {f"{ROOT_FILE}.0": ROOT_PEM, f"{EMPTY}/x": b""},
        ("-CApath", EMPTY, *WITH_MID),
    ),
    CaPath(
        "the root, the directory spelled otherwise",
        {f"{ROOT_FILE}.0": ROOT_PEM, f"{EMPTY}/x": b""},
        ("-CApath", f"{EMPTY}/../{CAPATH}/", *WITH_MID),
    ),
    CaPath("a file", {f"{CAPATH}/x": b""}, ("-CApath", "leaf.pem", *WITH_MID)),
    CaPath(
        "a missing directory",
        {f"{CAPATH}/x": b""},
        ("-CApath", "missing", *WITH_MID),
    ),
    CaPath(
        "a list of directories",
        {f"{ROOT_FILE}.0": ROOT_PEM},
        ("-CApath", f"{CAPATH}:{CAPATH}", *WITH_MID),
    ),
)
"""The -CApath cases. The directory is consulted for a name no anchor
has: numbering stops at the first missing number, a broken link, a
directory and a file that does not load are passed over, a file gives
the certificates before the first block that fails, DER gives nothing,
and what was loaded stays for the next certificate. A value that is not a
directory, a list among them, is refused as the option is read."""


def capath_cases() -> list[Case]:
    """`verify -CApath certs`, with the files of each `CaPath`."""
    shared = _shared("root.pem", "mid.pem", "leaf.pem", "root-other.pem")
    out = []
    for c in CAPATH_CASES:
        args = ("-CApath", CAPATH, *c.args)
        files = {n: v for n, v in shared.items() if n in args}
        out.append(
            Case(
                f"capath {c.name}",
                ("verify", *args),
                SAME,
                files={**files, **c.directory},
            )
        )
    return out


def capath_files(o: _Issuer, days: tuple[str, str]) -> None:
    """The files of the -CApath cases: the root in DER, the root before and
    after a broken block, and a self-signed namesake of the root on another
    key."""
    d = o.s.directory
    o.openssl("x509", "-in", "root.pem", "-outform", "DER", "-out", "root.der")
    root = (d / "root.pem").read_bytes()
    (d / "root-then-broken.pem").write_bytes(root + BROKEN_BLOCK)
    (d / "broken-then-root.pem").write_bytes(BROKEN_BLOCK + root)
    o.openssl(
        "genpkey",
        "-quiet",
        "-algorithm",
        "ED25519",
        "-outform",
        "DER",
        "-out",
        "kother.der",
    )
    o.root("kother.der", "/CN=Root", "root-other.pem", *days)


# Two -CAfile: `verify_main` keeps the last (`CAfile = opt_arg()`), so an
# earlier one is neither loaded nor trusted, and only a missing last one is
# reported.
CA_FILE_ARGUMENTS = (
    ("-CAfile", "root1.pem", "-CAfile", "root.pem"),
    ("-CAfile", "root.pem", "-CAfile", "root1.pem"),
    ("-CAfile", "missing.pem", "-CAfile", "root.pem"),
    ("-CAfile", "root.pem", "-CAfile", "missing.pem"),
)


def ca_file_cases() -> list[Case]:
    """The chain of `leaf.pem` with each pair of `CA_FILE_ARGUMENTS`."""
    files = _shared("root.pem", "root1.pem", "mid.pem", "leaf.pem")
    return [
        _case(f"cafile {' '.join(args)!r}", *args, *WITH_MID, files=files)
        for args in CA_FILE_ARGUMENTS
    ]


def order_cases() -> list[Case]:
    """Options that end the command at their place on the line."""
    return [
        _case(f"order {' '.join(args)!r}", *args, files={})
        for args in ORDER_ARGUMENTS
    ]


def rsa_cases() -> list[Case]:
    """The RSA chains, the mixed ones, and the corrupted signature."""
    out = []
    for i, signature in enumerate(RSA_SIGNATURES):
        mid, leaf = f"rmid-{i}.pem", f"rleaf-{i}.pem"
        out.append(
            _case(
                signature.label(),
                *("-CAfile", "rroot.pem", "-untrusted", mid, leaf),
                files=_shared("rroot.pem", mid, leaf),
            )
        )
    mid = f"rmid-{LAST_RSA}.pem"
    out += [
        _case(
            "RSA mid, EC leaf",
            *("-CAfile", "rroot.pem", "-untrusted", mid, "ecleaf.pem"),
            files=_shared("rroot.pem", mid, "ecleaf.pem"),
        ),
        _case(
            "EC root, RSA leaf",
            *("-CAfile", "ecroot.pem", "rsa-under-ec.pem"),
            files=_shared("ecroot.pem", "rsa-under-ec.pem"),
        ),
        _case(
            "RSA bad signature",
            *("-CAfile", "rroot.pem", "-untrusted", mid, "rbad.der"),
            files=_shared("rroot.pem", mid, "rbad.der"),
        ),
    ]
    for issuer in NAMESAKES:
        leaf = f"same-{issuer}-leaf.pem"
        for trusted in (*NAMESAKES, "all"):
            root = f"same-{trusted}.pem"
            out.append(
                _case(
                    f"issued by the {issuer} namesake, {trusted} trusted",
                    *("-CAfile", root, leaf),
                    files=_shared(root, leaf),
                )
            )
    return out


class _Issuer:
    """Runs the OpenSSL under test in the suite's directory."""

    def __init__(self, s: SuiteSetup) -> None:
        self.s = s
        # Serials as the Bash drew them: random, below 2^15.
        self.serials = random.Random()  # noqa: S311 - a serial, not a secret

    def openssl(self, *args: str) -> bytes:
        """Runs the OpenSSL under test with `args` in the suite's
        directory."""
        return self.s.openssl(*args)

    def root(self, key: str, subject: str, out: str, *extra: str) -> None:
        """A self-signed certificate on `key`."""
        self.openssl(
            "req",
            "-x509",
            "-new",
            "-key",
            key,
            "-keyform",
            "DER",
            "-subj",
            subject,
            *extra,
            "-out",
            out,
        )

    def issue(
        self,
        key: str,
        subject: str,
        ca: str,
        ca_key: str,
        out: str,
        *extra: str,
    ) -> None:
        """A certificate for `key`, issued by `ca` with `ca_key`."""
        self.openssl(
            "req",
            "-new",
            "-key",
            key,
            "-keyform",
            "DER",
            "-subj",
            subject,
            "-out",
            "req.csr",
        )
        self.openssl(
            "x509",
            "-req",
            "-in",
            "req.csr",
            "-CA",
            ca,
            "-CAkey",
            ca_key,
            "-CAkeyform",
            "DER",
            "-set_serial",
            str(self.serials.randint(0, MAX_SERIAL)),
            *extra,
            "-out",
            out,
        )

    def epoch(self, cert: str, bound: str) -> int:
        """A bound of `cert` (`startdate` or `enddate`), in seconds since
        1970, as `openssl x509 -noout -startdate` prints it in GMT."""
        printed = self.openssl("x509", "-in", cert, "-noout", f"-{bound}")
        value = printed.decode().split("=", 1)[1].split()
        parsed = time.strptime(" ".join(value[:4]), "%b %d %H:%M:%S %Y")
        return calendar.timegm(parsed)


def setup(s: SuiteSetup) -> None:
    """Issues every chain the cases verify, with the OpenSSL under test,
    and records the bounds of the failures' chain for -attime."""
    o = _Issuer(s)
    d = s.directory
    for name, content in CONFIGS.items():
        (d / name).write_bytes(content)
    for n, der in enumerate(keys(), 1):
        (d / f"k{n}.der").write_bytes(der)
    days = ("-days", DAYS)
    for i in ROOTS:
        o.root(f"k{i}.der", f"/CN=Root {i}", f"root{i}.pem", *days)
        o.issue(
            f"k{i + 1}.der",
            f"/CN=Mid {i}",
            f"root{i}.pem",
            f"k{i}.der",
            f"mid{i}.pem",
            *days,
            "-extfile",
            "ca.cnf",
        )
        for j in range(1, len(keys()) + 1):
            o.issue(
                f"k{j}.der",
                f"/CN=Leaf {j}",
                f"mid{i}.pem",
                f"k{i + 1}.der",
                f"leaf{i}-{j}.pem",
                *days,
                "-extfile",
                "leaf.cnf",
            )
        (d / f"both{i}.pem").write_bytes(
            (d / f"root{i}.pem").read_bytes() + (d / f"mid{i}.pem").read_bytes()
        )
    k = f"k{ed25519()}.der"
    o.root(k, "/CN=Root", "root.pem", *days)
    o.issue(k, "/CN=Mid", "root.pem", k, "mid.pem", *days, "-extfile", "ca.cnf")
    o.issue(
        k, "/CN=Leaf", "mid.pem", k, "leaf.pem", *days, "-extfile", "leaf.cnf"
    )
    o.issue(
        *(k, "/CN=names", "mid.pem", k, IDENTITY_LEAF, *days),
        *("-extfile", "identity.cnf"),
    )
    o.issue(
        *(k, SUBJECT_IDENTITIES, "mid.pem", k, SUBJECT_LEAF, *days),
        *("-extfile", "leaf.cnf"),
    )
    o.issue(
        *(k, SUBJECT_IDENTITIES, "mid.pem", k, MAILBOX_LEAF, *days),
        *("-extfile", "mailbox.cnf"),
    )
    o.issue(
        *(k, "/CN=latin1", "mid.pem", k, LATIN1_LEAF, *days),
        *("-extfile", "latin1.cnf"),
    )
    if s.pair.line is not Line.V3_0:
        dates = (
            "-not_before",
            "20200101000000Z",
            "-not_after",
            "20210101000000Z",
        )
        o.issue(
            k,
            "/CN=Future",
            "mid.pem",
            k,
            "future.pem",
            "-extfile",
            "leaf.cnf",
            "-not_before",
            "20400101000000Z",
            "-not_after",
            "20410101000000Z",
        )
        o.issue(
            k,
            "/CN=Old",
            "mid.pem",
            k,
            "old.pem",
            "-extfile",
            "leaf.cnf",
            *dates,
        )
        o.issue(
            k,
            "/CN=OldMid",
            "root.pem",
            k,
            "oldmid.pem",
            "-extfile",
            "ca.cnf",
            *dates,
        )
        o.issue(
            k,
            "/CN=Leaf",
            "oldmid.pem",
            k,
            "under-old.pem",
            *days,
            "-extfile",
            "leaf.cnf",
        )
        o.root(
            k,
            "/CN=Forever",
            "forever.pem",
            "-not_before",
            "20200101000000Z",
            "-not_after",
            "99991231235959Z",
        )
    o.openssl("x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der")
    leaf = bytearray((d / "leaf.der").read_bytes())
    leaf[-1] ^= 1
    (d / "bad.der").write_bytes(bytes(leaf))
    o.issue(
        k,
        "/CN=NotCA",
        "root.pem",
        k,
        "notca.pem",
        *days,
        "-extfile",
        "leaf.cnf",
    )
    o.issue(
        k,
        "/CN=Leaf",
        "notca.pem",
        k,
        "under-notca.pem",
        *days,
        "-extfile",
        "leaf.cnf",
    )
    o.issue(
        k, "/CN=NoKS", "root.pem", k, "noks.pem", *days, "-extfile", "noks.cnf"
    )
    o.issue(
        k,
        "/CN=Leaf",
        "noks.pem",
        k,
        "under-noks.pem",
        *days,
        "-extfile",
        "leaf.cnf",
    )
    o.issue(
        k, "/CN=Mid0", "root.pem", k, "mid0.pem", *days, "-extfile", "ca0.cnf"
    )
    o.issue(
        k, "/CN=Mid1", "mid0.pem", k, "mid1.pem", *days, "-extfile", "ca.cnf"
    )
    o.issue(
        k, "/CN=Leaf", "mid1.pem", k, "deep.pem", *days, "-extfile", "leaf.cnf"
    )
    o.issue(
        k, "/CN=Crit", "mid.pem", k, "crit.pem", *days, "-extfile", "crit.cnf"
    )
    # Two extensions of one type (1.2.3.4), which RFC 5280 section 4.2
    # forbids: written as 1.2.3.5, then renamed in the DER, which breaks the
    # signatures OpenSSL does not check on a trust anchor.
    o.issue(
        k, "/CN=Dup", "mid.pem", k, "dup-leaf.pem", *days, "-extfile", "dup.cnf"
    )
    o.root(
        k,
        "/CN=DupRoot",
        "dup-root-5.der",
        *days,
        "-outform",
        "DER",
        "-addext",
        "1.2.3.4=DER:0500",
        "-addext",
        "1.2.3.5=DER:0500",
    )
    o.openssl(
        "x509",
        "-in",
        "dup-leaf.pem",
        "-outform",
        "DER",
        "-out",
        "dup-leaf-5.der",
    )
    for f in ("dup-root", "dup-leaf"):
        der = (d / f"{f}-5.der").read_bytes().replace(OID_1235, OID_1234, 1)
        (d / f"{f}.der").write_bytes(der)
    # PEM written by hand: OpenSSL 3.0 reads -CAfile as PEM only, and 4.1's
    # x509 refuses to convert these certificates.
    body = base64.b64encode((d / "dup-root.der").read_bytes())
    (d / "dup-root.pem").write_bytes(
        b"-----BEGIN CERTIFICATE-----\n"
        + body
        + b"\n-----END CERTIFICATE-----\n"
    )
    capath_files(o, days)
    name_constraint_chains(o, days)
    rsa_chains(o, days)
    namesakes(o, days)
    for cert in CHAIN:
        for bound in ("startdate", "enddate"):
            s.record(f"{cert} {bound}", o.epoch(cert, bound))


def name_constraint_chains(o: _Issuer, days: tuple[str, str]) -> None:
    """The constrained CAs and roots, and the leaves under them."""
    d = o.s.directory
    k = f"k{ed25519()}.der"
    for name, value in NC_CONSTRAINTS.items():
        conf = f"nc-{name}.cnf"
        (d / conf).write_bytes(
            CA_EXTENSIONS + f"nameConstraints={value}\n".encode()
        )
        o.issue(
            k,
            f"/CN=NC {name}",
            "root.pem",
            k,
            nc_file(name),
            *days,
            "-extfile",
            conf,
        )
    for name, (_, alt) in NC_LEAVES.items():
        conf = f"nc-leaf-{name}.cnf"
        text = "basicConstraints=CA:FALSE\n"
        if alt is not None:
            text += f"subjectAltName={alt}\n"
        (d / conf).write_text(text)
    for ca, leaf in NC_CASES:
        subject, _ = NC_LEAVES[leaf]
        o.issue(
            k,
            subject,
            nc_file(ca),
            k,
            nc_file(ca, leaf),
            *days,
            "-extfile",
            f"nc-leaf-{leaf}.cnf",
        )
    o.root(
        k,
        "/C=XX/O=Example/CN=NC Root",
        "nc-root-dir.pem",
        *days,
        "-addext",
        f"nameConstraints={NC_ROOT_DIR}",
    )
    for mid, subject in (
        ("nc-mid-in.pem", "/C=XX/O=Example/CN=Mid"),
        ("nc-mid-out.pem", "/C=XX/O=Other/CN=Mid"),
    ):
        o.issue(
            k, subject, "nc-root-dir.pem", k, mid, *days, "-extfile", "ca.cnf"
        )
    for mid, leaf in (
        ("nc-mid-in.pem", "nc-root-dir-leaf.pem"),
        ("nc-mid-out.pem", "nc-root-dir-leaf-out.pem"),
    ):
        o.issue(
            k,
            "/C=XX/O=Example/CN=leaf",
            mid,
            k,
            leaf,
            *days,
            "-extfile",
            "leaf.cnf",
        )
    # Below `nc-dir.pem` (C=XX, O=Example): a self-issued intermediate
    # outside the constraint, which is not checked, and another outside it,
    # which is; each over a leaf inside. On a second key, so that the key
    # identifiers tell the self-issued one from its issuer.
    other = "k2.der" if k == "k1.der" else "k1.der"
    for mid, subject in (
        ("nc-self", "/CN=NC dir"),
        ("nc-outmid", "/CN=Other mid"),
    ):
        o.issue(
            *(other, subject, nc_file("dir"), k, f"{mid}.pem", *days),
            *("-extfile", "ca.cnf"),
        )
        o.issue(
            *(k, "/C=XX/O=Example/CN=leaf", f"{mid}.pem", other),
            *(f"{mid}-leaf.pem", *days, "-extfile", "leaf.cnf"),
        )
        (d / f"{mid}-chain.pem").write_bytes(
            (d / nc_file("dir")).read_bytes() + (d / f"{mid}.pem").read_bytes()
        )
    o.root(
        k,
        "/CN=NC Root DNS",
        "nc-root-dns.pem",
        *days,
        "-addext",
        "nameConstraints=permitted;DNS:example.com",
    )
    o.issue(
        k,
        "/CN=leaf",
        "nc-root-dns.pem",
        k,
        "nc-root-dns-leaf.pem",
        *days,
        "-extfile",
        "nc-leaf-other.cnf",
    )
    subtrees = ",".join(
        f"permitted;DNS:n{i}.test" for i in range(NC_MANY_SUBTREES)
    )
    (d / "nc-many.cnf").write_bytes(
        CA_EXTENSIONS + f"nameConstraints={subtrees}\n".encode()
    )
    o.issue(
        k,
        "/CN=NC many",
        "root.pem",
        k,
        "nc-many.pem",
        *days,
        "-extfile",
        "nc-many.cnf",
    )
    names = ",".join(f"DNS:n{i}.test" for i in range(NC_MANY_NAMES))
    (d / "nc-many-leaf.cnf").write_text(
        f"basicConstraints=CA:FALSE\nsubjectAltName={names}\n"
    )
    o.issue(
        k,
        "/CN=leaf",
        "nc-many.pem",
        k,
        "nc-many-leaf.pem",
        *days,
        "-extfile",
        "nc-many-leaf.cnf",
    )


def rsa_chains(o: _Issuer, days: tuple[str, str]) -> None:
    """RSA keys and their chains, one per signature of `RSA_SIGNATURES`; an
    EC leaf under an RSA mid, an RSA leaf under an EC root, and the last RSA
    leaf in DER with its signature's last byte changed."""
    d = o.s.directory
    for name in ("rroot", "rmid", "rleaf"):
        o.openssl(
            "genpkey",
            "-quiet",
            "-algorithm",
            "RSA",
            "-outform",
            "DER",
            "-out",
            f"{name}.der",
        )
    o.root("rroot.der", "/CN=RSA Root", "rroot.pem", *days)
    for i, signature in enumerate(RSA_SIGNATURES):
        signing = signature.arguments()
        o.issue(
            "rmid.der",
            "/CN=RSA Mid",
            "rroot.pem",
            "rroot.der",
            f"rmid-{i}.pem",
            *days,
            "-extfile",
            "ca.cnf",
            *signing,
        )
        o.issue(
            "rleaf.der",
            "/CN=RSA Leaf",
            f"rmid-{i}.pem",
            "rmid.der",
            f"rleaf-{i}.pem",
            *days,
            "-extfile",
            "leaf.cnf",
            *signing,
        )
    last = f"rmid-{LAST_RSA}.pem"
    o.issue(
        "k1.der",
        "/CN=EC Leaf",
        last,
        "rmid.der",
        "ecleaf.pem",
        *days,
        "-extfile",
        "leaf.cnf",
    )
    o.root("k1.der", "/CN=EC Root", "ecroot.pem", *days)
    o.issue(
        "rleaf.der",
        "/CN=RSA Leaf",
        "ecroot.pem",
        "k1.der",
        "rsa-under-ec.pem",
        *days,
        "-extfile",
        "leaf.cnf",
    )
    der = o.openssl("x509", "-in", f"rleaf-{LAST_RSA}.pem", "-outform", "DER")
    (d / "rbad.der").write_bytes(der[:-1] + bytes([der[-1] ^ 1]))


def namesakes(o: _Issuer, days: tuple[str, str]) -> None:
    """The roots of `NAMESAKES`, alone and in one file, and what each
    issued."""
    d = o.s.directory
    files = ("rroot.der", "k1.der", f"k{ed25519()}.der")
    roots = b""
    for kind, key in zip(NAMESAKES, files, strict=True):
        root = f"same-{kind}.pem"
        o.root(key, "/CN=Same", root, *days)
        o.issue(
            "rleaf.der",
            f"/CN=Issued by {kind}",
            root,
            key,
            f"same-{kind}-leaf.pem",
            *days,
            "-extfile",
            "noid.cnf",
        )
        roots += (d / root).read_bytes()
    (d / "same-all.pem").write_bytes(roots)


SUITE = Suite("verify", cases, setup)
