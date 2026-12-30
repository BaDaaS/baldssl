"""The self-signed test certificates, made with a given OpenSSL: P-256,
P-384, P-521, secp256k1, Ed25519, Ed448, X25519, X448, RSA and RSA-PSS
keys; small, large and negative serials; multi-valued RDNs, UTF-8 names;
every extension baldssl prints, and one extension OpenSSL does not know.
The keys are made in a temporary directory and deleted.

A certificate is a value: its key ([`Key`]), its subject, its extensions
([`Extension`]) and its other options, and [`CERTIFICATES`] is the one list
the interop harness and the golden fixtures read. Each extension OpenSSL
cannot write from its configuration syntax is DER built from its parts
(`der`), field by field.

Usage: python3 -m scripts.interop.certificates OPENSSL OUTPUT_DIR
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import override

from .der import (
    Tag,
    explicit,
    ia5,
    implicit,
    integer,
    integer_octets,
    name,
    oid,
    oid_contents,
    sequence,
    set_of,
    string,
    tlv,
    utf8,
)

# How long each certificate is valid for, in days.
DAYS = "3650"
# A configuration file with nothing but what `req` needs, so that the
# system's `openssl.cnf` changes nothing.
MINIMAL_CONFIG = "[req]\ndistinguished_name = dn\n[dn]\n"
# The exit code for a wrong command line, and for a certificate that did
# not generate.
USAGE = 2
FAILED = 1


# --- Name hashes -------------------------------------------------------

# id-at-commonName (RFC 5280 appendix A.1,
# https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1).
COMMON_NAME = "2.5.4.3"


def name_hash(common_name: str) -> str:
    """The hash a certificate whose subject is `CN=<common_name>` is filed
    under in a `-CApath` directory, as `x509 -hash` prints it
    (`X509_NAME_hash_ex`, `crypto/x509/x509_cmp.c`): the first four bytes
    of the SHA-1 of the name's canonical form, read little-endian, as
    eight lower-case hexadecimal digits. The canonical form
    (`x509_name_canon`, `crypto/x509/x_name.c`) of a name of one ASCII
    common name is its RDN's SET, without the outer SEQUENCE, the value a
    UTF8String lower-cased, with white space removed at the ends and runs
    of it inside made one space."""
    value = " ".join(common_name.split()).lower()
    canonical = set_of(sequence(oid(COMMON_NAME), utf8(value)))
    digest = hashlib.sha1(canonical, usedforsecurity=False).digest()
    return f"{int.from_bytes(digest[:4], 'little'):08x}"


# --- Alternative names of the identity checks -------------------------

# id-on-SmtpUTF8Mailbox, the otherName of an internationalized address
# (RFC 8398 section 3, https://www.rfc-editor.org/rfc/rfc8398#section-3).
SMTP_UTF8_MAILBOX = "1.3.6.1.5.5.7.8.9"
# id-ce-subjectAltName (RFC 5280 section 4.2.1.6,
# https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6).
SUBJECT_ALT_NAME = "2.5.29.17"


def mailbox(address: str) -> bytes:
    """An `SmtpUTF8Mailbox` `otherName`: `[0] { type-id, [0] EXPLICIT
    UTF8String }`, the address encoded in UTF-8."""
    return explicit(0, oid(SMTP_UTF8_MAILBOX), explicit(0, utf8(address)))


def rfc822(octets: bytes) -> bytes:
    """An `rfc822Name` of the octets `octets`: `[1] IMPLICIT IA5String`."""
    return implicit(1, octets)


def alt_names_extension(*names: bytes) -> str:
    """The `subjectAltName` holding `names`, as an extension line of raw
    DER (`2.5.29.17=DER:HEX`) that `-addext` and `-extfile` both read."""
    return f"{SUBJECT_ALT_NAME}=DER:{sequence(*names).hex()}"


# A mailbox whose local part is not ASCII, which OpenSSL's configuration
# syntax cannot write (it reads `UTF8:` values as Latin-1).
MAILBOX_NAMES = alt_names_extension(mailbox("caf\u00e9@example.com"))
# A mailbox, then an `rfc822Name` whose local part is the octet 0xE9: once
# it has read a mailbox, OpenSSL 3 compares the `rfc822Name`s converted
# from Latin-1 to UTF-8, and OpenSSL 4 compares them as they are.
LATIN1_AFTER_MAILBOX = alt_names_extension(
    mailbox("x@y"), rfc822(b"\xe9@example.com")
)
# The addresses asked of them: the mailbox, the subject's address, the
# octet 0xE9 converted to UTF-8 and as it is (`\udce9`, which the command
# line passes as that octet), and the other mailbox.
MAILBOX_QUERIES = (
    "caf\u00e9@example.com",
    "user@example.com",
    "\u00e9@example.com",
    "\udce9@example.com",
    "x@y",
)


# --- Keys -------------------------------------------------------------


class Weierstrass(Enum):
    """A named curve in short Weierstrass form, of the EC keys, by
    OpenSSL's name for it."""

    P256 = "P-256"
    P384 = "P-384"
    P521 = "P-521"
    SECP256K1 = "secp256k1"


class Eddsa(Enum):
    """An EdDSA parameter set (RFC 8032,
    <https://www.rfc-editor.org/rfc/rfc8032>), by OpenSSL's algorithm name."""

    ED25519 = "ed25519"
    ED448 = "ed448"


class Xdh(Enum):
    """A key-agreement key (RFC 7748,
    <https://www.rfc-editor.org/rfc/rfc7748>), which cannot sign, by
    OpenSSL's algorithm name."""

    X25519 = "x25519"
    X448 = "x448"


class Key(ABC):
    """A key `req -newkey` makes."""

    @abstractmethod
    def newkey(self) -> tuple[str, ...]:
        """The arguments that make it."""


@dataclass(frozen=True)
class Ec(Key):
    """An EC key on the named `curve`."""

    curve: Weierstrass

    @override
    def newkey(self) -> tuple[str, ...]:
        paramgen = f"ec_paramgen_curve:{self.curve.value}"
        return ("-newkey", "ec", "-pkeyopt", paramgen)


@dataclass(frozen=True)
class Edwards(Key):
    """An EdDSA key."""

    algorithm: Eddsa

    @override
    def newkey(self) -> tuple[str, ...]:
        return ("-newkey", self.algorithm.value)


@dataclass(frozen=True)
class Rsa(Key):
    """An RSA key of `bits` bits."""

    bits: int

    @override
    def newkey(self) -> tuple[str, ...]:
        return ("-newkey", f"rsa:{self.bits}")


@dataclass(frozen=True)
class RsaPss(Key):
    """An RSA-PSS key of `bits` bits, restricted by the `pkeyopts` given."""

    bits: int
    pkeyopts: tuple[str, ...] = ()

    @override
    def newkey(self) -> tuple[str, ...]:
        options = (f"rsa_keygen_bits:{self.bits}", *self.pkeyopts)
        return ("-newkey", "rsa-pss", *pairs("-pkeyopt", options))


def pairs(option: str, values: tuple[str, ...]) -> tuple[str, ...]:
    """`option` before each of `values`."""
    return tuple(word for v in values for word in (option, v))


P256 = Ec(Weierstrass.P256)


# --- Extensions -------------------------------------------------------


class Extension(ABC):
    """An extension `-addext` adds."""

    @abstractmethod
    def text(self) -> str:
        """The `-addext` value: `<name>=<value>`."""


@dataclass(frozen=True)
class Conf(Extension):
    """An extension in OpenSSL's configuration syntax."""

    name: str
    value: str

    @override
    def text(self) -> str:
        return f"{self.name}={self.value}"


@dataclass(frozen=True)
class Der(Extension):
    """An extension whose value is DER, written as hexadecimal."""

    name: str
    der: bytes

    @override
    def text(self) -> str:
        return f"{self.name}=DER:{self.der.hex()}"


# --- Certificates -----------------------------------------------------


@dataclass(frozen=True)
class Places:
    """Where a certificate's files go: the configuration file, the keys'
    directory, and the certificates'."""

    config: Path
    keys: Path
    out: Path

    def key(self, name: str, suffix: str = "key") -> str:
        """The path of the key file `name.suffix`."""
        return str(self.keys / f"{name}.{suffix}")

    def certificate(self, name: str) -> str:
        """The path of the certificate `name.crt`."""
        return str(self.out / f"{name}.crt")


class Certificate(ABC):
    """A certificate to make, by the OpenSSL commands that make it."""

    name: str

    @abstractmethod
    def commands(self, places: Places) -> list[list[str]]:
        """The argument lists of the OpenSSL commands, in order."""


@dataclass(frozen=True)
class SelfSigned(Certificate):
    """A certificate `req -x509` makes for a new key, which signs it."""

    name: str
    key: Key
    subject: str
    extensions: tuple[Extension, ...] = ()
    options: tuple[str, ...] = ()

    @override
    def commands(self, places: Places) -> list[list[str]]:
        added = pairs("-addext", tuple(e.text() for e in self.extensions))
        return [
            [
                *("req", "-x509", "-config", str(places.config)),
                *self.key.newkey(),
                *("-nodes", "-keyout", places.key(self.name)),
                *("-out", places.certificate(self.name), "-days", DAYS),
                *self.options,
                *("-subj", self.subject),
                *added,
            ]
        ]


@dataclass(frozen=True)
class Forced(Certificate):
    """A certificate for a key that cannot sign (X25519, X448), which a new
    Ed25519 key signs with `x509 -new -force_pubkey`."""

    name: str
    algorithm: Xdh
    subject: str

    @override
    def commands(self, places: Places) -> list[list[str]]:
        key = places.key(self.name)
        public = places.key(self.name, "pub")
        signer = places.key(f"{self.name}-signer")
        signing = Eddsa.ED25519.value
        return [
            ["genpkey", "-algorithm", self.algorithm.value, "-out", key],
            ["pkey", "-in", key, "-pubout", "-out", public],
            ["genpkey", "-algorithm", signing, "-out", signer],
            [
                *("x509", "-new", "-key", signer, "-force_pubkey", public),
                *("-days", DAYS, "-out", places.certificate(self.name)),
                *("-subj", self.subject),
            ],
        ]


# --- The DER values ---------------------------------------------------

# Object identifiers.
COUNTRY = "2.5.4.6"
ORGANIZATION = "2.5.4.10"
UNIT = "2.5.4.11"
COMMON_NAME = "2.5.4.3"
OCSP = "1.3.6.1.5.5.7.48.1"
CA_ISSUERS = "1.3.6.1.5.5.7.48.2"
CPS = "1.3.6.1.5.5.7.2.1"
USER_NOTICE = "1.3.6.1.5.5.7.2.2"
# The private-enterprise arc, under which IANA assigns numbers (RFC 2578
# section 2), <https://www.rfc-editor.org/rfc/rfc2578#section-2>.
PRIVATE_ENTERPRISE = "1.3.6.1.4.1"
# An arc of nine digits, which repeated makes an identifier long enough for
# OpenSSL to cut its dotted form.
LONG_ARC = 123_456_789

# The GeneralName tags (RFC 5280 section 4.2.1.6): IMPLICIT for the
# strings and addresses, EXPLICIT (constructed) for a directory name.
GN_EMAIL = 1
GN_DNS = 2
GN_DIRECTORY = 4
GN_URI = 6
GN_IP = 7
GN_REGISTERED_ID = 8


def long_oid(arcs: tuple[int, ...]) -> str:
    """The private-enterprise identifier followed by `arcs`: the
    identifiers OpenSSL cuts to 79 characters."""
    return ".".join((PRIVATE_ENTERPRISE, *(str(arc) for arc in arcs)))


def directory(*rdns: tuple[tuple[str, bytes], ...]) -> bytes:
    """A GeneralName directoryName: `[4]` around a Name."""
    return explicit(GN_DIRECTORY, name(*rdns))


CRL_ISSUER = directory(
    ((COUNTRY, string(Tag.PRINTABLE_STRING, b"BE")),),
    ((ORGANIZATION, utf8("BaDaaS, SRL")),),
    ((COMMON_NAME, utf8("CRL Issuer")),),
)

# CRL distribution points with every field: full names of several kinds (a
# NUL in a name), all nine reasons, a directory name as CRL issuer; a
# multi-valued relative name with no reason set; an issuer alone.
CRLDP = sequence(
    sequence(
        explicit(
            0,
            explicit(
                0,
                implicit(GN_URI, b"http://crl.example/1.crl"),
                implicit(
                    GN_URI,
                    b"ldap://crl.example/cn=CA?certificateRevocationList",
                ),
                implicit(GN_IP, bytes(15) + b"\x01"),
                implicit(GN_DNS, b"a\x00b"),
            ),
        ),
        implicit(1, b"\x07\xff\x80"),
        explicit(2, CRL_ISSUER),
    ),
    sequence(
        explicit(
            0,
            explicit(
                1,
                sequence(oid(COMMON_NAME), utf8("crl")),
                sequence(oid(UNIT), utf8("Unit")),
            ),
        ),
        implicit(1, b"\x00"),
    ),
    sequence(
        explicit(
            2,
            implicit(GN_URI, b"http://issuer.example/"),
            implicit(GN_REGISTERED_ID, oid_contents("1.2.3.4")),
        ),
    ),
)

# Access descriptions with a directory name, an unknown method, and a
# method whose dotted form OpenSSL cuts to 79 characters.
AIA = sequence(
    sequence(oid(OCSP), implicit(GN_URI, b"http://ocsp.example")),
    sequence(oid(CA_ISSUERS), implicit(GN_URI, b"http://ca.example/ca.crt")),
    sequence(oid("1.2.3.4.5"), implicit(GN_DNS, b"unknown.example")),
    sequence(oid(CA_ISSUERS), CRL_ISSUER),
    sequence(
        oid(long_oid(tuple(LONG_ARC + i for i in range(9)))),
        implicit(GN_IP, b"\x0a\x00\x00\x01"),
    ),
)


def notice(organization: bytes, numbers: tuple[bytes, ...]) -> bytes:
    """A NoticeReference: the organization, already encoded, and the
    notice numbers' INTEGER contents."""
    return sequence(
        organization, sequence(*(integer_octets(n) for n in numbers))
    )


def qualifier(kind: str, value: bytes) -> bytes:
    """A PolicyQualifierInfo of `kind` holding the encoded `value`."""
    return sequence(oid(kind), value)


# Certificate policies with every field, as OpenSSL encodes them from its
# configuration syntax (CPS and user notices, several notice numbers, one
# too large for decimal), then a CPS with a NUL, a BMPString explicit text,
# an unknown qualifier and empty qualifiers.
POLICIES = sequence(
    sequence(oid("2.23.140.1.2.1")),
    sequence(oid("2.5.29.32.0")),
    sequence(
        oid("1.3.6.1.4.1.44947.1.1.1"),
        sequence(
            qualifier(CPS, ia5(b"http://cps.example.com/")),
            qualifier(CPS, ia5(b"http://cps2.example.com/")),
            qualifier(
                USER_NOTICE,
                sequence(
                    notice(
                        string(Tag.VISIBLE_STRING, b"Org"),
                        (
                            b"\x01",
                            b"\x02",
                            bytes.fromhex("00e1b1e5f90f944d6e1c9e66c000000000"),
                        ),
                    ),
                    string(Tag.VISIBLE_STRING, b"Explicit text"),
                ),
            ),
        ),
    ),
    sequence(
        oid("2.23.140.1.1"),
        sequence(
            qualifier(
                USER_NOTICE,
                sequence(notice(ia5(b"IA5 Org"), (b"\x07",))),
            )
        ),
    ),
    sequence(
        oid("1.2.3.4"),
        sequence(
            qualifier(CPS, ia5(b"http://a\x00b")),
            qualifier(
                USER_NOTICE,
                sequence(
                    notice(string(Tag.VISIBLE_STRING, b"O"), (b"\xfd",)),
                    string(Tag.BMP_STRING, "A".encode("utf-16-be")),
                ),
            ),
            qualifier("1.2.3.5", integer(1)),
        ),
    ),
    sequence(oid("1.2.3.6"), sequence()),
)

# Name constraints: an empty permitted field, IP constraints of 5 and 20
# octets, bounds, a directory name and a NUL.
NAME_CONSTRAINTS = sequence(
    explicit(0),
    explicit(
        1,
        sequence(implicit(GN_IP, bytes(range(1, 6)))),
        sequence(implicit(GN_IP, bytes(range(20)))),
        sequence(
            implicit(GN_DNS, b"x"), implicit(0, b"\x05"), implicit(1, b"\x07")
        ),
        sequence(directory(((COMMON_NAME, utf8("Org")),))),
        sequence(implicit(GN_DNS, b"a\x00b")),
    ),
)

# A mapping between policies whose dotted forms OpenSSL cuts to 79
# characters.
ISSUER_POLICY = long_oid((LONG_ARC,) * 9)
POLICY_MAPPINGS = sequence(
    sequence(oid(ISSUER_POLICY), oid(f"{ISSUER_POLICY}.7"))
)


@dataclass(frozen=True)
class Sct:
    """A Signed Certificate Timestamp's TLS encoding (RFC 6962 section
    3.2): its version, log ID, timestamp, extensions, hash and signature
    algorithms, and signature, then any trailing octets. Lengths are
    big-endian, of two octets."""

    timestamp: int
    signature: bytes
    algorithms: tuple[int, int] = (4, 3)
    extensions: bytes = b""
    version: int = 0
    trailing: bytes = b""
    log_id: bytes = field(default=bytes(range(0xA0, 0xC0)))

    def encode(self) -> bytes:
        """The SCT's octets."""
        return (
            bytes([self.version])
            + self.log_id
            + self.timestamp.to_bytes(8)
            + prefixed(self.extensions)
            + bytes(self.algorithms)
            + prefixed(self.signature)
            + self.trailing
        )


def prefixed(octets: bytes) -> bytes:
    """`octets` after their big-endian length of two octets."""
    return len(octets).to_bytes(2) + octets


def sct_list(*scts: bytes) -> bytes:
    """A SignedCertificateTimestampList (RFC 6962 section 3.3) in an OCTET
    STRING, each SCT after its length, the list after its own."""
    return tlv(Tag.OCTET_STRING, prefixed(b"".join(prefixed(s) for s in scts)))


# One SCT signed with ECDSA, one with RSA and extensions.
SCTS = sct_list(
    Sct(0x18BCFE5687B, bytes(range(71))).encode(),
    Sct(
        0x18BCFE56800, bytes(range(0x10, 0x38)), (4, 1), bytes(range(17))
    ).encode(),
)
# A day count OpenSSL wraps to 2024, a timestamp after 9999 (printed
# without a time) with bytes after its signature, and an SCT of an unknown
# version.
SCT_EDGES = sct_list(
    Sct(0x05265D9254D39388, bytes(range(20))).encode(),
    Sct(0xE677D21FDC00, b"\x42", trailing=b"\x01").encode(),
    bytes([1]) + bytes(range(20)),
)

# Directory names outside ASCII, as the slash-separated form prints them:
# UTF-8 with the separators / and +, a BMPString and a UniversalString in
# one RDN, a T61String under a type OpenSSL does not name.
DIRNAMES = sequence(
    directory(
        ((COUNTRY, string(Tag.PRINTABLE_STRING, b"BE")),),
        ((ORGANIZATION, utf8("Caf\u00e9/\u20ac+x")),),
    ),
    directory(
        (
            (
                ORGANIZATION,
                string(Tag.BMP_STRING, "h\u00e9".encode("utf-16-be")),
            ),
            (
                COMMON_NAME,
                string(Tag.UNIVERSAL_STRING, "y".encode("utf-32-be")),
            ),
        ),
    ),
    directory((("1.2.3.4", string(Tag.T61_STRING, b"caf\xe9")),)),
)
# A CA Issuers directory name with a tab.
AIA_DIRNAME = sequence(
    sequence(oid(CA_ISSUERS), directory(((ORGANIZATION, utf8("\u00e9\t")),)))
)

# --- The certificates --------------------------------------------------

SAN = (
    "DNS:a.example,DNS:b.example,IP:10.0.0.1,IP:2001:db8::1,"
    "email:x@example.com,URI:https://example.com/,RID:1.2.3.4"
)
KEY_USAGE = (
    "critical,digitalSignature,nonRepudiation,keyEncipherment,"
    "dataEncipherment,keyAgreement,keyCertSign,cRLSign,encipherOnly,"
    "decipherOnly"
)
EXTENDED_KEY_USAGE = (
    "serverAuth,clientAuth,codeSigning,emailProtection,timeStamping,"
    "OCSPSigning,1.2.3.4.5"
)
NAME_CONSTRAINTS_CONF = (
    "critical,permitted;DNS:.example.com,permitted;email:.example.com,"
    "permitted;IP:10.0.0.0/255.0.0.0,permitted;IP:2001:db8::/ffff:ffff::,"
    "excluded;DNS:bad.example.com,excluded;IP:0.0.0.0/0.0.0.0"
)
OTHER_XMPP = "otherName:1.3.6.1.5.5.7.8.5;UTF8:j@example.com"
OTHER_SRV = "otherName:1.3.6.1.5.5.7.8.7;IA5:_imap.example.com"
OTHER_NAMES = (
    "otherName:1.3.6.1.5.5.7.8.9;UTF8:m@example.com,"
    "otherName:1.3.6.1.4.1.311.20.2.3;UTF8:u@example.com,"
    "otherName:1.3.6.1.5.5.7.8.8;UTF8:example.com,"
    "otherName:1.2.3.4;UTF8:other,"
    "otherName:2.5.4.3;IA5:cn,"
    "otherName:1.2.3.5;INTEGER:5"
)
SCT_LIST = "1.3.6.1.4.1.11129.2.4.2"
# The RSA-PSS signature options: SHA-256 with a 32-byte salt, and SHA-512
# with the salt as long as the digest.
PSS_SHA256 = (
    "-sha256",
    *pairs("-sigopt", ("rsa_padding_mode:pss", "rsa_pss_saltlen:32")),
)
PSS_SHA512 = (
    "-sha512",
    *pairs("-sigopt", ("rsa_padding_mode:pss", "rsa_pss_saltlen:digest")),
)

CERTIFICATES: tuple[Certificate, ...] = (
    SelfSigned(
        "p256-full",
        P256,
        "/C=BE/O=BaDaaS/CN=full.example",
        (
            Conf("subjectAltName", SAN),
            Conf("keyUsage", KEY_USAGE),
            Conf("extendedKeyUsage", EXTENDED_KEY_USAGE),
            Conf("basicConstraints", "critical,CA:TRUE,pathlen:2"),
        ),
    ),
    SelfSigned(
        "p256-serial", P256, "/CN=serial", options=("-set_serial", "4660")
    ),
    SelfSigned(
        "p256-negserial",
        P256,
        "/CN=neg",
        options=("-set_serial", "-0x0102030405060708090a"),
    ),
    SelfSigned(
        "p256-bigserial",
        P256,
        "/CN=big",
        options=("-set_serial", "0x7fffffffffffffffff"),
    ),
    SelfSigned(
        "p256-mvrdn",
        P256,
        "/CN=a+OU=b/O=Comma, Inc./DC=example/DC=com",
        options=("-multivalue-rdn",),
    ),
    SelfSigned(
        "p256-utf8",
        P256,
        "/CN=H\u00e9l\u00e8ne/O=Caf\u00e9",
        options=("-utf8",),
    ),
    SelfSigned(
        "p256-unknown-ext",
        P256,
        "/CN=unknown-ext",
        (
            Conf("1.2.3.4.5.6", "ASN1:UTF8String:hello"),
            Conf("basicConstraints", "CA:FALSE"),
        ),
    ),
    # The extensions of public web certificates, as OpenSSL writes them
    # from its configuration syntax.
    SelfSigned(
        "p256-web",
        P256,
        "/CN=web.example",
        (
            Conf(
                "authorityInfoAccess",
                "OCSP;URI:http://ocsp.example.com,"
                "caIssuers;URI:http://ca.example.com/ca.crt",
            ),
            Conf("crlDistributionPoints", "URI:http://crl.example.com/ca.crl"),
            Conf(
                "subjectInfoAccess", "caRepository;URI:rsync://r.example.com/"
            ),
            Conf("certificatePolicies", "2.23.140.1.2.1"),
            Conf("tlsfeature", "status_request"),
        ),
    ),
    SelfSigned(
        "p256-crldp", P256, "/CN=crldp", (Der("crlDistributionPoints", CRLDP),)
    ),
    SelfSigned(
        "p256-access", P256, "/CN=access", (Der("authorityInfoAccess", AIA),)
    ),
    SelfSigned(
        "p256-policies",
        P256,
        "/CN=policies",
        (Der("certificatePolicies", POLICIES),),
    ),
    # Name constraints as OpenSSL encodes them from its configuration
    # syntax (DNS, email, IPv4 and IPv6 with masks), then the edges.
    SelfSigned(
        "p256-name-constraints",
        P256,
        "/CN=name-constraints",
        (Conf("nameConstraints", NAME_CONSTRAINTS_CONF),),
    ),
    SelfSigned(
        "p256-name-constraints-edges",
        P256,
        "/CN=nc-edges",
        (Der("nameConstraints", NAME_CONSTRAINTS),),
    ),
    # The policy processing extensions as OpenSSL encodes them from its
    # configuration syntax; then a mapping whose policies OpenSSL cuts, an
    # empty policy constraints, which OpenSSL prints raw, and an
    # inhibitAnyPolicy too large for decimal.
    SelfSigned(
        "p256-policy-processing",
        P256,
        "/CN=policy-processing",
        (
            Conf("policyMappings", "2.23.140.1.2.1:1.2.3,2.5.29.32.0:1.2.4"),
            Conf(
                "policyConstraints",
                "requireExplicitPolicy:0,inhibitPolicyMapping:3",
            ),
            Conf("inhibitAnyPolicy", "2"),
        ),
    ),
    SelfSigned(
        "p256-policy-processing-edges",
        P256,
        "/CN=pp-edges",
        (
            Der("policyMappings", POLICY_MAPPINGS),
            Der("policyConstraints", sequence()),
            Der("inhibitAnyPolicy", integer(1 << 128)),
        ),
    ),
    # Signed Certificate Timestamps, and the precertificate poison, not
    # critical as RFC 6962 requires, since the suite verifies every
    # certificate and a critical poison is an unhandled critical extension.
    SelfSigned("p256-scts", P256, "/CN=scts", (Der(SCT_LIST, SCTS),)),
    SelfSigned(
        "p256-sct-edges", P256, "/CN=sct-edges", (Der(SCT_LIST, SCT_EDGES),)
    ),
    SelfSigned(
        "p256-precert",
        P256,
        "/CN=precert",
        (Conf("ct_precert_poison", "NULL"),),
    ),
    # TLS features OpenSSL names and does not name, a negative one among
    # them.
    SelfSigned(
        "p256-tls-features",
        P256,
        "/CN=tls-features",
        (
            Der(
                "1.3.6.1.5.5.7.1.24",
                sequence(integer(17), integer(6), integer(5), integer(-5)),
            ),
        ),
    ),
    SelfSigned(
        "p256-dirnames",
        P256,
        "/CN=dirnames",
        (
            Der("subjectAltName", DIRNAMES),
            Der("authorityInfoAccess", AIA_DIRNAME),
        ),
    ),
    # Every otherName type OpenSSL names, one it does not with a string and
    # one with an INTEGER, a known object without a name of its own; and the
    # same kinds in a CRL distribution point, which prints them otherwise.
    SelfSigned(
        "p256-othernames",
        P256,
        "/CN=othernames",
        (
            Conf("subjectAltName", f"{OTHER_XMPP},{OTHER_SRV},{OTHER_NAMES}"),
            Conf(
                "crlDistributionPoints",
                f"{OTHER_XMPP},{OTHER_SRV},otherName:1.2.3.4;UTF8:u",
            ),
        ),
    ),
    # Netscape's extensions: certificate types, every URL, a server name
    # and a comment; and an empty certificate type, which prints raw.
    SelfSigned(
        "p256-netscape",
        P256,
        "/CN=netscape",
        (
            Conf(
                "nsCertType",
                "client,server,email,objsign,sslCA,emailCA,objCA",
            ),
            Conf("nsBaseUrl", "https://netscape.example.com/"),
            Conf("nsRevocationUrl", "revoke?"),
            Conf("nsCaRevocationUrl", "carevoke?"),
            Conf("nsRenewalUrl", "renew?"),
            Conf("nsCaPolicyUrl", "policy.html"),
            Conf("nsSslServerName", "*.netscape.example"),
            Conf("nsComment", "Generated by OpenSSL, for tests"),
        ),
    ),
    SelfSigned(
        "p256-netscape-empty",
        P256,
        "/CN=netscape-empty",
        (Der("2.16.840.1.113730.1.1", tlv(Tag.BIT_STRING, b"\x00")),),
    ),
    # The keys of RFC 8410's other curves: Ed448, and X25519 and X448, which
    # cannot sign their own certificate.
    SelfSigned("ed448", Edwards(Eddsa.ED448), "/CN=ed448"),
    Forced("x25519", Xdh.X25519, "/CN=x25519"),
    Forced("x448", Xdh.X448, "/CN=x448"),
    # A key on secp256k1, a curve NIST does not name.
    SelfSigned("secp256k1", Ec(Weierstrass.SECP256K1), "/CN=secp256k1"),
    SelfSigned(
        "p384",
        Ec(Weierstrass.P384),
        "/CN=p384",
        (Conf("subjectAltName", "DNS:p384.example"),),
        ("-sha384",),
    ),
    SelfSigned("p521", Ec(Weierstrass.P521), "/CN=p521", options=("-sha512",)),
    SelfSigned("ed25519", Edwards(Eddsa.ED25519), "/CN=ed25519"),
    SelfSigned(
        "rsa2048",
        Rsa(2048),
        "/CN=rsa2048",
        (Conf("extendedKeyUsage", "serverAuth"),),
    ),
    SelfSigned(
        "rsa2048-pss-sha256",
        Rsa(2048),
        "/CN=rsa-pss-sha256",
        options=PSS_SHA256,
    ),
    SelfSigned(
        "rsa2048-pss-sha512",
        Rsa(2048),
        "/CN=rsa-pss-sha512",
        options=PSS_SHA512,
    ),
    # RSA-PSS keys: without restrictions, and restricted to SHA-256, MGF1
    # with SHA-384 and a 48-byte salt.
    SelfSigned("rsa-pss-key", RsaPss(2048), "/CN=rsa-pss-key"),
    SelfSigned(
        "rsa-pss-key-restricted",
        RsaPss(
            2048,
            (
                "rsa_pss_keygen_md:sha256",
                "rsa_pss_keygen_mgf1_md:sha384",
                "rsa_pss_keygen_saltlen:48",
            ),
        ),
        "/CN=rsa-pss-key-restricted",
    ),
    SelfSigned("rsa3072", Rsa(3072), "/CN=rsa3072", options=("-sha384",)),
)


def names() -> list[str]:
    """The certificates' names, sorted."""
    return sorted(c.name for c in CERTIFICATES)


# --- Making them ------------------------------------------------------


@dataclass(frozen=True)
class Failure:
    """A certificate that was not made, and what OpenSSL wrote on standard
    error."""

    name: str
    stderr: str

    def report(self) -> str:
        """The failure as the generator reports it."""
        return f"error generating {self.name}:\n{self.stderr}"


class Generator:
    """Makes certificates with the OpenSSL `openssl`, into `out`."""

    def __init__(self, openssl: str, out: Path) -> None:
        self.openssl = openssl
        self.out = out

    def make(self, certificates: tuple[Certificate, ...]) -> list[Failure]:
        """Makes every certificate; the ones that failed."""
        self.out.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="baldssl-keys.") as keys:
            config = Path(keys) / "req.cnf"
            config.write_text(MINIMAL_CONFIG)
            places = Places(config, Path(keys), self.out)
            failures = (self.make_one(c, places) for c in certificates)
            return [f for f in failures if f is not None]

    def make_one(
        self, certificate: Certificate, places: Places
    ) -> Failure | None:
        """Runs the commands that make `certificate`, until one fails."""
        for args in certificate.commands(places):
            done = subprocess.run(  # noqa: S603 - the OpenSSL named to test
                [self.openssl, *args], capture_output=True, check=False
            )
            if done.returncode != 0:
                stderr = done.stderr.decode(errors="replace")
                return Failure(certificate.name, stderr)
        return None


def main(argv: list[str]) -> int:
    """`OPENSSL OUTPUT_DIR`: makes every certificate."""
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return USAGE
    openssl, out = argv
    failures = Generator(openssl, Path(out)).make(CERTIFICATES)
    for failure in failures:
        sys.stderr.write(failure.report())
    return FAILED if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
