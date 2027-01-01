"""dgst and its shortcuts (`md5` to `sha3-512`, `rmd160`, `sm3`,
`blake2b512`, `blake2s256`, `shake128`, `shake256`): digests, MACs and
signatures, as OpenSSL computes and reports them.

1. Every digest on an empty input, `abc` and 100000 bytes, in each output
   form (-hex, -c, -r, -binary), from files and standard input, with HMAC
   under keys shorter and longer than the hash block; SHAKE at lengths
   across its rate; every name of the default provider's digests.
2. For every key of `tests/fixtures/keys/keypairs.txt` and every digest,
   signatures both ways: baldssl signs and OpenSSL verifies, and baldssl
   verifies OpenSSL's signatures, with -verify and -prverify, on the
   message and on a changed one. ECDSA signatures differ (OpenSSL draws
   its nonces at random, baldssl follows RFC 6979), so they are checked by
   verification; Ed25519 signatures are compared byte for byte.
3. Errors: malformed signatures, keys that do not load, misused options.
4. RSA keys: RSASSA-PKCS1-v1_5 signatures, deterministic, compared byte for
   byte under every digest; RSASSA-PSS signatures OpenSSL makes, verified
   with the -sigopt parameters (padding, salt length, MGF1 digest) and the
   ways OpenSSL reads or refuses them, which differ between release lines;
   a key too short for the digest.

Most cases compare the exit status, standard output, and the report on
standard error: its first two lines without the lines of OpenSSL's error
stack, compared as a shell's command substitution reads them (`REPORT`).
The keys in PEM, the signatures cases read, and the inputs only a program
can make are the suite's shared inputs (`setup`).
"""

from __future__ import annotations

import hashlib
import re
import shutil

from .cases import Case, Input, Shared, Skip, Suite, SuiteSetup, skip_on
from .checks import (
    Compose,
    DropLines,
    FirstLines,
    Mask,
    OpenSSLAccepts,
    SameExit,
    SameFile,
    SameStderr,
    SameStdout,
    without_trailing_newlines,
)
from .lines import Line
from .tools import ROOT
from .wasi import NO_DEV_NULL, ONESHOT_ON_UNIX, UTF8_ARGUMENTS

KEYPAIRS = ROOT / "tests" / "fixtures" / "keys" / "keypairs.txt"

# A line of OpenSSL's error stack, wherever `:error:` falls in it.
ERROR_ANYWHERE = re.compile(rb".*:error:")
# How many lines of standard error the report keeps.
REPORT_LINES = 2
REPORT = Compose(
    DropLines(ERROR_ANYWHERE),
    FirstLines(REPORT_LINES),
    without_trailing_newlines,
)
"""The report on standard error: drop the error stack, then keep the first
two lines, then drop the trailing newlines. The order matters: keeping two
lines first could keep only error-stack lines."""
SAME = (SameExit(), SameStdout(), SameStderr(REPORT, REPORT))

# The inputs: an empty file, "abc", 100000 bytes (SHAKE256 output, fixed so
# that a failure can be rerun), and "abc!" for a changed message.
INPUTS: dict[str, bytes] = {
    "empty.txt": b"",
    "abc.txt": b"abc",
    "random.bin": hashlib.shake_256(b"baldssl interop dgst").digest(100_000),
    "other.txt": b"abc!",
}
DIGESTS = (
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha512-224",
    "sha512-256",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "rmd160",
    "sm3",
    "blake2b512",
    "blake2s256",
)
# The legacy provider's digests, which `-provider legacy` makes available.
LEGACY_DIGESTS = ("md4", "mdc2", "whirlpool")
# Every name the legacy provider gives them, in other cases.
LEGACY_NAMES = (
    "MD4",
    "Md4",
    "1.2.840.113549.2.4",
    "MDC2",
    "2.5.8.3.101",
    "WHIRLPOOL",
    "WhirlPool",
    "1.0.10118.3.0.55",
)
# Provider options that load the legacy provider, in either order, and some
# that do not.
WITH_LEGACY: tuple[tuple[str, ...], ...] = (
    ("-provider", "legacy"),
    ("-provider", "default", "-provider", "legacy"),
    ("-provider", "legacy", "-provider", "base"),
)
WITHOUT_LEGACY: tuple[tuple[str, ...], ...] = (
    (),
    ("-provider", "default"),
    ("-provider", "base"),
    ("-provider", "null"),
)
# An HMAC key longer than every digest's block (144 bytes for SHA3-224).
LONG_KEY = "k" * 200
# SHAKE output lengths across the rates (168 and 136 bytes) and multiples.
SHAKE_LENGTHS = (
    1,
    16,
    32,
    64,
    135,
    136,
    137,
    167,
    168,
    169,
    272,
    336,
    337,
    1000,
)
# -xoflen values that are refused, in every line.
BAD_LENGTHS = (
    "0",
    "-1",
    "x",
    "2147483647x",
    "2147483648",
    "99999999999",
    " 9",
    "+9",
)
# -xoflen values in other bases: no length or 10 to 4.0 (atoi), 16 and 8
# from 4.1 (checked).
BASED_LENGTHS = ("0x10", "010", "0X1F", "0007")
# Every name of the default provider's digests, in any case.
DIGEST_NAMES = (
    "SHA-256",
    "sha2-256",
    "2.16.840.1.101.3.4.2.1",
    "SSL3-MD5",
    "1.2.840.113549.2.5",
    "SHA-1",
    "ssl3-sha1",
    "1.3.14.3.2.26",
    "SHA2-224",
    "SHA-384",
    "sha2-512",
    "SHA-512/224",
    "sha2-512/256",
    "2.16.840.1.101.3.4.2.10",
    "ripemd160",
    "RIPEMD",
    "RIPEMD-160",
    "1.3.36.3.2.1",
    "SM3",
    "1.2.156.10197.1.401",
    "BLAKE2B-512",
    "BLAKE2s256",
    "1.3.6.1.4.1.1722.12.2.1.16",
    "1.3.6.1.4.1.1722.12.2.2.8",
)
# The digests a key signs with: every one for ECDSA, and the default ("").
SIGNING_DIGESTS = (*(f"-{d}" for d in DIGESTS), "")
# A signature in hexadecimal, as `-hex` prints it after `= `.
HEX_SIGNATURE = re.compile(rb"= [0-9a-f]+")
# One more byte than the 16 MiB OpenSSL reads one-shot input to, to 4.0.
BIG_LENGTH = 16 * 1024 * 1024 + 1
# Malformed signatures: 10 bytes of junk, and the DER of two SEQUENCEs of
# INTEGERs, one with r = 0 and one with r = -1, which no signature has.
JUNK = hashlib.shake_256(b"baldssl interop junk signature").digest(10)
ZERO_SIG = bytes.fromhex("3006020100020101")
NEG_SIG = bytes.fromhex("30060201ff020101")
# How much of a good signature `trunc.sig` keeps.
TRUNCATED = 20

# The digests tried with an RSA key: those it signs with, SM3, which
# OpenSSL 3.0 refuses, BLAKE2 and SHAKE, which every line refuses, and the
# default.
RSA_DIGESTS = (
    "-md5",
    "-sha1",
    "-sha224",
    "-sha256",
    "-sha384",
    "-sha512",
    "-sha512-224",
    "-sha512-256",
    "-sha3-224",
    "-sha3-256",
    "-sha3-384",
    "-sha3-512",
    "-rmd160",
    "-sm3",
    "-blake2b512",
    "-blake2s256",
    "-shake128",
    "",
)
# Those OpenSSL refuses to set on an RSA key, on every line and in 3.0.
NOT_WITH_RSA = ("-blake2b512", "-blake2s256", "-shake128")
NOT_WITH_RSA_ON_30 = (*NOT_WITH_RSA, "-sm3")
SM3_REFUSED_ON_30 = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0 sets no SM3 on an RSA key, and creates -out before "
    "refusing it, where baldssl creates nothing",
)
# The PSS signatures OpenSSL makes in the setup: the name, the digest, and
# the -sigopts after `rsa_padding_mode:pss`.
PSS_SIGNATURES = (
    ("pss-auto", "-sha256", ()),
    ("pss-digest", "-sha256", ("rsa_pss_saltlen:digest",)),
    ("pss-max", "-sha256", ("rsa_pss_saltlen:max",)),
    ("pss-0", "-sha256", ("rsa_pss_saltlen:0",)),
    ("pss-mgf1", "-sha384", ("rsa_mgf1_md:sha1",)),
    ("pss-rmd160", "-rmd160", ()),
    ("pss-sha3", "-sha3-256", ()),
)
# The digests every signature is verified with, its own and others.
PSS_DIGESTS = ("-sha256", "-sha384", "-rmd160", "-sha3-256")
# Every signature the -sigopt cases verify: PKCS#1 v1.5, and the PSS ones.
RSA_SIGNATURES = ("pkcs1", *(name for name, _, _ in PSS_SIGNATURES))
# The -sigopt combinations, each space-separated sigopt given in order:
# accepted, refused, ignored, misspelled, and the salt lengths each release
# line reads its own way.
SIGOPTS = (
    "",
    "rsa_padding_mode:pss",
    "rsa_padding_mode:pss rsa_pss_saltlen:32",
    "rsa_padding_mode:pss rsa_pss_saltlen:20",
    "rsa_padding_mode:pss rsa_pss_saltlen:0",
    "rsa_padding_mode:pss rsa_pss_saltlen:max",
    "rsa_padding_mode:pss rsa_pss_saltlen:auto-digestmax",
    "rsa_padding_mode:pss rsa_pss_saltlen:-1",
    "rsa_padding_mode:pss rsa_pss_saltlen:-3",
    "rsa_padding_mode:pss rsa_pss_saltlen:-5",
    "rsa_padding_mode:pss rsa_pss_saltlen:32abc",
    "rsa_padding_mode:pss rsa_pss_saltlen:abc",
    "rsa_padding_mode:pss rsa_pss_saltlen:+32",
    "rsa_padding_mode:pss rsa_pss_saltlen:4294967328",
    "rsa_padding_mode:pss rsa_pss_saltlen:2147483648",
    "rsa_padding_mode:pss saltlen:32",
    "rsa_padding_mode:pss rsa_mgf1_md:sha1",
    "rsa_padding_mode:pss rsa_mgf1_md:SHA-256",
    "rsa_padding_mode:pss rsa_mgf1_md:2.16.840.1.101.3.4.2.1",
    "rsa_padding_mode:pss mgf1-digest:sha1",
    "rsa_padding_mode:pss rsa_mgf1_md:foo",
    "rsa_padding_mode:pss rsa_mgf1_md:sm3",
    "rsa_padding_mode:pss rsa_mgf1_md:blake2b512",
    "rsa_padding_mode:pss rsa_mgf1_md:shake128",
    "rsa_padding_mode:pss rsa_padding_mode:pkcs1",
    "rsa_padding_mode:pss rsa_padding_mode:oaep",
    "rsa_padding_mode:pss rsa_padding_mode:PSS",
    "RSA_PADDING_MODE:pss",
    "pad-mode:pss",
    "PAD-MODE:pss",
    "rsa_padding_mode:",
    "rsa_padding_mode:pss:x",
    "rsa_padding_mode:none",
    "rsa_pss_saltlen:20",
    "rsa_mgf1_md:sha1",
    "foo:1",
    "nocolon",
    ":pss",
)
# How many bytes of a PKCS#1 v1.5 signature `rsashort.sig` keeps.
RSA_SHORT = 100

SHAKE_DEFAULT = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0 gives SHAKE a default length (16 and 32 bytes), "
    "which 3.4 dropped; baldssl does not imitate 3.0 in new behaviour",
)
NO_ED25519 = skip_on(
    Line.V3_0, reason="OpenSSL 3.0 cannot sign with Ed25519 in dgst"
)
ED25519_REFUSED = Skip(
    frozenset(line for line in Line if line is not Line.V3_0),
    "from 3.5 dgst signs with Ed25519; this is 3.0's refusal",
)


def keys() -> list[tuple[str, bytes]]:
    """Each key of keypairs.txt: its curve, and its PKCS#8 DER."""
    out = []
    for line in KEYPAIRS.read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        fields = line.split()
        out.append((fields[0], bytes.fromhex(fields[-1])))
    return out


def digests_of(curve: str) -> tuple[str, ...]:
    """The digests a key signs with: Ed25519 takes none."""
    return ("",) if curve == "ED25519" else SIGNING_DIGESTS


def label(digest: str) -> str:
    return digest or "default"


def _name(args: tuple[str, ...], stdin: str) -> str:
    return f"[{' '.join(args)}] < {stdin}"


def _case(
    args: tuple[str, ...],
    stdin: str = "abc.txt",
    files: dict[str, Input] | None = None,
    skips: tuple[Skip, ...] = (),
    prefix: str = "",
) -> Case:
    """A case compared with `SAME`, its input files the needed ones of
    `INPUTS` and `files`."""
    named = {**INPUTS, **(files or {})}
    needed = {n: v for n, v in named.items() if n in args or n == stdin}
    return Case(
        prefix + _name(args, stdin),
        args,
        SAME,
        stdin=INPUTS.get(stdin, b""),
        files=needed,
        skips=skips,
    )


def _digest_cases() -> list[Case]:
    out = []
    for d in DIGESTS:
        for f in ("empty.txt", "abc.txt", "random.bin"):
            out += [
                _case(("dgst", f"-{d}", f), f),
                _case(("dgst", f"-{d}", "-c", f), f),
                _case(("dgst", f"-{d}", "-r", f), f),
                _case(("dgst", f"-{d}", "-binary", f), f),
                _case(("dgst", f"-{d}"), f),
                _case((d, f), f),
                _case(("dgst", f"-{d}", "-hmac", "secret", f), f),
                _case(("dgst", f"-{d}", "-hmac", LONG_KEY, "-r", f), f),
                _case(("dgst", f"-{d}", "-hmac", "secret"), f),
            ]
        out.append(
            _case(("dgst", f"-{d}", "abc.txt", "empty.txt", "random.bin"))
        )
    for d in ("shake128", "shake256"):
        for n in SHAKE_LENGTHS:
            for f in ("empty.txt", "abc.txt", "random.bin"):
                out.append(_case(("dgst", f"-{d}", "-xoflen", str(n), f), f))
        for f in ("empty.txt", "abc.txt", "random.bin"):
            out += [
                _case(("dgst", f"-{d}", "-xoflen", "40", "-c", f), f),
                _case(("dgst", f"-{d}", "-xoflen", "40", "-r", f), f),
                _case(("dgst", f"-{d}", "-xoflen", "40", "-binary", f), f),
                _case(("dgst", f"-{d}", "-xoflen", "40"), f),
                _case((d, "-xoflen", "40", f), f),
                _case(("dgst", "-xoflen", "40", f"-{d}", f), f),
                _case(("dgst", f"-{d}", f), f, skips=(SHAKE_DEFAULT,)),
                _case((d, f), f, skips=(SHAKE_DEFAULT,)),
            ]
        out += [
            _case(
                (
                    "dgst",
                    f"-{d}",
                    "-xoflen",
                    "9",
                    "abc.txt",
                    "empty.txt",
                    "random.bin",
                )
            ),
            _case(("dgst", f"-{d}", "-xoflen", "9", "abc.txt", "missing.txt")),
            _case(
                ("dgst", f"-{d}", "abc.txt", "missing.txt"),
                skips=(SHAKE_DEFAULT,),
            ),
        ]
        out += [
            _case(("dgst", f"-{d}", "-xoflen", n, "abc.txt"))
            for n in BAD_LENGTHS
        ]
        out += [
            _case(
                ("dgst", f"-{d}", "-xoflen", n, "abc.txt"),
                skips=(SHAKE_DEFAULT,),
            )
            for n in BASED_LENGTHS
        ]
        out.append(
            _case(
                ("dgst", f"-{d}", "-xoflen", "8", "-hmac", "secret", "abc.txt")
            )
        )
    for named in ("-sha256", "-md5", "-sha3-256", None):
        xof = ("-xoflen", "8", "abc.txt")
        out.append(
            _case(("dgst", *xof) if named is None else ("dgst", named, *xof))
        )
    # 0x10 is no length to 4.0, which SHA-256 takes, and 16 from 4.1, which
    # it refuses.
    out.append(_case(("dgst", "-sha256", "-xoflen", "0x10", "abc.txt")))
    for d in DIGEST_NAMES:
        out.append(_case(("dgst", f"-{d}", "abc.txt")))
        out.append(_case(("dgst", f"-{d}", "-hmac", "secret", "abc.txt")))
    out += [
        # SHAKE by its other names, with a length: OpenSSL 3.0 gives it a
        # default.
        _case(("dgst", "-SHAKE-128", "-xoflen", "8", "abc.txt")),
        _case(("dgst", "-2.16.840.1.101.3.4.2.12", "-xoflen", "8", "abc.txt")),
        _case(("dgst", "-SHAKE-256", "-xoflen", "20", "abc.txt")),
        _case(("shake128", "-xoflen", "4", "abc.txt")),
        _case(("dgst", "abc.txt")),
        _case(("dgst", "-hmac", "secret", "abc.txt")),
    ]
    # The key is the argument's bytes, not text: a byte that is not UTF-8
    # (here 0xff, passed as a surrogate escape) is kept as it is.
    raw = ("dgst", "-hmac", "k\udcffe", "abc.txt")
    case = _case(raw)
    out.append(
        Case(
            "[dgst -hmac k\\377e abc.txt] < abc.txt",
            raw,
            SAME,
            stdin=b"abc",
            files=case.files,
            skips=(UTF8_ARGUMENTS,),
        )
    )
    out += [
        _case(("dgst", "abc.txt", "missing.txt", "abc.txt")),
        _case(("dgst", "abc.txt", "-sha1")),
        _case(("dgst", "--", "abc.txt")),
        _case(("dgst", "-sha256", "-out", "out.txt", "abc.txt")),
        Case(
            "dgst -out",
            ("dgst", "-sha256", "-out", "out.txt", "abc.txt"),
            (SameExit(), SameFile("out.txt")),
            files={"abc.txt": INPUTS["abc.txt"]},
        ),
    ]
    return out


def _legacy_cases() -> list[Case]:
    """The legacy provider's digests: computed with `-provider legacy`,
    wherever it is on the line; without it, accepted and failing when set
    up to 3.6 (with no provider option), unknown otherwise. A provider
    baldssl does not have is refused as OpenSSL cannot load it."""
    files: dict[str, Input] = {"ec.pem": Shared("ec.pem")}
    out = []
    for d in LEGACY_DIGESTS:
        for f in ("empty.txt", "abc.txt", "random.bin"):
            for more in ((), ("-c",), ("-r",), ("-binary",)):
                out.append(
                    _case(("dgst", f"-{d}", *WITH_LEGACY[0], *more, f), f)
                )
            out += [
                _case(("dgst", f"-{d}", *WITH_LEGACY[0], "-hmac", key, f), f)
                for key in ("secret", LONG_KEY)
            ]
        for providers in WITH_LEGACY:
            out.append(_case(("dgst", *providers, f"-{d}")))
        for providers in WITHOUT_LEGACY:
            out += [
                _case(("dgst", f"-{d}", *providers)),
                _case(("dgst", f"-{d}", *providers, "-hmac", "k")),
                _case(
                    ("dgst", f"-{d}", *providers, "-sign", "ec.pem"),
                    files=files,
                ),
                _case(("dgst", f"-{d}", *providers, "-out", "out.bin")),
            ]
        out += [
            _case(("dgst", f"-{d}", *WITH_LEGACY[0], "-xoflen", "8")),
            _case(("dgst", f"-{d}", "-xoflen", "8")),
        ]
    for name in LEGACY_NAMES:
        out += [
            _case(("dgst", f"-{name}", *WITH_LEGACY[0])),
            _case(("dgst", f"-{name}")),
        ]
    out += [
        _case(("dgst", "-sha256", *providers))
        # With no provider option, it is a case of `_digest_cases`.
        for providers in (*WITH_LEGACY, *WITHOUT_LEGACY)
        if providers
    ]
    out += [
        _case(("dgst", "-md4", "-provider", "nosuch")),
        _case(("dgst", "-provider", "nosuch", "-provider", "legacy", "-md4")),
        _case(("dgst", "-provider", "legacy", "-provider", "nosuch", "-md4")),
    ]
    return out


def _key_files(n: int, digest: str) -> dict[str, Input]:
    return {
        "key.pem": Shared(f"keys/{n}/key.pem"),
        "pub.pem": Shared(f"keys/{n}/pub.pem"),
        "key.der": Shared(f"keys/{n}/key.der"),
        "o.sig": Shared(f"keys/{n}/{label(digest)}/o.sig"),
        "b.sig": Shared(f"keys/{n}/{label(digest)}/b.sig"),
    }


def _signature_cases() -> list[Case]:
    out = []
    args: tuple[str, ...]
    for n, (curve, _) in enumerate(keys(), 1):
        ed = curve == "ED25519"
        prefix = f"key {n} {curve}: "
        skips = (NO_ED25519,) if ed else ()
        for d in digests_of(curve):
            dd = (d,) if d else ()
            files = _key_files(n, d)
            what = f"key {n} {curve} {label(d)}"
            if ed:
                # OpenSSL 3.0 refuses to sign with Ed25519 in dgst.
                for args in (
                    ("dgst", "-sign", "key.pem", "abc.txt"),
                    (
                        "dgst",
                        "-verify",
                        "pub.pem",
                        "-signature",
                        "key.der",
                        "abc.txt",
                    ),
                ):
                    out.append(
                        _case(
                            args,
                            files=files,
                            skips=(ED25519_REFUSED,),
                            prefix=prefix,
                        )
                    )
            out.append(
                Case(
                    f"{what}: OpenSSL verifies baldssl's signature",
                    (
                        "dgst",
                        *dd,
                        "-sign",
                        "key.pem",
                        "-out",
                        "sig.bin",
                        "abc.txt",
                    ),
                    (
                        SameExit(),
                        OpenSSLAccepts(
                            [
                                "dgst",
                                *dd,
                                "-verify",
                                "pub.pem",
                                "-signature",
                                "sig.bin",
                                "abc.txt",
                            ]
                        ),
                    ),
                    files={**files, "abc.txt": INPUTS["abc.txt"]},
                    skips=skips,
                )
            )
            for args in (
                (
                    "dgst",
                    *dd,
                    "-verify",
                    "pub.pem",
                    "-signature",
                    "o.sig",
                    "abc.txt",
                ),
                (
                    "dgst",
                    *dd,
                    "-prverify",
                    "key.pem",
                    "-signature",
                    "o.sig",
                    "abc.txt",
                ),
                (
                    "dgst",
                    *dd,
                    "-verify",
                    "pub.pem",
                    "-signature",
                    "o.sig",
                    "other.txt",
                ),
                (
                    "dgst",
                    *dd,
                    "-verify",
                    "pub.pem",
                    "-signature",
                    "b.sig",
                    "other.txt",
                ),
            ):
                out.append(_case(args, files=files, skips=skips, prefix=prefix))
            if ed:
                out.append(
                    Case(
                        f"{what}: the signature is OpenSSL's",
                        (
                            "dgst",
                            "-sign",
                            "key.pem",
                            "-out",
                            "sig.bin",
                            "abc.txt",
                        ),
                        (SameExit(), SameFile("sig.bin")),
                        files={**files, "abc.txt": INPUTS["abc.txt"]},
                        skips=skips,
                    )
                )
                for args, stdin in (
                    (
                        ("dgst", "-sign", "key.pem", "-hex", "abc.txt"),
                        "abc.txt",
                    ),
                    (("dgst", "-sign", "key.pem", "-hex", "-c"), "abc.txt"),
                    (
                        ("dgst", "-sign", "key.pem", "-sha256", "abc.txt"),
                        "abc.txt",
                    ),
                ):
                    out.append(_case(args, stdin, files, skips, prefix))
            else:
                # ECDSA signatures differ: the label must be OpenSSL's.
                masked = Mask(HEX_SIGNATURE, b"= <signature>")
                out.append(
                    Case(
                        f"{what}: -hex label",
                        ("dgst", *dd, "-sign", "key.pem", "-hex", "abc.txt"),
                        (SameExit(), SameStdout(masked, masked)),
                        files={**files, "abc.txt": INPUTS["abc.txt"]},
                    )
                )
        # After the digests: misused options, with this key's files and the
        # last signature baldssl made (the previous key's where it made
        # none, as OpenSSL 3.0 refuses Ed25519).
        files = {**_key_files(n, ""), "b.sig": Shared(f"keys/{n}/last-b.sig")}
        for args in (
            ("dgst", "-sign", "key.pem", "-verify", "pub.pem", "abc.txt"),
            ("dgst", "-sign", "key.pem", "abc.txt", "abc.txt"),
            ("dgst", "-verify", "key.pem", "-signature", "b.sig", "abc.txt"),
            ("dgst", "-sign", "key.pem", "-signature", "b.sig", "abc.txt"),
            ("dgst", "-sign", "pub.pem", "abc.txt"),
            (
                "dgst",
                "-keyform",
                "DER",
                "-sign",
                "key.der",
                "-verify",
                "pub.pem",
                "-signature",
                "b.sig",
                "abc.txt",
            ),
        ):
            out.append(_case(args, files=files, prefix=prefix))
    return out


def _one_shot_cases() -> list[Case]:
    """Ed25519 signs its input in one piece: over 16 MiB from a file and
    from standard input, and a named file that is not a regular file, which
    OpenSSL 4.1 maps into memory where the lines before read it."""
    files: dict[str, Input] = {
        "ed.pem": Shared("ed.pem"),
        "big.bin": Shared("big.bin"),
    }
    big = bytes(BIG_LENGTH)
    out = [
        Case(
            _name(("dgst", "-sign", "ed.pem", "-hex", "big.bin"), "big.bin"),
            ("dgst", "-sign", "ed.pem", "-hex", "big.bin"),
            SAME,
            stdin=big,
            files=files,
            skips=(NO_ED25519, ONESHOT_ON_UNIX),
        ),
        Case(
            _name(("dgst", "-sign", "ed.pem", "-hex"), "big.bin"),
            ("dgst", "-sign", "ed.pem", "-hex"),
            SAME,
            stdin=big,
            files={"ed.pem": Shared("ed.pem")},
            skips=(NO_ED25519, ONESHOT_ON_UNIX),
        ),
    ]
    for args, skips in (
        (
            ("dgst", "-sign", "ed.pem", "-hex", "/dev/null"),
            (NO_ED25519, NO_DEV_NULL),
        ),
        (("dgst", "-sign", "ed.pem", "-hex", "empty.txt"), (NO_ED25519,)),
        (
            (
                "dgst",
                "-sign",
                "ed.pem",
                "-hex",
                "abc.txt",
                "/dev/null",
                "abc.txt",
            ),
            (NO_ED25519,),
        ),
    ):
        out.append(_case(args, files={"ed.pem": Shared("ed.pem")}, skips=skips))
    return out


def _error_cases() -> list[Case]:
    files: dict[str, Input] = {
        "ec.pem": Shared("ec.pem"),
        "ecpub.pem": Shared("ecpub.pem"),
        "good.sig": Shared("good.sig"),
        "junk.sig": JUNK,
        "trunc.sig": Shared("trunc.sig"),
        "trail.sig": Shared("trail.sig"),
        "ber.sig": Shared("ber.sig"),
        "zero.sig": ZERO_SIG,
        "neg.sig": NEG_SIG,
        "empty.sig": b"",
    }
    out = [
        _case(
            (
                "dgst",
                "-verify",
                "ecpub.pem",
                "-signature",
                f"{s}.sig",
                "abc.txt",
            ),
            files=files,
        )
        for s in (
            "junk",
            "trunc",
            "trail",
            "ber",
            "zero",
            "neg",
            "empty",
            "missing",
        )
    ]
    for args in (
        ("dgst", "-verify", "ecpub.pem", "abc.txt"),
        ("dgst", "-verify", "abc.txt", "-signature", "good.sig", "abc.txt"),
        ("dgst", "-verify", "missing.pem", "-signature", "good.sig", "abc.txt"),
        ("dgst", "-sign", "abc.txt", "abc.txt"),
        ("dgst", "-sign", "missing.pem", "abc.txt"),
        ("dgst", "-keyform", "XYZ", "-sign", "ec.pem", "abc.txt"),
        ("dgst", "-hmac", "k", "-sign", "ec.pem", "abc.txt"),
        ("dgst", "-hmac", "k", "-signature", "good.sig", "abc.txt"),
        ("dgst", "-hmac", "k", "-signature", "missing.sig", "abc.txt"),
        ("dgst", "-sha256", "-xoflen", "3", "abc.txt"),
        ("sha256", "-sign", "ec.pem", "abc.txt", "abc.txt"),
    ):
        out.append(_case(args, files=files))
    return out


def _rsa_files(digest: str) -> dict[str, Input]:
    """The RSA keys and signatures the cases read; `o.sig` is OpenSSL's
    PKCS#1 v1.5 signature of `abc` with `digest`."""
    files: dict[str, Input] = {
        name: Shared(name)
        for name in (
            "rsa.pem",
            "rsapub.pem",
            "rsa.der",
            "rsa512.pem",
            "rsa3.pem",
            "rsashort.sig",
            "ec.pem",
            *(f"{sig}.sig" for sig in RSA_SIGNATURES),
        )
    }
    files["o.sig"] = Shared(f"rsa/{label(digest)}/o.sig")
    return files


def _rsa_cases() -> list[Case]:
    """RSA keys: signatures under every digest, the refusals, and PSS
    signatures under every -sigopt combination."""
    prefix = "RSA: "
    out = []
    for d in RSA_DIGESTS:
        dd = (d,) if d else ()
        files = _rsa_files(d)
        # PKCS#1 v1.5 is deterministic: the signature is OpenSSL's. Where
        # the digest is refused, `-sign -hex` below compares the refusal.
        if d not in NOT_WITH_RSA:
            out.append(
                Case(
                    f"RSA {label(d)}: the signature is OpenSSL's",
                    (
                        *("dgst", *dd, "-sign", "rsa.pem"),
                        "-out",
                        "sig.bin",
                        "abc.txt",
                    ),
                    (SameExit(), SameFile("sig.bin")),
                    files={
                        "rsa.pem": files["rsa.pem"],
                        "abc.txt": INPUTS["abc.txt"],
                    },
                    skips=(SM3_REFUSED_ON_30,) if d == "-sm3" else (),
                )
            )
        verify = ("dgst", *dd, "-verify", "rsapub.pem", "-signature", "o.sig")
        prverify = ("dgst", *dd, "-prverify", "rsa.pem", "-signature", "o.sig")
        for args in (
            ("dgst", *dd, "-sign", "rsa.pem", "-hex", "abc.txt"),
            ("dgst", *dd, "-sign", "rsa.pem", "-hex"),
            (*verify, "abc.txt"),
            (*prverify, "abc.txt"),
            (*verify, "other.txt"),
        ):
            out.append(_case(args, files=files, prefix=f"RSA {label(d)}: "))
    files = _rsa_files("")
    for args in (
        # PKCS#1 v1.5 under the wrong digest is one of the -sigopt cases.
        ("dgst", "-verify", "rsapub.pem", "-signature", "rsashort.sig"),
        ("dgst", "-verify", "rsa.pem", "-signature", "pkcs1.sig"),
        (
            "dgst",
            "-keyform",
            "DER",
            "-prverify",
            "rsa.der",
            "-signature",
            "pkcs1.sig",
        ),
        ("dgst", "-sign", "rsa.pem", "-signature", "pkcs1.sig"),
        ("dgst", "-sha512", "-sign", "rsa512.pem"),
        ("dgst", "-sha256", "-sign", "rsa512.pem", "-hex"),
        ("dgst", "-sha256", "-sign", "rsa3.pem", "-hex"),
        ("dgst", "-sha256", "-prverify", "rsa3.pem", "-signature", "pkcs1.sig"),
    ):
        out.append(_case((*args, "abc.txt"), files=files, prefix=prefix))
    for sigopts in SIGOPTS:
        so = tuple(w for o in sigopts.split() for w in ("-sigopt", o))
        for sig in RSA_SIGNATURES:
            for d in PSS_DIGESTS:
                args = ("dgst", d, "-verify", "rsapub.pem", *so, "-signature")
                out.append(
                    _case(
                        (*args, f"{sig}.sig", "abc.txt"),
                        files=files,
                        prefix=prefix,
                    )
                )
    # -sigopt without a key, with a MAC key, with an EC key, before the
    # signature is read, and a salt length when signing.
    for args in (
        ("dgst", "-sigopt", "foo:1"),
        ("dgst", "-hmac", "k", "-sigopt", "rsa_padding_mode:pss"),
        ("dgst", "-sign", "ec.pem", "-sigopt", "rsa_padding_mode:pss"),
        (
            "dgst",
            "-verify",
            "rsapub.pem",
            "-sigopt",
            "foo:1",
            "-signature",
            "missing.sig",
        ),
        ("dgst", "-verify", "rsapub.pem", "-sigopt", "foo:1"),
        ("dgst", "-sign", "rsa.pem", "-sigopt", "rsa_pss_saltlen:auto"),
    ):
        out.append(_case((*args, "abc.txt"), files=files, prefix=prefix))
    return out


# The file the failures below name with `-out`.
OUT = "out.bin"


def _output_cases() -> list[Case]:
    """`-out` once a check of the options has passed: OpenSSL opens it
    (`bio_open_default` in `apps/dgst.c`) before it loads a key, so every
    later failure leaves it, empty."""
    files: dict[str, Input] = {
        "ec.pem": Shared("ec.pem"),
        "ed.pem": Shared("ed.pem"),
    }
    out = []
    for args in (
        ("dgst", "-sign", "missing.pem", "-out", OUT, "abc.txt"),
        ("dgst", "-hmac", "k", "-sign", "ec.pem", "-out", OUT, "abc.txt"),
        ("dgst", "-sha256", "-sign", "ed.pem", "-out", OUT, "abc.txt"),
        ("dgst", "-sign", "ed.pem", "-out", OUT, "abc.txt"),
    ):
        named = {**INPUTS, **files}
        out.append(
            Case(
                _name(args, "abc.txt"),
                args,
                (*SAME, SameFile(OUT)),
                files={n: v for n, v in named.items() if n in args},
            )
        )
    return out


def _ed448_cases() -> list[Case]:
    """Ed448, from a key OpenSSL made: signing (refused by 3.0, which signs
    no key in one shot), verifying both tools' signatures, and the hex
    output's label."""
    files: dict[str, Input] = {
        "ed448.pem": Shared("ed448.pem"),
        "ed448pub.pem": Shared("ed448pub.pem"),
    }
    out = [
        _case(args, files=files)
        for args in (
            ("dgst", "-sign", "ed448.pem", "-hex", "abc.txt"),
            ("dgst", "-sign", "ed448.pem", "-out", "s.bin", "abc.txt"),
            ("dgst", "-sha256", "-sign", "ed448.pem", "abc.txt"),
        )
    ]
    out[1] = Case(
        out[1].name,
        out[1].args,
        (*SAME, SameFile("s.bin")),
        files=out[1].files,
    )
    return out


def _legacy_shortcut_cases() -> list[Case]:
    """The legacy digests' shortcuts: to 3.6 `dgst -<name>`, the name
    resolved after the options; from 4.0, `md4` and `mdc2` compute SHA-256
    whatever the options load, and `whirlpool` is no command. And every
    shortcut under provider options: to 3.6 they leave the default provider
    out unless they name it, from 4.0 it stays."""
    out = []
    for d in ("sha256", "md5", "sha3-256"):
        # With no provider option, it is a case of `_digest_cases`.
        out += [
            _case((d, *providers, "abc.txt"))
            for providers in (*WITH_LEGACY, *WITHOUT_LEGACY)
            if providers
        ]
        out += [
            _case((d, "-provider", "legacy", "-hmac", "k", "abc.txt")),
            _case((d, "-provider", "base", "-out", "out.bin", "abc.txt")),
            _case((d, "-provider", "legacy", "-md4", "abc.txt")),
        ]
    out += [
        _case(("md4", "-provider", "legacy", "-hmac", "k", "-out", "out.bin")),
        _case(("md4", "-provider", "legacy", "-provider", "default", "-sha1")),
        _case(("dgst", "-provider", "legacy", "-hmac", "k", "abc.txt")),
    ]
    for d in LEGACY_DIGESTS:
        for providers in (*WITH_LEGACY, *WITHOUT_LEGACY):
            out += [
                _case((d, *providers, "abc.txt")),
                _case((d, *providers)),
            ]
        out += [
            _case((d, *WITH_LEGACY[0], "-r", "random.bin"), "random.bin"),
            _case((d, *WITH_LEGACY[0], "-hmac", "secret", "abc.txt")),
            _case((d, "-hmac", "k", "abc.txt")),
            _case((d, *WITH_LEGACY[0], "-sha1", "abc.txt")),
            _case((d, "-sha512", "abc.txt")),
            _case((d, "-md5", *WITH_LEGACY[0], f"-{d}")),
            _case((d, "-provider", "nosuch")),
        ]
    return out


# A directory with no provider module: OpenSSL finds no legacy provider in it,
# and finds the built-in ones whatever it is.
NO_MODULES = "/nonexistent"


def _provider_path_cases() -> list[Case]:
    """`-provider-path`, where baldssl and OpenSSL agree: after the
    `-provider` it would change, alone, where it counts as a provider
    option, and with the built-in providers. Before `-provider legacy` it
    differs, as baldssl's legacy provider is built in."""
    path = ("-provider-path", NO_MODULES)
    out = [
        _case(("dgst", "-provider", "legacy", *path, "-md4", "abc.txt")),
        _case(("dgst", *path, "-md4", "abc.txt")),
        _case(("dgst", *path, "-sha1", "abc.txt")),
        _case(("dgst", *path, "-provider", "default", "-sha256", "abc.txt")),
        _case(("dgst", *path, "-provider", "base", "abc.txt")),
        _case(("dgst", *path, "-provider", "nosuch", "abc.txt")),
        _case(("dgst", "-provider-path")),
        _case(("sha256", *path, "abc.txt")),
        _case(("sha256", *path, "-provider", "base", "abc.txt")),
    ]
    out += [_case((d, *path, "abc.txt")) for d in LEGACY_DIGESTS]
    return out


def cases() -> list[Case]:
    """Digests and MACs, signatures with every key, one-shot inputs, and
    errors."""
    if not KEYPAIRS.is_file():
        # Without the fixtures, no case can be listed; this one names what
        # is missing, which `make interop` reports before running.
        return [Case("fixtures", ("dgst",), SAME, files={"keys": KEYPAIRS})]
    return [
        *_digest_cases(),
        *_signature_cases(),
        *_one_shot_cases(),
        *_error_cases(),
        *_rsa_cases(),
        *_output_cases(),
        *_ed448_cases(),
        *_legacy_cases(),
        *_legacy_shortcut_cases(),
        *_provider_path_cases(),
    ]


def setup(s: SuiteSetup) -> None:
    """The keys in PEM with their public keys, and the signatures the cases
    read: OpenSSL's and baldssl's of `abc` with every digest, a good P-256
    signature and the malformed ones made from it, and 16 MiB and a byte."""
    openssl, baldssl = s.pair.openssl, s.pair.baldssl
    (s.directory / "abc.txt").write_bytes(INPUTS["abc.txt"])
    no_ed25519 = s.pair.line is Line.V3_0
    last = b""
    for n, (curve, der) in enumerate(keys(), 1):
        d = s.directory / "keys" / str(n)
        d.mkdir(parents=True)
        k = f"keys/{n}"
        (d / "key.der").write_bytes(der)
        s.run(
            openssl,
            "pkey",
            "-inform",
            "DER",
            "-in",
            f"{k}/key.der",
            "-out",
            f"{k}/key.pem",
        )
        s.run(
            openssl,
            "pkey",
            "-in",
            f"{k}/key.pem",
            "-pubout",
            "-out",
            f"{k}/pub.pem",
        )
        for digest in digests_of(curve):
            (d / label(digest)).mkdir()
            if curve == "ED25519" and no_ed25519:
                continue
            dd = (digest,) if digest else ()
            sig = f"{k}/{label(digest)}"
            for who, tool in (("b", baldssl), ("o", openssl)):
                s.run(
                    tool,
                    "dgst",
                    *dd,
                    "-sign",
                    f"{k}/key.pem",
                    "-out",
                    f"{sig}/{who}.sig",
                    "abc.txt",
                )
            last = (s.directory / sig / "b.sig").read_bytes()
        (d / "last-b.sig").write_bytes(last)
    ed = next(n for n, (c, _) in enumerate(keys(), 1) if c == "ED25519")
    ec = next(n for n, (c, _) in enumerate(keys(), 1) if c == "P-256")
    for name, source in (
        ("ed.pem", f"keys/{ed}/key.pem"),
        ("ec.pem", f"keys/{ec}/key.pem"),
        ("ecpub.pem", f"keys/{ec}/pub.pem"),
    ):
        (s.directory / name).write_bytes((s.directory / source).read_bytes())
    (s.directory / "big.bin").write_bytes(bytes(BIG_LENGTH))
    s.run(openssl, "dgst", "-sign", "ec.pem", "-out", "good.sig", "abc.txt")
    good = (s.directory / "good.sig").read_bytes()
    (s.directory / "trunc.sig").write_bytes(good[:TRUNCATED])
    (s.directory / "trail.sig").write_bytes(good + b"\0")
    # The SEQUENCE's length in BER's long form, which DER forbids.
    (s.directory / "ber.sig").write_bytes(b"\x30\x81" + good[1:])
    # An Ed448 key, which the fixtures do not have: EdDSA is
    # deterministic, so both sides still sign it to the same bytes.
    s.openssl("genpkey", "-algorithm", "ED448", "-out", "ed448.pem")
    s.openssl("pkey", "-in", "ed448.pem", "-pubout", "-out", "ed448pub.pem")
    rsa_setup(s)


def rsa_setup(s: SuiteSetup) -> None:
    """An RSA key of OpenSSL's default size, its public key and DER, a
    512-bit one; OpenSSL's PKCS#1 v1.5 signature of `abc` with each digest,
    a truncated one, and its PSS signatures."""
    s.openssl("genpkey", "-quiet", "-algorithm", "RSA", "-out", "rsa.pem")
    s.openssl("pkey", "-in", "rsa.pem", "-pubout", "-out", "rsapub.pem")
    s.openssl("pkey", "-in", "rsa.pem", "-outform", "DER", "-out", "rsa.der")
    s.openssl(
        "genpkey",
        "-quiet",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:512",
        "-out",
        "rsa512.pem",
    )
    # A key of three primes (multi(1)), which signs with the CRT over all
    # three.
    s.openssl(
        *("genpkey", "-quiet", "-algorithm", "RSA"),
        *("-pkeyopt", "rsa_keygen_primes:3", "-out", "rsa3.pem"),
    )
    s.openssl(
        "dgst", "-sha256", "-sign", "rsa.pem", "-out", "pkcs1.sig", "abc.txt"
    )
    refused = NOT_WITH_RSA_ON_30 if s.pair.line is Line.V3_0 else NOT_WITH_RSA
    for d in RSA_DIGESTS:
        (s.directory / "rsa" / label(d)).mkdir(parents=True)
        dd = (d,) if d else ()
        sig = f"rsa/{label(d)}/o.sig"
        if d in refused:
            # No signature is one with this digest; any shows the refusal.
            shutil.copyfile(s.directory / "pkcs1.sig", s.directory / sig)
        else:
            s.openssl("dgst", *dd, "-sign", "rsa.pem", "-out", sig, "abc.txt")
    pkcs1 = (s.directory / "pkcs1.sig").read_bytes()
    (s.directory / "rsashort.sig").write_bytes(pkcs1[:RSA_SHORT])
    for name, d, more in PSS_SIGNATURES:
        sigopts = ("rsa_padding_mode:pss", *more)
        s.openssl(
            "dgst",
            d,
            "-sign",
            "rsa.pem",
            *(w for o in sigopts for w in ("-sigopt", o)),
            "-out",
            f"{name}.sig",
            "abc.txt",
        )


SUITE = Suite("dgst", cases, setup)
