"""x509: the same output as OpenSSL for every certificate and every argument
set, OpenSSL reading back what baldssl writes, and the same failures.

The certificates are the ones `scripts/gen-certs.sh` makes with the OpenSSL
under test (the suite's setup), and the fixture certificates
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
import re
import subprocess
from pathlib import Path

from .cases import Case, Input, Shared, Suite, SuiteSetup, skip_on
from .checks import (
    Check,
    any_of,
    openssl_accepts,
    same_exit,
    same_file,
    same_seen_by_openssl,
    same_stdout,
    same_success,
)
from .lines import Line
from .observe import run
from .tools import ROOT, SetupError

FIXTURES = ROOT / "tests" / "fixtures" / "certs"
ARGUMENT_SETS = ROOT / "tests" / "fixtures" / "cases.txt"
GEN_CERTS = ROOT / "scripts" / "gen-certs.sh"
# A certificate gen-certs.sh makes: a line `gen <name> ...`.
GEN_LINE = re.compile(r"^gen (\S+)", re.MULTILINE)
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
)
SAME = (same_success(), same_stdout())


def generated() -> list[str]:
    """The certificates `scripts/gen-certs.sh` makes, read from its `gen`
    lines, so that the list has one source, in sorted order."""
    return sorted(GEN_LINE.findall(GEN_CERTS.read_text()))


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
    done = subprocess.run(  # noqa: S603 - a script of this repository
        [str(GEN_CERTS), s.pair.openssl.command[0], str(made_in)],
        capture_output=True,
        timeout=s.timeout_s * len(generated()),
        check=False,
    )
    made = sorted(p.stem for p in made_in.glob("*.crt"))
    if done.returncode != 0 or made != generated():
        raise SetupError(
            f"scripts/gen-certs.sh made {made}, not {generated()}:\n"
            + done.stderr.decode(errors="replace")
        )
    for source, name, cert in certificates():
        path = cert if isinstance(cert, Path) else s.directory / cert.name
        (s.directory / "der" / source).mkdir(parents=True, exist_ok=True)
        args = ["x509", "-in", str(path), "-outform", "DER"]
        der = s.directory / "der" / source / f"{name}.der"
        o = run(
            s.pair.openssl,
            [*args, "-out", str(der)],
            s.directory,
            b"",
            s.timeout_s,
        )
        if o.exit != 0:
            raise SetupError(
                f"openssl {' '.join(args)} failed:\n"
                + o.stderr.decode(errors="replace")
            )


def _verifies(pem: str) -> Check:
    """OpenSSL verifies the self-signed certificate `pem` against itself,
    as a full chain or, where it is not a CA, as a partial one."""
    return any_of(
        openssl_accepts(["verify", "-CAfile", pem, pem]),
        openssl_accepts(["verify", "-partial_chain", "-CAfile", pem, pem]),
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
                same_exit(),
                same_file(OUT_DER),
                same_seen_by_openssl(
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
                same_exit(),
                same_seen_by_openssl(
                    ["x509", "-in", OUT_PEM, "-outform", "DER"]
                ),
            ),
            files=files,
        ),
    ]
    if source == "generated":
        out.append(
            Case(
                f"{prefix}/verify",
                ("x509", "-in", CERT_DER, "-out", OUT_PEM),
                (same_exit(), _verifies(OUT_PEM)),
                files=files,
            )
        )
    return out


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
