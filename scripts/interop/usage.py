"""Option errors, in every command: the same standard error, without
OpenSSL's error stack, and the same exit status.

These cases check how each command's option parser reports what it cannot
parse: an unknown option, an option missing its value, a value given to an
option that takes none, an operand where none is taken, and a second digest
(from OpenSSL 3.2 a second one is refused, and 3.0 reads the last).
"""

from __future__ import annotations

from .cases import Case, Suite, skip_on
from .checks import same_exit, same_stderr, without_error_stack
from .lines import Line
from .tools import ROOT

# The commands whose option errors are compared.
COMMANDS = ("x509", "req", "pkey", "genpkey", "dgst", "sha256", "verify")
# The commands that take no operand.
NO_OPERANDS = ("x509", "req", "pkey", "genpkey")
# Option errors every command reports.
OPTION_ERRORS = (
    "-nosuch",
    "-in",
    "-noout=1",
    "-text=1",
    "-a -b",
    "-nosuch -in",
)
# A certificate, for the cases that read one.
CERTIFICATE = ROOT / "tests" / "fixtures" / "certs" / "ed25519.crt"
CERT = "cert.crt"

# OpenSSL 3.0's x509 reads an unknown option as a digest name, and does not
# check it.
X509_DIGEST_OPTIONS = skip_on(
    Line.V3_0,
    reason="OpenSSL 3.0's x509 does not check an unknown option it reads as "
    "a digest",
)


def _case(name: str, *args: str, skip_30: bool = False) -> Case:
    return Case(
        name,
        args,
        (same_stderr(openssl=without_error_stack), same_exit()),
        files={CERT: CERTIFICATE},
        skips=(X509_DIGEST_OPTIONS,) if skip_30 else (),
    )


def cases() -> list[Case]:
    """The option-error cases, in the order of `scripts/interop.sh`."""
    out = []
    for cmd in COMMANDS:
        for args in OPTION_ERRORS:
            out.append(
                _case(
                    f"{cmd} {args}",
                    cmd,
                    *args.split(),
                    skip_30=cmd == "x509" and args in ("-nosuch", "-a -b"),
                )
            )
    for cmd in NO_OPERANDS:
        out.append(_case(f"{cmd} extra", cmd, "extra"))
        out.append(_case(f"{cmd} -nosuch extra", cmd, "-nosuch", "extra"))
    # genpkey reads its cipher option once it has an algorithm.
    out.append(
        _case(
            "genpkey -algorithm ed25519 -nosuch",
            *("genpkey", "-algorithm", "ed25519", "-nosuch"),
        )
    )
    out.append(
        _case(
            "genpkey -algorithm ed25519 -a -b",
            *("genpkey", "-algorithm", "ed25519", "-a", "-b"),
        )
    )
    out.append(_case("genpkey", "genpkey"))
    # A digest is an undeclared option too.
    out.append(
        _case(
            "x509 two digests",
            *(
                "x509",
                "-in",
                CERT,
                "-noout",
                "-fingerprint",
                "-sha256",
                "-sha1",
            ),
        )
    )
    out.append(_case("dgst two digests", "dgst", "-sha256", "-sha1", CERT))
    out.append(
        _case("dgst digest then unknown", "dgst", "-sha256", "-nosuch", CERT)
    )
    return out


SUITE = Suite("usage", cases)
