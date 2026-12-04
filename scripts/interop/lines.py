"""The OpenSSL release lines baldssl imitates, and the line of a version.

baldssl imitates one release line, chosen by a Cargo feature when it is built
(`crates/baldssl/Cargo.toml`; README, "OpenSSL compatibility profiles"). The
harness compares baldssl with an OpenSSL of the same line, and a case that
cannot hold on a line says so by naming the line.

`scripts/openssl-feature.sh` maps a version to a feature by the same rules,
for the Makefile; `scripts/tests/test_interop_lines.py` checks that the two
agree.
"""

from __future__ import annotations

import enum


class Line(enum.Enum):
    """A release line baldssl has a profile for, valued by its Cargo
    feature."""

    V3_0 = "openssl-3-0"
    V3_5 = "openssl-3-5"
    V3_6 = "openssl-3-6"
    V4_0 = "openssl-4"
    V4_1 = "openssl-4-1"

    @property
    def feature(self) -> str:
        """The Cargo feature that builds baldssl for this line."""
        return self.value

    @property
    def label(self) -> str:
        """The line as people write it: `3.0`, `3.5`, `3.6`, `4.0`, `4.1`."""
        return _LABELS[self]

    @classmethod
    def of(cls, version: str) -> Line:
        """The line of an OpenSSL version (`3.5.9`), as
        `scripts/openssl-feature.sh` chooses it: 3.0, 3.6 and 4.0 have
        their own line, every other 3.x shares 3.5's, and 4.1 and every
        later 4.x share 4.1's, the newest line.

        Raises `ValueError` for a version before 3.0 or after 4.x, which
        baldssl has no profile for.
        """
        major, dot, rest = version.partition(".")
        minor = rest.partition(".")[0]
        if not dot:
            raise ValueError(f"no profile for OpenSSL {version}")
        if major == "3":
            return {"0": cls.V3_0, "6": cls.V3_6}.get(minor, cls.V3_5)
        if major == "4":
            return cls.V4_0 if minor == "0" else cls.V4_1
        raise ValueError(f"no profile for OpenSSL {version}")


_LABELS = {
    Line.V3_0: "3.0",
    Line.V3_5: "3.5",
    Line.V3_6: "3.6",
    Line.V4_0: "4.0",
    Line.V4_1: "4.1",
}
