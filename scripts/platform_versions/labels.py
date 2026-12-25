"""GitHub's runner labels, such as `macos-15-intel` or `windows-11-arm`.

A label names a family, a version and a variant. Only labels of one family
and one variant are comparable (their `line`): Windows Server 2025 and
Windows 11 on arm64 are different products, and 2025 is not newer than 11.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass

from .errors import ManifestError
from .version import Version


class Family(enum.Enum):
    """The operating system of a runner image."""

    MACOS = "macos"
    WINDOWS = "windows"
    UBUNTU = "ubuntu"


class Variant(enum.Enum):
    """The architecture a label names, when it is not the family's usual
    one."""

    NATIVE = "native"
    INTEL = "intel"
    ARM = "arm"


# `<family>-<version>`, then `-intel` or `-arm` for a variant.
LABEL = re.compile(r"(macos|windows|ubuntu)-(\d+(?:\.\d+)?)(?:-(intel|arm))?")


@dataclass(frozen=True)
class Line:
    """The labels whose versions compare: one family and one variant."""

    family: Family
    variant: Variant


@dataclass(frozen=True)
class RunnerLabel:
    """A runner label, as `runs-on` names it."""

    family: Family
    version: Version
    variant: Variant

    @classmethod
    def parse_opt(cls, text: str) -> RunnerLabel | None:
        """The label `text` is, `None` when it is not one."""
        found = LABEL.fullmatch(text)
        if found is None:
            return None
        family, version, variant = found.groups()
        return cls(
            Family(family),
            Version.parse(version),
            Variant.NATIVE if variant is None else Variant(variant),
        )

    @classmethod
    def parse(cls, text: str) -> RunnerLabel:
        """The label `text` is, which the manifest must name.

        Raises `ManifestError` when it is not a label.
        """
        label = cls.parse_opt(text)
        if label is None:
            raise ManifestError(f"not a runner label: {text!r}")
        return label

    @property
    def line(self) -> Line:
        """The labels this one compares with."""
        return Line(self.family, self.variant)

    def __str__(self) -> str:
        base = f"{self.family.value}-{self.version}"
        match self.variant:
            case Variant.NATIVE:
                return base
            case Variant.INTEL | Variant.ARM:
                return f"{base}-{self.variant.value}"
