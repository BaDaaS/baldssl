"""Release numbers, such as 24.04 or 6.4.2.

A version is its tuple of arcs, ordered lexicographically as numbers: 6.10
is newer than 6.9, and 6.4 comes before 6.4.2. Lexicographic order on
tuples of naturals is a total order, so `max` of a non-empty set of versions
is defined and does not depend on the set's order.

A version `selects` another when it is a prefix of it: a manifest that
tests DragonFly BSD 6.4 tests whichever 6.4.x the action boots. Prefix
order is a partial order contained in the total one (a prefix is never
newer than what it selects).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .errors import VersionError

# One or more naturals joined by dots.
DOTTED = re.compile(r"\d+(?:\.\d+)*")


@dataclass(frozen=True, order=True)
class Version:
    """A release number, compared arc by arc as numbers, and written as it
    was read: Ubuntu's 24.04 is the version 24.4, and prints as 24.04."""

    arcs: tuple[int, ...]
    # The text read, which compares and hashes as nothing.
    text: str = field(compare=False)

    @classmethod
    def parse(cls, text: str) -> Version:
        """The version `text` writes, which must be dotted numbers only.

        Raises `VersionError` for anything else.
        """
        if DOTTED.fullmatch(text) is None:
            raise VersionError(f"not a version: {text!r}")
        return cls(tuple(int(arc) for arc in text.split(".")), text)

    def selects(self, other: Version) -> bool:
        """Whether `other` is this release or one of its point releases."""
        return other.arcs[: len(self.arcs)] == self.arcs

    def __str__(self) -> str:
        return self.text
