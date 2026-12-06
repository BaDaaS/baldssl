"""The arguments of a case that are not plain words: those only the
suite's setup can know (`Value`), and those that differ by release line
(`ByLine`). Checks that run OpenSSL take them too, so they live apart from
cases and checks.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from .lines import Line


@dataclass(frozen=True)
class Value:
    """An argument only the suite's setup can know, such as a date OpenSSL
    wrote into a certificate it made: `form` formatted with the integer
    the setup recorded under `name`, plus `offset`. A case is listed under
    its name, without it; it is resolved when the case runs."""

    name: str
    offset: int = 0
    form: str = "{}"

    def render(self, values: Mapping[str, int]) -> str:
        """The argument, from the values the setup recorded."""
        return self.form.format(values[self.name] + self.offset)


@dataclass(frozen=True)
class ByLine:
    """Arguments that differ by release line: `default`, or the line's own
    words where `by_line` gives them, as baldssl's `Profile` holds what the
    lines share and what each line overrides. They expand in place when the
    case runs."""

    default: tuple[str, ...]
    by_line: Mapping[Line, tuple[str, ...]] = field(default_factory=dict)

    def on(self, line: Line) -> tuple[str, ...]:
        """The arguments on `line`."""
        return self.by_line.get(line, self.default)


Arg = str | Value | ByLine
"""An argument of a case: as given, a `Value` resolved when it runs, or
words that depend on the release line."""


@dataclass(frozen=True)
class Command:
    """An OpenSSL command a check runs: words, some of which may differ by
    release line. Its text is its words with each `ByLine` at its
    default, for names and messages."""

    args: tuple[str | ByLine, ...]

    def words(self, line: Line) -> list[str]:
        """The words on `line`, each `ByLine` expanded in place."""
        out: list[str] = []
        for a in self.args:
            out.extend(a.on(line) if isinstance(a, ByLine) else (a,))
        return out

    def __str__(self) -> str:
        return " ".join(
            " ".join(a.default) if isinstance(a, ByLine) else a
            for a in self.args
        )
