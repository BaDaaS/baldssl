"""GitHub's runner images, from the "Available Images" table of
`actions/runner-images`: each label, and whether it is deprecated or being
retired."""

from __future__ import annotations

import enum
import re
from collections.abc import Mapping
from dataclasses import dataclass

from ..errors import UpstreamError
from ..fetch import RAW, Fetcher
from ..labels import Family, RunnerLabel

# The repository's README, which holds the table.
README = f"{RAW}/actions/runner-images/main/README.md"
# The table's section, up to the next heading of its level or the end.
SECTION = re.compile(r"(?ms)^## Available Images\s*\n(.*?)(?=^## |\Z)")
# A label in the table, in backticks.
LABEL = re.compile(r"`((?:macos|windows|ubuntu)-[0-9][a-z0-9.-]*)`")
# How the table marks an image on its way out.
RETIRING = re.compile(r"deprecated|retired", re.IGNORECASE)
# A row split at its bars: an empty cell, the image, its architecture, its
# labels, the software it includes, and an empty cell. The labels' cell,
# and the cells of a row of the table.
LABELS_CELL = 3
MIN_CELLS = 5


class Availability(enum.Enum):
    """What the table says of a label."""

    AVAILABLE = "available"
    DEPRECATED = "deprecated"
    MISSING = "missing"


@dataclass(frozen=True)
class RunnerImages:
    """The labels of the table, each available or deprecated."""

    labels: Mapping[RunnerLabel, Availability]

    def availability(self, label: RunnerLabel) -> Availability:
        """What the table says of `label`; `MISSING` when it is not in it."""
        return self.labels.get(label, Availability.MISSING)

    def available(self) -> list[RunnerLabel]:
        """The labels not deprecated, by name."""
        return sorted(
            (
                label
                for label, availability in self.labels.items()
                if availability is Availability.AVAILABLE
            ),
            key=str,
        )


def runner_images(readme: str) -> RunnerImages:
    """The labels of the README's table.

    Raises `UpstreamError` when the table is missing or names no label of a
    family, which means its format changed.
    """
    section = SECTION.search(readme)
    if section is None:
        raise UpstreamError("runner images: no Available Images table")
    labels: dict[RunnerLabel, Availability] = {}
    for row in section.group(1).splitlines():
        cells = row.split("|")
        if len(cells) < MIN_CELLS:
            continue
        availability = (
            Availability.DEPRECATED
            if RETIRING.search(row)
            else Availability.AVAILABLE
        )
        for text in LABEL.findall(cells[LABELS_CELL]):
            label = RunnerLabel.parse_opt(text)
            if label is not None:
                labels[label] = availability
    for family in Family:
        if not any(label.family is family for label in labels):
            raise UpstreamError(f"runner images: no {family.value} label")
    return RunnerImages(labels)


class RunnerImagesSource:
    """The table, fetched."""

    def __init__(self, fetcher: Fetcher) -> None:
        self.fetcher = fetcher

    def images(self) -> RunnerImages:
        """The labels of the table."""
        return runner_images(self.fetcher.text(README))
