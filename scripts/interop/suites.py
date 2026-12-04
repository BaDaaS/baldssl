"""Every suite of the harness, in the order they run: the one list
`--list`, `-k` and the Makefile's per-suite targets read."""

from __future__ import annotations

from . import usage
from .cases import Suite

SUITES: tuple[Suite, ...] = (usage.SUITE,)
