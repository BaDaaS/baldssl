"""Every suite of the harness, in the order they run: the one list
`--list`, `-k` and the Makefile's per-suite targets read."""

from __future__ import annotations

from . import genpkey, pkey, usage, x509
from .cases import Suite

SUITES: tuple[Suite, ...] = (x509.SUITE, genpkey.SUITE, pkey.SUITE, usage.SUITE)
