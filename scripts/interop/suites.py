"""Every suite of the harness, in the order they run: the one list
`--list`, `-k` and the Makefile's per-suite targets read."""

from __future__ import annotations

from . import dgst, genpkey, pkey, usage, verify, x509
from .cases import Suite

SUITES: tuple[Suite, ...] = (
    x509.SUITE,
    genpkey.SUITE,
    pkey.SUITE,
    dgst.SUITE,
    verify.SUITE,
    usage.SUITE,
)
