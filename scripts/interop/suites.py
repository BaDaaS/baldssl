"""Every suite of the harness, in the order they run: the one list
`--list`, `-k` and the Makefile's per-suite targets read."""

from __future__ import annotations

from . import (
    dgst,
    genpkey,
    pkey,
    pkeyutl,
    req,
    usage,
    verify,
    x509,
    x509_req,
)
from .cases import Suite

SUITES: tuple[Suite, ...] = (
    x509.SUITE,
    genpkey.SUITE,
    pkey.SUITE,
    pkeyutl.SUITE,
    dgst.SUITE,
    verify.SUITE,
    req.SUITE,
    x509_req.SUITE,
    usage.SUITE,
)
