"""Every suite of the harness, in the order they run: the one list
`--list`, `-k` and the Makefile's per-suite targets read."""

from __future__ import annotations

from . import (
    dgst,
    ec,
    ecparam,
    enc,
    genpkey,
    genrsa,
    pkey,
    pkeyutl,
    prime,
    rand,
    req,
    rsa,
    usage,
    verify,
    x509,
    x509_req,
)
from .cases import Suite

SUITES: tuple[Suite, ...] = (
    x509.SUITE,
    genpkey.SUITE,
    genrsa.SUITE,
    pkey.SUITE,
    pkeyutl.SUITE,
    dgst.SUITE,
    ec.SUITE,
    ecparam.SUITE,
    rsa.SUITE,
    enc.SUITE,
    rand.SUITE,
    prime.SUITE,
    verify.SUITE,
    req.SUITE,
    x509_req.SUITE,
    usage.SUITE,
)
