"""Tests of openssl_releases.py: the list and CI's builds in step."""

from __future__ import annotations

from openssl_releases import Releases

LIST = """# comment
3.0.22 67ebca
4.1.0 50c17b

"""

WORKFLOW = """
      matrix:
        include:
          - version: 4.1.0
          - version: '3.0.22'
      - uses: ./.github/actions/build-openssl
        with:
          version: ${{ matrix.version }}
      - uses: actions/setup-python@x
        with:
          python-version: 3.13
"""


def test_the_same_releases_pass() -> None:
    releases = Releases.parse(LIST, WORKFLOW)
    assert releases.listed == {"3.0.22", "4.1.0"}
    assert releases.built == {"3.0.22", "4.1.0"}
    assert releases.errors() == []


def test_a_release_ci_builds_must_be_listed() -> None:
    workflow = WORKFLOW + "          version: 3.6.5\n"
    assert Releases.parse(LIST, workflow).errors() == [
        "3.6.5: built by CI, but not in scripts/setup/openssl-releases"
    ]


def test_a_listed_release_must_be_built() -> None:
    releases = Releases.parse(LIST + "3.5.9 603f56\n", WORKFLOW)
    assert releases.errors() == [
        "3.5.9: in scripts/setup/openssl-releases, but built by no CI job"
    ]


def test_other_versions_are_not_releases() -> None:
    workflow = "          version: ${{ matrix.version }}\n"
    workflow += "          node-version: 24.1.0\n"
    workflow += "          tool: wasmtime@51.0.0\n"
    assert Releases.parse("", workflow).built == frozenset()
