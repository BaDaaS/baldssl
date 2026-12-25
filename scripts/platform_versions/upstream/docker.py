"""The `buildpack-deps` images CI's glibc jobs run in.

Docker Hub keeps old tags long after they stop being built, so a tag on the
Hub is not a maintained release. The official-images library file of
`buildpack-deps` lists the tags still built, each with the distribution and
codename of its directory; the Debian library file names the version of
each released Debian codename, and the Ubuntu tags carry their own. A
release is maintained when the library builds it and the Hub serves it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from ..errors import UpstreamError
from ..fetch import RAW, Fetcher
from ..manifest import Distro
from ..version import Version

# The official-images library files.
LIBRARY = f"{RAW}/docker-library/official-images/master/library"
BUILDPACK_DEPS_LIBRARY = f"{LIBRARY}/buildpack-deps"
DEBIAN_LIBRARY = f"{LIBRARY}/debian"
# The first page of `buildpack-deps`'s tags on Docker Hub.
HUB_TAGS = (
    "https://hub.docker.com/v2/repositories/library/buildpack-deps/tags"
    "?page_size=100"
)
# The only host the Hub's pagination may lead to.
HUB_HOST = "hub.docker.com"

# A library entry's directory, `<distribution>/<codename>`.
DIRECTORY = re.compile(r"(?m)^Directory: (debian|ubuntu)/([a-z]+)$")
# A library entry's tags, comma-separated.
TAGS = re.compile(r"(?m)^Tags: (.+)$")
# A released codename in the Debian library file's header.
DEBIAN_RELEASE = re.compile(
    r"(?m)^# ([a-z]+) -- Debian (\d+)(?:\.\d+)? Released\b"
)
# An Ubuntu tag that is its version, `24.04`.
UBUNTU_VERSION = re.compile(r"\d+\.\d+")
# The tags of Debian's moving suites, which have no released version.
DEBIAN_SUITES = frozenset({"testing", "unstable"})
# The directory names of the distributions, as the library writes them.
DIRECTORIES = {"debian": Distro.DEBIAN, "ubuntu": Distro.UBUNTU}


@dataclass(frozen=True)
class DockerRelease:
    """A maintained `buildpack-deps` release."""

    # The tag, the distribution's codename.
    tag: str
    distro: Distro
    version: Version


@dataclass(frozen=True)
class HubPage:
    """One page of the Hub's tag listing."""

    tags: frozenset[str]
    next_opt: str | None


def debian_versions(debian_library: str) -> dict[str, Version]:
    """Each released Debian codename's major version."""
    return {
        codename: Version.parse(major)
        for codename, major in DEBIAN_RELEASE.findall(debian_library)
    }


def library_entry_opt(
    block: str, debian: dict[str, Version]
) -> DockerRelease | None:
    """The release one library entry builds; `None` for an entry that is
    not a distribution's codename (a variant such as `scm`) or that is
    Debian's testing or unstable suite.

    Raises `UpstreamError` for a codename whose version is not listed.
    """
    directory = DIRECTORY.search(block)
    names = TAGS.search(block)
    if directory is None or names is None:
        return None
    distro = DIRECTORIES[directory.group(1)]
    codename = directory.group(2)
    tags = names.group(1).split(", ")
    if codename not in tags:
        return None
    match distro:
        case Distro.DEBIAN:
            version_opt = debian.get(codename)
            if version_opt is None:
                if DEBIAN_SUITES & set(tags):
                    return None
                raise UpstreamError(
                    f"no released Debian version for {codename}"
                )
            version = version_opt
        case Distro.UBUNTU:
            numbered = [tag for tag in tags if UBUNTU_VERSION.fullmatch(tag)]
            if not numbered:
                raise UpstreamError(f"no Ubuntu version for {codename}")
            version = Version.parse(numbered[0])
    return DockerRelease(codename, distro, version)


def maintained_releases(
    buildpack_library: str, debian_library: str
) -> tuple[DockerRelease, ...]:
    """The releases the library builds, both distributions present.

    Raises `UpstreamError` when either distribution has none, which means
    the format changed, not that Debian or Ubuntu stopped.
    """
    debian = debian_versions(debian_library)
    releases = tuple(
        release
        for block in buildpack_library.split("\n\n")
        if (release := library_entry_opt(block, debian)) is not None
    )
    for distro in Distro:
        if not any(release.distro is distro for release in releases):
            raise UpstreamError(f"no {distro.value} release in the library")
    return releases


def hub_page(text: str) -> HubPage:
    """The tags and the next page's URL of one page of the Hub's listing.

    Raises `UpstreamError` for a page of another shape.
    """
    try:
        page: object = json.loads(text)
    except json.JSONDecodeError as error:
        raise UpstreamError(f"Docker Hub: {error}") from None
    if not isinstance(page, dict) or "next" not in page:
        raise UpstreamError("Docker Hub: not a tag listing")
    results = page.get("results")
    next_url = page["next"]
    if not isinstance(results, list) or not (
        next_url is None or isinstance(next_url, str)
    ):
        raise UpstreamError("Docker Hub: not a tag listing")
    tags = frozenset(
        item["name"]
        for item in results
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    )
    if len(tags) != len(results):
        raise UpstreamError("Docker Hub: a tag without a name")
    return HubPage(tags, next_url)


class DockerSource:
    """The maintained releases, from the library files and the Hub."""

    def __init__(self, fetcher: Fetcher) -> None:
        self.fetcher = fetcher

    def hub_tags(self) -> frozenset[str]:
        """Every tag on the Hub, following its pagination.

        Raises `UpstreamError` for a page leading off the Hub or back to a
        page already read, and for an empty listing.
        """
        tags: set[str] = set()
        seen: set[str] = set()
        url_opt: str | None = HUB_TAGS
        while url_opt is not None:
            if url_opt in seen or urlparse(url_opt).hostname != HUB_HOST:
                raise UpstreamError(f"Docker Hub: bad next page {url_opt}")
            seen.add(url_opt)
            page = hub_page(self.fetcher.text(url_opt))
            tags |= page.tags
            url_opt = page.next_opt
        if not tags:
            raise UpstreamError("Docker Hub: no tags")
        return frozenset(tags)

    def releases(self) -> tuple[DockerRelease, ...]:
        """The releases the library builds and the Hub serves."""
        built = maintained_releases(
            self.fetcher.text(BUILDPACK_DEPS_LIBRARY),
            self.fetcher.text(DEBIAN_LIBRARY),
        )
        served = self.hub_tags()
        return tuple(release for release in built if release.tag in served)
