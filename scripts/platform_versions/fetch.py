"""Reading an upstream listing: the only module that touches the network.

The sources take a `Fetcher`, so their tests give them a fixture and the
comparison never runs against the network in a test.
"""

from __future__ import annotations

import abc
from typing import override
from urllib.error import URLError
from urllib.request import Request, urlopen

from .errors import UpstreamError

# How the monitor names itself to the servers it reads.
USER_AGENT = "baldssl-platform-versions"
# The only scheme the monitor reads: every upstream is served over HTTPS.
HTTPS = "https://"
# How long one request may take, in seconds.
TIMEOUT_SECONDS = 60

# Where GitHub serves a repository's files.
RAW = "https://raw.githubusercontent.com"


class Fetcher(abc.ABC):
    """What reads the text at a URL."""

    @abc.abstractmethod
    def text(self, url: str) -> str:
        """The text at `url`. Raises `UpstreamError` when it cannot be read."""


class Http(Fetcher):
    """Reads over HTTPS, and refuses any other scheme."""

    def __init__(self, timeout: int = TIMEOUT_SECONDS) -> None:
        self.timeout = timeout

    @override
    def text(self, url: str) -> str:
        if not url.startswith(HTTPS):
            raise UpstreamError(f"not an HTTPS URL: {url}")
        request = Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310 - HTTPS only, checked above
        try:
            with urlopen(request, timeout=self.timeout) as response:  # noqa: S310 - HTTPS only, checked above
                body: bytes = response.read()
        except (URLError, TimeoutError) as error:
            raise UpstreamError(f"{url}: {error}") from None
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError as error:
            raise UpstreamError(f"{url}: {error}") from None
