#!/usr/bin/env python3
"""Checks that every URL in the sources and in the rendered docs is reachable.

Collects http(s) URLs from the given files and directories: comments of Rust,
TypeScript and JavaScript files, Markdown, HTML (including the rustdoc output
in target/doc), JSON, YAML and shell scripts. Each distinct URL is fetched
(GET, redirects followed, a few retries on 429, 5xx and timeouts); a status
below 400 is reachable. When the URL has a fragment and the page is HTML,
the fragment must name an element of the page (an `id` or a `name`
attribute, quoted or not, as HTML allows: the WHATWG standard leaves its ids
unquoted), so a link to `rfc8032#section-5.1` fails if the section is
renumbered.

Exceptions, each with its reason:
- links rustdoc generates to doc.rust-lang.org are skipped: they are not
  written by hand, and there are thousands;
- a few hosts refuse scripts although the page exists, each page checked
  by hand: for those only, a refusal (403, 429, a 5xx status, or no answer
  in time) counts as reachable, and only a status that says the page is
  gone, such as 404, fails (see BLOCKS_SCRIPTS);
- fragments on github.com are not checked: GitHub renders anchors such as
  line numbers with JavaScript;
- a URL that is only the start of the files fetched under it is skipped
  (see NOT_PAGES), as are hosts reserved for examples and test data
  (see is_placeholder).

Exits 1 when a URL is unreachable or a fragment is missing.

Usage: scripts/checks/urls.py PATH...
"""

import concurrent.futures
import html
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

URL = re.compile(r"https?://[^\s<>\"'`)\]]+")
HREF = re.compile(r"""href=["'](https?://[^"']+)["']""")
SKIP_HOSTS = ("doc.rust-lang.org",)
# Hosts that refuse automated clients for pages that exist: 403, or 503
# and time-outs (the AMS answers both ways).
BLOCKS_SCRIPTS = {
    "https://doi.org/10.1090/": "the AMS blocks scripts (checked by hand)",
    "https://doi.org/10.1145/": "the ACM blocks scripts (each DOI checked "
    "in Crossref's index)",
    "https://ncatlab.org/": "the nLab blocks scripts (checked by hand)",
    "https://csrc.nist.gov/": "NIST answers CI runners with 503 at times "
    "(every page checked by hand)",
    "https://www.gnu.org/": "unreachable from CI runners at times, with "
    "'Network is unreachable' (checked by hand)",
}
# What such a host answers a script with, rather than the page.
REFUSALS = {403, 429, 500, 502, 503, 504}
NO_FRAGMENT_CHECK = ("https://github.com/",)
# URLs that are the start of the files a script fetches, not pages: the
# host answers 404 for them alone.
NOT_PAGES = {
    "https://static.rust-lang.org/dist": "the directory of the channel "
    "manifests the platform monitor fetches (channel-rust-stable.toml)",
}
# The characters of a host in a URL: letters, digits, dots and hyphens, a
# port, and the brackets of an IPv6 literal. A "host" with any other is test
# data written as an escape (a NUL byte), not a link.
HOST_CHARACTERS = re.compile(r"[A-Za-z0-9.\-:\[\]]*")
TEXT_SUFFIXES = {
    ".md",
    ".json",
    ".yml",
    ".yaml",
    ".sh",
    ".py",
    ".toml",
}
# TypeScript and JavaScript, whose URLs are read from their whole-line
# comments only (`//`, and the lines of a `/* */` block): a string in their
# code is not a citation, and rustdoc's generated JavaScript, one line long,
# holds escaped URLs in strings.
SCRIPT_SUFFIXES = {".ts", ".js"}
SKIP_DIRS = {"node_modules", ".git", "dist", "src-static", "static.files"}
AGENT = "baldssl-url-check (+https://github.com/BaDaaS/baldssl)"


def urls_in(path: Path) -> set[str]:
    """The URLs written in one file."""
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return set()
    if path.suffix == ".rs":
        text = "\n".join(
            line.split("//", 1)[1] for line in text.splitlines() if "//" in line
        )
        return {clean(u) for u in URL.findall(text)}
    if path.suffix in SCRIPT_SUFFIXES:
        return {clean(u) for u in URL.findall(script_comments(text))}
    if path.suffix == ".html":
        return {clean(html.unescape(u)) for u in HREF.findall(text)}
    if path.suffix in TEXT_SUFFIXES or path.name == "Makefile":
        return {clean(u) for u in URL.findall(text)}
    return set()


def script_comments(text: str) -> str:
    """The whole-line comments of a TypeScript or JavaScript file: the lines
    that start, after their indentation, with `//`, `/*` or `*`."""
    return "\n".join(
        line
        for line in text.splitlines()
        if line.lstrip().startswith(("//", "/*", "*"))
    )


def has_anchor(page: str, fragment: str) -> bool:
    """Whether an element of `page` has the id or name `fragment`, its
    value in double quotes, single quotes, or unquoted (HTML, "Attributes",
    https://html.spec.whatwg.org/multipage/syntax.html#attributes-2)."""
    frag = re.escape(fragment)
    return (
        re.search(
            rf"""(?<![\w-])(id|name)=(?:"{frag}"|'{frag}'|{frag}(?=[\s/>]))""",
            page,
        )
        is not None
    )


# The hosts reserved for examples and tests, which name nothing to fetch:
# the documentation addresses (RFC 5737 section 3: 192.0.2.0/24; RFC 3849:
# 2001:db8::/32) and the .test and .example TLDs (RFC 2606 section 2).
# Names under example.com and its kin are skipped by their `example.`.
RESERVED_PREFIXES = ("192.0.2.", "[2001:db8:")
RESERVED_SUFFIXES = (".test", ".example")


def is_placeholder(url: str) -> bool:
    """Whether `url` is a template, or names a host reserved for examples
    (or none), rather than a link to check."""
    if "{" in url or "$" in url or "example." in url:
        return True
    parts = url.split("/")
    authority = parts[2] if len(parts) > 2 else ""
    host = authority.rpartition("@")[2].lower()
    if not host.startswith("["):
        host = host.partition(":")[0]
    return (
        not host
        or HOST_CHARACTERS.fullmatch(host) is None
        or host.startswith(RESERVED_PREFIXES)
        or host.endswith(RESERVED_SUFFIXES)
    )


def clean(url: str) -> str:
    """Drops punctuation that ends a sentence, not the URL."""
    return url.rstrip(".,;:")


def collect(paths: list[str]) -> dict[str, Path]:
    found: dict[str, Path] = {}
    me = Path(__file__).resolve()
    for root in map(Path, paths):
        files = [root] if root.is_file() else sorted(root.rglob("*"))
        for f in files:
            if f.is_dir() or SKIP_DIRS & set(f.parts):
                continue
            if f.resolve() == me:
                continue  # its own allowlist prefixes are not links
            for url in urls_in(f):
                if any(h in url.split("/")[2:3] for h in SKIP_HOSTS):
                    continue
                if is_placeholder(url) or url in NOT_PAGES:
                    continue
                found.setdefault(url, f)
    return found


def fetch(
    url: str, attempts: int = 3
) -> tuple[int | None, bytes | None, str | None]:
    """(status, body or None, error)."""
    if not url.startswith(("https://", "http://")):
        return None, None, "not an http(s) URL"
    for attempt in range(attempts):
        # The scheme is checked above: only http and https reach urlopen.
        request = urllib.request.Request(  # noqa: S310
            url, headers={"User-Agent": AGENT}
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
                kind = response.headers.get("Content-Type", "")
                body = response.read() if "html" in kind else None
                return response.status, body, None
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
                time.sleep(2**attempt * 3)
                continue
            return e.code, None, None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt + 1 < attempts:
                time.sleep(2**attempt * 3)
                continue
            return None, None, str(e)
    return None, None, "unreachable"


def check(url: str) -> str | None:
    """None if fine, else the problem."""
    base, _, fragment = url.partition("#")
    status, body, error = fetch(base)
    refuses_scripts = any(base.startswith(p) for p in BLOCKS_SCRIPTS)
    if refuses_scripts and (error or status in REFUSALS):
        return None
    if error:
        return error
    if status is None or status >= 400:
        return f"HTTP {status}"
    if fragment and body is not None and not url.startswith(NO_FRAGMENT_CHECK):
        page = body.decode("utf-8", "replace")
        if not has_anchor(page, fragment):
            return f"no element #{fragment} on the page"
    return None


def main(paths: list[str]) -> int:
    found = collect(paths)
    print(f"checking {len(found)} URLs")
    failures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        urls = sorted(found)
        for url, problem in zip(urls, pool.map(check, urls), strict=True):
            if problem:
                failures.append((url, problem))
                print(f"FAIL {url}: {problem} (in {found[url]})")
    if failures:
        print(f"{len(failures)} unreachable URL(s)")
        return 1
    print("all reachable")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["."]))
