"""Finding the URLs to check, without the network."""

from pathlib import Path

import pytest
from conftest import load

check_urls = load("checks/urls")


def test_clean_drops_trailing_punctuation() -> None:
    assert (
        check_urls.clean("https://www.example.com/x.")
        == "https://www.example.com/x"
    )
    assert (
        check_urls.clean("https://www.example.com/x),")
        == "https://www.example.com/x)"
    )


def test_rust_urls_come_from_comments_only(tmp_path: Path) -> None:
    path = tmp_path / "lib.rs"
    path.write_text(
        "//! See <https://www.rfc-editor.org/rfc/rfc5280>.\n"
        'const S: &str = "https://www.example.com/not-a-comment";\n',
        encoding="utf-8",
    )
    assert check_urls.urls_in(path) == {
        "https://www.rfc-editor.org/rfc/rfc5280"
    }


def test_only_http_urls_are_fetched() -> None:
    assert check_urls.fetch("file:///etc/passwd")[2] == "not an http(s) URL"


class Answers:
    """A `fetch` that answers every URL with `answer`."""

    def __init__(
        self, answer: tuple[int | None, bytes | None, str | None]
    ) -> None:
        self.answer = answer

    def __call__(
        self, _url: str, _attempts: int = 3
    ) -> tuple[int | None, bytes | None, str | None]:
        return self.answer


def test_hosts_that_refuse_scripts_fail_only_when_the_page_is_gone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ams = "https://doi.org/10.1090/S0025-5718-1985-0777282-X"
    other = "https://www.rfc-editor.org/rfc/rfc5280"
    for answer, ams_result in [
        ((403, None, None), None),
        ((503, None, None), None),
        ((None, None, "timed out"), None),
        ((404, None, None), "HTTP 404"),
        ((200, None, None), None),
    ]:
        monkeypatch.setattr(check_urls, "fetch", Answers(answer))
        assert check_urls.check(ams) == ams_result, answer
    # NIST and the GNU project, as CI runners met them.
    for url in (
        "https://csrc.nist.gov/pubs/fips/202/final",
        "https://www.gnu.org/software/bash/manual/html_node/Quoting.html",
    ):
        for answer, result in [
            ((503, None, None), None),
            ((None, None, "<urlopen error [Errno 101] unreachable>"), None),
            ((404, None, None), "HTTP 404"),
        ]:
            monkeypatch.setattr(check_urls, "fetch", Answers(answer))
            assert check_urls.check(url) == result, (url, answer)
    # Any other host stays strict.
    for answer, result in [
        ((403, None, None), "HTTP 403"),
        ((503, None, None), "HTTP 503"),
        ((None, None, "timed out"), "timed out"),
    ]:
        monkeypatch.setattr(check_urls, "fetch", Answers(answer))
        assert check_urls.check(other) == result, answer


def test_typescript_and_javascript_urls_come_from_comments(
    tmp_path: Path,
) -> None:
    for name in ["wasi.ts", "vite.config.js"]:
        path = tmp_path / name
        path.write_text(
            "// The calls, https://www.example.com/wasi.\n"
            "/**\n * The policy, https://www.example.com/csp.\n */\n"
            'const s = "https://www.example.com/a-string";\n'
            "const t = 'x\\\\nhttps://www.example.com/escaped\\\\';\n"
            'const u = "a"; // https://www.example.com/trailing\n'
            '["https://www.example.com/one-line","//x"]\n',
            encoding="utf-8",
        )
        assert check_urls.urls_in(path) == {
            "https://www.example.com/wasi",
            "https://www.example.com/csp",
        }, name


def test_anchors_quoted_or_not() -> None:
    for page in [
        '<h4 id="a-b">',
        "<h4 id='a-b'>",
        "<h4 id=a-b>",
        "<h4 class=x id=a-b class=y>",
        '<a name="a-b">',
    ]:
        assert check_urls.has_anchor(page, "a-b"), page
    for page in ["<h4 id=a-bc>", '<h4 id="a-bc">', "<h4 data-id=a-b>", ""]:
        assert not check_urls.has_anchor(page, "a-b"), page


@pytest.mark.parametrize(
    ("url", "placeholder"),
    [
        ("https://www.example.com/x", True),
        ("https://{host}/x", True),
        ("http://[2001:db8::1", True),
        ("http://[2001:DB8::1]/", True),
        ("http://192.0.2.1:8080/", True),
        ("https://other.test/x", True),
        ("https://user@www.other.test:8443/p", True),
        ("http:///x", True),
        ("https://www.rfc-editor.org/rfc/rfc5280", False),
        # Split, or the checker would collect it from this file.
        ("https:" + "//[2001:db9::1]/", False),
        ("https:" + "//test.org/", False),
        ("http://ocsp.example", True),
        ("http://a\\x00b", True),
    ],
)
def test_placeholders(url: str, placeholder: bool) -> None:
    assert check_urls.is_placeholder(url) is placeholder
