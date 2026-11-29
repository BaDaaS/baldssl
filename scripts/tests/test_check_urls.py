"""Finding the URLs to check, without the network."""

from pathlib import Path

import pytest
from conftest import load

check_urls = load("check_urls")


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
        monkeypatch.setattr(check_urls, "fetch", lambda _u, a=answer: a)
        assert check_urls.check(ams) == ams_result, answer
    # Any other host stays strict.
    for answer, result in [
        ((403, None, None), "HTTP 403"),
        ((503, None, None), "HTTP 503"),
        ((None, None, "timed out"), "timed out"),
    ]:
        monkeypatch.setattr(check_urls, "fetch", lambda _u, a=answer: a)
        assert check_urls.check(other) == result, answer
