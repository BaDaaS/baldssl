"""The `enc` suite: its cases, their names and their inputs."""

import base64

from interop import enc
from interop.lines import Line

ENCODING = len(enc.LENGTHS) * len(enc.LAYOUTS) * 5
DECODING = len(enc.LAYOUTS) * (
    2 * len(enc.LENGTHS)
    + len(enc.MALFORMED)
    + len(enc.TRUNCATED_LENGTHS) * len(enc.TAILS)
    + enc.MUTATIONS
)
OPTIONS = 9


def test_the_cases_are_counted_and_named_once() -> None:
    names = [c.name for c in enc.cases()]
    assert len(names) == ENCODING + DECODING + OPTIONS
    assert len(set(names)) == len(names)
    assert names[0] == "0 bytes"
    assert "100000 bytes -out -A" in names
    assert "changed 0 -d -A" in names


def test_the_corpus_is_the_same_on_every_run() -> None:
    first = [c.stdin for c in enc.cases()]
    second = [c.stdin for c in enc.cases()]
    assert first == second


def test_openssl_lines_wrap_at_64_with_a_newline_each() -> None:
    assert enc.openssl_lines(b"") == b""
    assert enc.openssl_lines(b"abc") == b"YWJj\n"
    lines = enc.openssl_lines(bytes(49)).split(b"\n")
    assert [len(line) for line in lines] == [64, 4, 0]
    assert base64.b64decode(enc.mime_lines(bytes(100))) == bytes(100)


def test_a_change_touches_at_most_five_bytes() -> None:
    corpus = enc.Corpus(1)
    for _ in range(50):
        encoded = enc.openssl_lines(corpus.data(30))
        changed = corpus.changed(encoded)
        assert abs(len(changed) - len(encoded)) <= 5


def test_only_one_line_decoding_is_skipped_and_on_3_0_alone() -> None:
    for c in enc.cases():
        for line in Line:
            if c.skip_reason(line) is not None:
                assert line is Line.V3_0
                assert c.name.endswith("-d -A")
                assert " on one line " not in c.name
