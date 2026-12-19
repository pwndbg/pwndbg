from __future__ import annotations

from pwndbg.lib.comments import format_comment_line
from pwndbg.lib.comments import parse_comment_line


def test_parse_comment_line_keeps_colons_in_comment() -> None:
    assert parse_comment_line("file:/tmp/example=0x401138:TODO: check return value\n") == (
        "/tmp/example",
        "0x401138",
        "TODO: check return value",
    )


def test_parse_comment_line_keeps_equals_in_comment() -> None:
    assert parse_comment_line("file:/tmp/example=0x401138:a = b\n") == (
        "/tmp/example",
        "0x401138",
        "a = b",
    )


def test_parse_comment_line_keeps_colons_in_filename() -> None:
    assert parse_comment_line("file:C:\\tmp\\example=0x401138:hello\n") == (
        "C:\\tmp\\example",
        "0x401138",
        "hello",
    )


def test_parse_comment_line_rejects_malformed() -> None:
    assert parse_comment_line("not a comment line") is None
    assert parse_comment_line("file:/tmp/example\n") is None
    assert parse_comment_line("file:/tmp/example=0x401138\n") is None
    assert parse_comment_line("other:/tmp/example=0x401138:hi\n") is None


def test_comment_line_round_trip() -> None:
    comment = "TODO: check return value = 0"
    line = format_comment_line("/tmp/example", 0x401138, comment)
    assert parse_comment_line(line) == ("/tmp/example", "0x401138", comment)
