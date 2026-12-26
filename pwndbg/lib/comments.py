from __future__ import annotations

COMMENT_PREFIX = "file:"


def format_comment_line(filename: str, address: int, comment: str) -> str:
    """Format one line of a .gdb_comments file."""
    return f"{COMMENT_PREFIX}{filename}={address:#x}:{comment}\n"


def parse_comment_line(line: str) -> tuple[str, str, str] | None:
    """Parse one line of a .gdb_comments file.

    Lines have the form ``file:<path>=<address>:<comment>``. The comment may contain
    any characters, including ``:`` and ``=``, so each separator is split only once.
    Returns ``None`` for lines that do not have that shape.
    """
    line = line.rstrip("\r\n")
    text1, sep, text2 = line.partition("=")
    if not sep or not text1.startswith(COMMENT_PREFIX):
        return None
    filename = text1[len(COMMENT_PREFIX) :]
    addr, sep, comment = text2.partition(":")
    if not sep:
        return None
    return filename, addr, comment
