from __future__ import annotations

from pwndbginit.pwndbg_lldb import _lldb_quote


def test_lldb_quote_keeps_apostrophe_inside_double_quotes() -> None:
    assert _lldb_quote("/tmp/team's sample") == '"/tmp/team\'s sample"'


def test_lldb_quote_escapes_double_quotes_and_backslashes() -> None:
    assert _lldb_quote(r'C:\dir\"quoted"') == r'"C:\\dir\\\"quoted\""'
