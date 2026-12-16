from __future__ import annotations

from collections.abc import Callable
from unittest.mock import patch

import gdb

from . import get_binary


def test_print_function_result_does_not_redraw_context(start_binary: Callable[[str], None]) -> None:
    start_binary(get_binary("reference-binary.native.out"))
    gdb.execute("tbreak main")
    gdb.execute("continue")

    with patch("pwndbg.commands.context.context") as context:
        gdb.prompt_hook("")
        context.assert_called_once()
        context.reset_mock()

        # In #4245, the next prompt redrew the context after GDB printed the result of strlen.
        gdb.execute('print (int)strlen("123")')
        assert int(gdb.history(0)) == 3
        gdb.prompt_hook("")
        context.assert_not_called()
