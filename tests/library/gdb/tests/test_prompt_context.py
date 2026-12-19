from __future__ import annotations

from unittest.mock import patch

from ....host import Controller
from . import get_binary


async def test_print_function_result_does_not_redraw_context(ctrl: Controller) -> None:
    import gdb

    await ctrl.disable_debuginfod()
    await ctrl.launch(get_binary("reference-binary.native.out"))
    await ctrl.execute("tbreak main")
    await ctrl.cont()

    with patch("pwndbg.commands.context.context") as context:
        gdb.prompt_hook("")
        context.assert_called_once()
        context.reset_mock()

        # In #4245, the next prompt redrew the context after GDB printed the result of strlen.
        await ctrl.execute('print (int)strlen("123")')
        assert int(gdb.history(0)) == 3
        gdb.prompt_hook("")
        context.assert_not_called()
