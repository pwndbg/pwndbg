from __future__ import annotations

import pytest

from testsnew.debugger import Controller

NEXT_COMMANDS = (
    "pc",
    "nextcall",
    "nextjmp",
    "nextproginstr",
    "nextret",
    "nextsyscall",
    "stepret",
    "stepsyscall",
)


@pytest.mark.parametrize("command", NEXT_COMMANDS)
@pytest.mark.requires("debugger:gdb")
async def test_next_commands_binary_not_running(ctrl: Controller, command: str) -> None:
    import gdb

    out = gdb.execute(command, to_string=True)
    assert out == f"{command}: The program is not being run.\n"
