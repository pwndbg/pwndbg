from __future__ import annotations

import pytest

from ....host import Controller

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
async def test_next_commands_binary_not_running(ctrl: Controller, command: str) -> None:
    out = await ctrl.execute_and_capture(command)
    assert out == f"{command}: The program is not being run.\n"
