from __future__ import annotations

from ....host import Controller


async def test_command_procinfo_before_binary_start(ctrl: Controller) -> None:
    result = await ctrl.execute_and_capture("procinfo")
    assert "The program is not being run" in result
