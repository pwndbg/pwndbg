from __future__ import annotations

from ....host import Controller


async def test_cannot_run_mprotect_when_not_running(ctrl: Controller) -> None:
    # expect error message
    assert "mprotect: The program is not being run.\n" == await ctrl.execute_and_capture(
        "mprotect 0x0 0x1000 PROT_EXEC|PROT_READ|PROT_WRITE"
    )
