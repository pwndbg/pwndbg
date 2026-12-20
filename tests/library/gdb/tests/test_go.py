from __future__ import annotations

from ....buildsystem import bins
from ....host import Controller

# NOTE: Not the same as the dbg/ test!!!


async def test_typeinfo_go_x64(ctrl: Controller) -> None:
    """
    Tests pwndbg's typeinfo knows about the Go x64 types.
    Catches: Python Exception <class 'gdb.error'> No type named u8.:
    Test catches the issue only if the binaries are not stripped.
    """
    await ctrl.load_binary(bins.gosample_x86_64)
    start = await ctrl.execute_and_capture("start")
    assert "Python Exception" not in start


async def test_typeinfo_go_x86(ctrl: Controller) -> None:
    """
    Tests pwndbg's typeinfo knows about the Go x32 types
    Catches: Python Exception <class 'gdb.error'> No type named u8.:
    Test catches the issue only if the binaries are not stripped.
    """
    await ctrl.load_binary(bins.gosample_i386)
    start = await ctrl.execute_and_capture("start")
    assert "Python Exception" not in start
