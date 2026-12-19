from __future__ import annotations

from ....host import Controller
from . import get_binary

GOSAMPLE_X64 = get_binary("gosample.x86-64.out")
GOSAMPLE_X86 = get_binary("gosample.i386.out")

# NOTE: Not the same as the dbg/ test!!!


async def test_typeinfo_go_x64(ctrl: Controller) -> None:
    """
    Tests pwndbg's typeinfo knows about the Go x64 types.
    Catches: Python Exception <class 'gdb.error'> No type named u8.:
    Test catches the issue only if the binaries are not stripped.
    """
    await ctrl.load_binary(GOSAMPLE_X64)
    start = await ctrl.execute_and_capture("start")
    assert "Python Exception" not in start


async def test_typeinfo_go_x86(ctrl: Controller) -> None:
    """
    Tests pwndbg's typeinfo knows about the Go x32 types
    Catches: Python Exception <class 'gdb.error'> No type named u8.:
    Test catches the issue only if the binaries are not stripped.
    """
    await ctrl.load_binary(GOSAMPLE_X86)
    start = await ctrl.execute_and_capture("start")
    assert "Python Exception" not in start
