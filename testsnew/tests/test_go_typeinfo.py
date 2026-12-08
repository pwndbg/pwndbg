from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

pytestmark = pytest.mark.requires("debugger:gdb", arch=("x86", "x86_64"), os="linux")

GOSAMPLE_X64 = bins.gosample_x86_64.on("x86_64-linux-gnu")
GOSAMPLE_X86 = bins.gosample_i386.on("x86-linux-gnu")


@pytest.mark.requires("debugger:gdb", "direct", arch="x86_64")
async def test_typeinfo_go_x64(ctrl: Controller) -> None:
    """
    Tests pwndbg's typeinfo knows about the Go x64 types.
    Catches: Python Exception <class 'gdb.error'> No type named u8.:
    Test catches the issue only if the binaries are not stripped.
    """
    await ctrl.load_binary(GOSAMPLE_X64)
    start = await ctrl.execute_and_capture("start")
    assert "Python Exception" not in start


@pytest.mark.requires("debugger:gdb", "direct")
async def test_typeinfo_go_x86(ctrl: Controller) -> None:
    """
    Tests pwndbg's typeinfo knows about the Go x32 types
    Catches: Python Exception <class 'gdb.error'> No type named u8.:
    Test catches the issue only if the binaries are not stripped.
    """
    await ctrl.load_binary(GOSAMPLE_X86)
    start = await ctrl.execute_and_capture("start")
    assert "Python Exception" not in start
