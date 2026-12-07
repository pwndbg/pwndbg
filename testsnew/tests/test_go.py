from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import Debuggee

pytestmark = pytest.mark.requires("debugger:gdb", arch=("x86", "x86_64"), os="linux")

GOSAMPLE_X64 = bins.gosample_x86_64.on("x86_64-linux-gnu")
GOSAMPLE_X86 = bins.gosample_i386.on("x86-linux-gnu")


@pytest.mark.parametrize("binary", [GOSAMPLE_X64, GOSAMPLE_X86], ids=["x86-64", "i386"])
async def test_go_dumping(ctrl: Controller, binary: Debuggee) -> None:
    await ctrl.launch(binary, env={"GOMAXPROCS": "1"})

    await ctrl.break_at_source("gosample.native.go", 6)
    await ctrl.cont()

    dump = await ctrl.execute_and_capture("go-dump any &x")
    assert dump.strip() == """(map[uint8]uint64) &{1: 2, 3: 4, 5: 6}"""
    await ctrl.cont()

    dump = await ctrl.execute_and_capture("go-dump any &x")
    assert dump.strip() == """(map[string]int) &{"a": 1, "b": 2, "c": 3}"""
    await ctrl.cont()

    dump = await ctrl.execute_and_capture("go-dump any &x")
    assert (
        dump.strip()
        == """([]struct { a int; b string }) [struct {a: 1, b: "first"}, struct {a: 2, b: "second"}]"""
    )
    await ctrl.cont()

    dump = await ctrl.execute_and_capture("go-dump -f 1 any &x")
    assert dump.strip() == """([3]complex64) [(1.1 + 2.2i), (-2.5 - 5.0i), (4.2 - 2.1i)]"""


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
