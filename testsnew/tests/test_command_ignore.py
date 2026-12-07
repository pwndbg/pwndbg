from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_binary


@pytest.mark.requires("debugger:gdb")
async def test_command_ignore_no_breakpoint_set(ctrl: Controller) -> None:
    import gdb

    out = gdb.execute("ignore 1001", to_string=True)
    assert out == "No breakpoints set.\n"


@pytest.mark.requires("debugger:gdb")
async def test_command_ignore_no_breakpoint_set_remove(ctrl: Controller) -> None:
    import gdb

    await ctrl.load_binary(REFERENCE_BINARY)
    gdb.execute("break break_here")
    gdb.execute("delete 1")
    out = gdb.execute("ignore 1001", to_string=True)
    assert out == "No breakpoints set.\n"


@pytest.mark.requires("debugger:gdb")
async def test_command_ignore_no_breakpoint_found(ctrl: Controller) -> None:
    import gdb

    await ctrl.launch(REFERENCE_BINARY)

    gdb.execute("break main")
    out = gdb.execute("ignore 2 1001", to_string=True)
    assert out == "No breakpoint number 2.\n"


@pytest.mark.requires("debugger:gdb", "direct")
async def test_command_ignore_breakpoint_last_found_one(ctrl: Controller) -> None:
    import gdb

    import pwndbg.aglib.proc

    await ctrl.load_binary(REFERENCE_BINARY)
    gdb.execute("break break_here")

    out = gdb.execute("ignore 1", to_string=True)
    assert out == "Will ignore next 1 crossings of breakpoint 1.\n"

    gdb.execute("run")
    assert not pwndbg.aglib.proc.alive()

    gdb.execute("run")
    assert pwndbg.aglib.proc.alive()


@pytest.mark.requires("debugger:gdb")
async def test_command_ignore_breakpoint_last_found_two(ctrl: Controller) -> None:
    import gdb

    await ctrl.load_binary(REFERENCE_BINARY)
    gdb.execute("break break_here")
    gdb.execute("break main")

    out = gdb.execute("ignore 15", to_string=True)
    assert out == "Will ignore next 15 crossings of breakpoint 2.\n"


@pytest.mark.requires("debugger:gdb")
async def test_command_ignore_breakpoint_last_negative(ctrl: Controller) -> None:
    import gdb

    await ctrl.load_binary(REFERENCE_BINARY)
    gdb.execute("break break_here")

    out = gdb.execute("ignore -100", to_string=True)
    assert out == "Will ignore next 0 crossings of breakpoint 1.\n"
