from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import Debuggee
from testsnew.debugger import break_at_sym
from testsnew.debugger import launch_to

pytestmark = pytest.mark.requires("debugger:gdb", arch="x86_64", os="linux")

CONDBR_X64_BINARY = bins.conditional_branch_breakpoints


@pytest.mark.parametrize("binary", [CONDBR_X64_BINARY], ids=["x86-64"])
async def test_command_break_if_x64(ctrl: Controller, binary: Debuggee) -> None:
    """
    Tests the chain for a non-nested linked list
    """
    await launch_to(ctrl, binary, "break_here")

    break_at_sym("break_here0")
    break_at_sym("break_here1")

    await ctrl.execute("break-if-taken branch0")
    await ctrl.execute("break-if-taken branch1")
    await ctrl.execute("break-if-not-taken branch2")
    await ctrl.execute("break-if-not-taken branch3")

    await continue_and_test_pc(ctrl, "branch0")
    await continue_and_test_pc(ctrl, "break_here0")
    await continue_and_test_pc(ctrl, "break_here1")
    await continue_and_test_pc(ctrl, "branch3")


async def continue_and_test_pc(ctrl: Controller, stop_label: str) -> None:
    import pwndbg
    import pwndbg.aglib

    await ctrl.cont()

    maybe_address = pwndbg.dbg.selected_inferior().lookup_symbol(stop_label)
    assert maybe_address is not None
    assert pwndbg.aglib.regs.pc == int(maybe_address)
