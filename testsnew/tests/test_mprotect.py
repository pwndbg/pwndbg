from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

pytestmark = pytest.mark.known_bug(
    "LLDB cannot read the QEMU-user memory map (https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)

SMALL_BINARY = bins.crash_simple


@pytest.mark.requires("procfs", os="linux")
async def test_mprotect_executes_properly(ctrl: Controller) -> None:
    """
    Tests the mprotect command
    """
    import pwndbg.aglib
    import pwndbg.aglib.vmmap
    import pwndbg.lib.memory

    await ctrl.launch(SMALL_BINARY)

    pc = pwndbg.aglib.regs.pc
    # The command aligns the start and expands the length to include this
    # offset. Do not extend into an unmapped page after the tiny code fixture.
    length = pwndbg.lib.memory.PAGE_SIZE - (pc % pwndbg.lib.memory.PAGE_SIZE)

    # Check if we can use mprotect with address provided as value
    # and to set page permissions to RWX
    await ctrl.execute(f"mprotect {pc} {length} PROT_EXEC|PROT_READ|PROT_WRITE")
    vm = pwndbg.aglib.vmmap.find(pc)
    assert vm is not None
    assert vm.read and vm.write and vm.execute

    # Check if we can use mprotect with address provided as register
    # and to set page permissions back to RX
    await ctrl.execute(f"mprotect $pc {length:#x} PROT_EXEC|PROT_READ")
    vm = pwndbg.aglib.vmmap.find(pc)
    assert vm is not None
    assert vm.read and vm.execute and not vm.write


@pytest.mark.requires("debugger:gdb")
async def test_cannot_run_mprotect_when_not_running(ctrl: Controller) -> None:
    import gdb

    # expect error message
    assert "mprotect: The program is not being run.\n" == gdb.execute(
        "mprotect 0x0 0x1000 PROT_EXEC|PROT_READ|PROT_WRITE", to_string=True
    )
