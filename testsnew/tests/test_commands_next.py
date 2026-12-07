from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import break_at_sym
from testsnew.debugger import launch_to

REFERENCE_BINARY = bins.reference_binary

lldb_qemu_user_vmmap = pytest.mark.known_bug(
    "nextproginstr identifies executable/library pages through vmmap, unavailable in LLDB QEMU-user "
    "(https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)


@pytest.mark.requires("procfs", "libc", os="linux")
@lldb_qemu_user_vmmap
async def test_command_nextproginstr(ctrl: Controller) -> None:
    import pwndbg.aglib
    import pwndbg.aglib.proc
    import pwndbg.aglib.vmmap

    await launch_to(ctrl, REFERENCE_BINARY, "main")

    out = await ctrl.execute_and_capture("nextproginstr")
    assert out == "The pc is already at the binary objfile code. Not stepping.\n"

    # Sanity check
    exec_bin_pages = [
        p for p in pwndbg.aglib.vmmap.get() if p.objfile == pwndbg.aglib.proc.exe() and p.execute
    ]
    pc = pwndbg.aglib.regs.pc
    assert pc is not None
    assert any(pc in p for p in exec_bin_pages)
    main_page = pwndbg.aglib.vmmap.find(pwndbg.aglib.regs.pc)

    break_at_sym("puts")
    await ctrl.cont()

    # Sanity check that we are in libc
    assert "libc" in pwndbg.aglib.vmmap.find(pwndbg.aglib.regs.pc).objfile

    # Execute nextproginstr and see if we came back to the same vmmap page
    await ctrl.execute("nextproginstr")
    pc = pwndbg.aglib.regs.pc
    assert pc is not None and main_page is not None
    assert pc in main_page

    # Ensure that nextproginstr won't jump now
    out = await ctrl.execute_and_capture("nextproginstr")
    assert out == "The pc is already at the binary objfile code. Not stepping.\n"


@pytest.mark.requires("procfs", "libc", os="linux")
@lldb_qemu_user_vmmap
async def test_command_nextproginstr_at_ret(ctrl: Controller) -> None:
    """
    Assuming we are currently at a "ret" instruction, nextproginstruction should still work
    """
    import pwndbg.aglib
    import pwndbg.aglib.proc
    import pwndbg.aglib.vmmap

    await launch_to(ctrl, REFERENCE_BINARY, "main")
    main_page = pwndbg.aglib.vmmap.find(pwndbg.aglib.regs.pc)

    break_at_sym("puts")
    await ctrl.cont()

    # Sanity check that we are in libc
    foundpage = pwndbg.aglib.vmmap.find(pwndbg.aglib.regs.pc)
    assert foundpage is not None and "libc" in foundpage.objfile

    await ctrl.execute("nextret")

    # Execute nextproginstr and see if we came back to the same vmmap page
    await ctrl.execute("nextproginstr")
    pc = pwndbg.aglib.regs.pc
    assert pc is not None and main_page is not None
    assert pc in main_page


LOOP_BINARY = bins.loop_instruction_ending_in_ret


@pytest.mark.requires(arch="x86_64", os="linux")
async def test_nextret_loop(ctrl: Controller) -> None:
    """
    Test nextret on a program that will encounter an loop
    """

    from capstone6pwndbg.x86 import X86_INS_RET

    import pwndbg.aglib.disasm.disassembly

    await ctrl.launch(LOOP_BINARY)

    # WORKAROUND FOR LLDB BUG: https://github.com/pwndbg/pwndbg/issues/4097
    # Need to step once so that nextret works
    await ctrl.step_instruction()

    await ctrl.execute("nextret")

    current_instruction = pwndbg.aglib.disasm.disassembly.one()

    assert current_instruction.id == X86_INS_RET


async def test_command_nextcall_symbol_regex(ctrl: Controller) -> None:
    import pwndbg.aglib.disasm.disassembly
    import pwndbg.aglib.symbol

    await launch_to(ctrl, REFERENCE_BINARY, "main")

    # The test runner disables colors, so turn them back on for call targets
    await ctrl.execute("set disable-colors off")
    await ctrl.execute("set memory-code-color red")

    await ctrl.execute("nextcall break_here")

    ins = pwndbg.aglib.disasm.disassembly.one()
    assert ins is not None
    assert ins.target == pwndbg.aglib.symbol.lookup_symbol_addr("break_here")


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
@pytest.mark.requires("debugger:gdb")
async def test_next_commands_binary_not_running(ctrl: Controller, command: str) -> None:
    import gdb

    out = gdb.execute(command, to_string=True)
    assert out == f"{command}: The program is not being run.\n"
