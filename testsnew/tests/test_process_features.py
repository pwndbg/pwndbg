"""
Tests that need things only some cells have: they declare them, and are
skipped (with the reason) where they're missing.
"""

from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to


@pytest.mark.requires("procfs")
@pytest.mark.known_bug(
    "LLDB cannot read procfs files from the remote process",
    debugger="lldb",
    profile=("process/gdbserver", "process/lldb-server", "process/qemu-user"),
)
async def test_procinfo(ctrl: Controller) -> None:
    await launch_to(ctrl, bins.reference_binary, "break_here")
    out = await ctrl.execute_and_capture("procinfo")
    assert "exe" in out
    assert "pid" in out


NEXT_COMMANDS = ("pc", "nextcall", "nextjmp", "nextproginstr", "nextret", "stepret")
HANGING_ON_MACOS = ("nextsyscall", "stepsyscall")


@pytest.mark.parametrize(
    "command",
    [
        *(command for command in NEXT_COMMANDS if command != "nextproginstr"),
        pytest.param(
            "nextproginstr",
            marks=pytest.mark.known_bug(
                "GDB can't write registers on aarch64-darwin", debugger="gdb", os="macos"
            ),
        ),
        *(
            pytest.param(
                command,
                marks=pytest.mark.known_bug(
                    f"{command} hangs on a crashed process on macOS", os="macos", hangs=True
                ),
            )
            for command in HANGING_ON_MACOS
        ),
    ],
)
async def test_next_command_doesnt_freeze_crashed_binary(ctrl: Controller, command: str) -> None:
    import pwndbg.aglib

    await ctrl.launch(bins.crash_simple)
    # nextproginstr doesn't step if the PC is already in the binary
    if command == "nextproginstr":
        pwndbg.aglib.regs.pc = 0x1234
    await ctrl.execute(command)
