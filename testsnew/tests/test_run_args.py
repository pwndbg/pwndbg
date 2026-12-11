from __future__ import annotations

from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_binary


async def inferior_args(ctrl: Controller) -> list[str]:
    import pwndbg

    # Read the program's actual arguments after the main prologue. The
    # aglib.argv helper decodes the Linux entry stack and doesn't support macOS.
    await ctrl.break_at_source("reference-binary.native.c", 6)
    await ctrl.cont()
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    argc = int(frame.evaluate_expression("argc"))
    return [frame.evaluate_expression(f"argv[{i}]").string() for i in range(1, argc)]


async def test_launch_uses_configured_args(ctrl: Controller) -> None:
    """
    Launching without arguments uses the ones configured in the debugger
    (`set args` in GDB, `target.run-args` in LLDB)
    """
    await ctrl.set_launch_args(["foo", "bar"])

    await ctrl.launch(REFERENCE_BINARY)
    assert await inferior_args(ctrl) == ["foo", "bar"]


async def test_launch_saves_args(ctrl: Controller) -> None:
    """
    Launching with arguments saves them for subsequent runs
    """
    await ctrl.launch(REFERENCE_BINARY, args=["foo", "bar"])
    assert await inferior_args(ctrl) == ["foo", "bar"]

    assert await ctrl.get_launch_args() == ["foo", "bar"]
