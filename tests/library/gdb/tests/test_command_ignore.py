from __future__ import annotations

from ....host import Controller
from . import get_binary

REFERENCE_BINARY = get_binary("reference-binary.native.out")


async def test_command_ignore_no_breakpoint_set(ctrl: Controller) -> None:
    out = await ctrl.execute_and_capture("ignore 1001")
    assert out == "No breakpoints set.\n"


async def test_command_ignore_no_breakpoint_set_remove(ctrl: Controller) -> None:
    await ctrl.load_binary(REFERENCE_BINARY)
    await ctrl.execute("break break_here")
    await ctrl.execute("delete 1")
    out = await ctrl.execute_and_capture("ignore 1001")
    assert out == "No breakpoints set.\n"


async def test_command_ignore_no_breakpoint_found(ctrl: Controller) -> None:
    await ctrl.disable_debuginfod()
    await ctrl.launch(REFERENCE_BINARY)

    await ctrl.execute("break main")
    out = await ctrl.execute_and_capture("ignore 2 1001")
    assert out == "No breakpoint number 2.\n"


async def test_command_ignore_breakpoint_last_found_one(ctrl: Controller) -> None:
    import pwndbg.aglib.proc

    await ctrl.load_binary(REFERENCE_BINARY)
    await ctrl.execute("break break_here")

    out = await ctrl.execute_and_capture("ignore 1")
    assert out == "Will ignore next 1 crossings of breakpoint 1.\n"

    await ctrl.execute("run")
    assert not pwndbg.aglib.proc.alive()

    await ctrl.execute("run")
    assert pwndbg.aglib.proc.alive()


async def test_command_ignore_breakpoint_last_found_two(ctrl: Controller) -> None:
    await ctrl.load_binary(REFERENCE_BINARY)
    await ctrl.execute("break break_here")
    await ctrl.execute("break main")

    out = await ctrl.execute_and_capture("ignore 15")
    assert out == "Will ignore next 15 crossings of breakpoint 2.\n"


async def test_command_ignore_breakpoint_last_negative(ctrl: Controller) -> None:
    await ctrl.load_binary(REFERENCE_BINARY)
    await ctrl.execute("break break_here")

    out = await ctrl.execute_and_capture("ignore -100")
    assert out == "Will ignore next 0 crossings of breakpoint 1.\n"
