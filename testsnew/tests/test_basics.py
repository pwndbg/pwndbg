"""
Tests that work for any process, on any target: they run in every process cell.
"""

from __future__ import annotations

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to


async def test_stops_at_symbol(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib

    await launch_to(ctrl, bins.reference_binary, "break_here")
    address = pwndbg.dbg.selected_inferior().lookup_symbol("break_here")
    assert address is not None
    assert pwndbg.aglib.regs.pc == int(address)


async def test_context_sections(ctrl: Controller) -> None:
    await launch_to(ctrl, bins.reference_binary, "break_here")
    out = await ctrl.execute_and_capture("context")
    for section in ("REGISTERS", "DISASM", "STACK", "BACKTRACE"):
        assert section in out, f"no {section} in the context"


async def test_reads_string_from_memory(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib.typeinfo

    await ctrl.launch(bins.memory)
    address = pwndbg.dbg.selected_inferior().lookup_symbol("short_str")
    assert address is not None
    string = address.cast(pwndbg.aglib.typeinfo.char.pointer()).string()
    assert string == "some cstring here"
