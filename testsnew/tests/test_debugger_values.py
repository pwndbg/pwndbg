from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to


async def test_frame_function_symbol(ctrl: Controller) -> None:
    import pwndbg

    await launch_to(ctrl, bins.reference_binary, "break_here")
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    # Function pointees can have size zero in LLDB. A plain symbol lookup
    # must preserve the function address without attempting pointer arithmetic.
    symbol = frame.lookup_symbol("break_here")
    expected = pwndbg.dbg.selected_inferior().lookup_symbol("break_here")
    assert symbol is not None
    assert expected is not None
    assert int(symbol) == int(expected)


@pytest.mark.requires("debugger:lldb")
async def test_frame_symbol_byte_offsets(ctrl: Controller) -> None:
    import pwndbg

    await launch_to(ctrl, bins.search_memory, "break_here")
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    # Offsets reported in disassembly are bytes, even for zero-size function
    # pointees and multi-byte data. This syntax is specific to the LLDB backend.
    for name in ("break_here", "marker"):
        symbol = frame.lookup_symbol(name)
        assert symbol is not None
        for offset in (1, 3):
            offset_symbol = frame.lookup_symbol(f"{name}+{offset}")
            assert offset_symbol is not None
            assert int(offset_symbol) == int(symbol) + offset
            assert offset_symbol.type == symbol.type


async def test_pointer_arithmetic(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib.typeinfo

    await ctrl.launch(bins.telescope_binary)
    inferior = pwndbg.dbg.selected_inferior()
    struct_type = pwndbg.aglib.typeinfo.load("struct A")
    assert struct_type is not None
    base = 0x10000
    for element_type in (
        pwndbg.aglib.typeinfo.char,
        pwndbg.aglib.typeinfo.sint,
        struct_type,
        pwndbg.aglib.typeinfo.void,
    ):
        pointer = inferior.create_value(base, element_type.pointer())
        stride = 1 if element_type == pwndbg.aglib.typeinfo.void else element_type.sizeof
        for offset in (-3, 0, 2):
            added = pointer + offset
            subtracted = pointer - offset
            assert int(added) == base + offset * stride
            assert int(subtracted) == base - offset * stride
            assert added.type == pointer.type
            assert subtracted.type == pointer.type


@pytest.mark.requires("debugger:lldb")
async def test_memory_map_coalesces_trailing_regions(ctrl: Controller) -> None:
    import os

    import pwndbg
    import pwndbg.aglib
    from pwndbg.dbg_mod.lldb import LLDBProcess
    from pwndbg.lib.memory import Page

    await ctrl.launch(bins.reference_binary)
    inferior = pwndbg.dbg.selected_inferior()
    assert isinstance(inferior, LLDBProcess)
    # Include empty and singleton maps, a final run of two or three pages,
    # and a preceding disjoint range that forces the non-final flush path.
    for starts, expected in (
        ([], []),
        ([0x1000], [(0x1000, 0x2000)]),
        ([0x4000, 0x5000], [(0x4000, 0x6000)]),
        ([0x4000, 0x5000, 0x6000], [(0x4000, 0x7000)]),
        ([0x1000, 0x4000, 0x5000], [(0x1000, 0x2000), (0x4000, 0x6000)]),
    ):
        pages = [
            Page(start, 0x1000, os.R_OK | os.W_OK, 0x200, pwndbg.aglib.arch.ptrsize, "[heap]")
            for start in starts
        ]
        merged = inferior._process_vmmap_pages(pages)
        assert [(page.start, page.end) for page in merged] == expected
        assert sum(page.memsz for page in merged) == sum(page.memsz for page in pages)
        for page in merged:
            assert page.flags == os.R_OK | os.W_OK
            assert page.offset == 0x200
            assert page.objfile == "[heap]"
            assert page.arch_ptrsize == pwndbg.aglib.arch.ptrsize
