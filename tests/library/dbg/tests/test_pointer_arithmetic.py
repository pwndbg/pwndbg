from __future__ import annotations

import pytest

from ....host import Controller
from . import get_binary
from . import launch_to
from . import pwndbg_test


@pwndbg_test
async def test_pointer_arithmetic_uses_pointee_size(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib.typeinfo

    await ctrl.launch(get_binary("telescope_binary.native.out"))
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


@pwndbg_test
async def test_frame_function_symbol(ctrl: Controller) -> None:
    import pwndbg

    await launch_to(ctrl, get_binary("search_memory.native.out"), "break_here")
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    symbol = frame.lookup_symbol("break_here")
    expected = pwndbg.dbg.selected_inferior().lookup_symbol("break_here")
    assert symbol is not None
    assert expected is not None
    assert int(symbol) == int(expected)


@pwndbg_test
async def test_frame_symbol_byte_offsets(ctrl: Controller) -> None:
    import pwndbg
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() != DebuggerType.LLDB:
        pytest.skip("Symbol+offset syntax is specific to the LLDB backend")

    await launch_to(ctrl, get_binary("search_memory.native.out"), "break_here")
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    # Disassembly offsets are bytes for both functions and multi-byte data.
    for name in ("break_here", "marker"):
        symbol = frame.lookup_symbol(name)
        assert symbol is not None
        for offset in (1, 3):
            offset_symbol = frame.lookup_symbol(f"{name}+{offset}")
            assert offset_symbol is not None
            assert int(offset_symbol) == int(symbol) + offset
            assert offset_symbol.type == symbol.type
