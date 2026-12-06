from __future__ import annotations

from testsnew.binaries import bins
from testsnew.debugger import Controller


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
