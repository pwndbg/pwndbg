from __future__ import annotations

import os

import pytest

from ....host import Controller
from . import get_binary
from . import pwndbg_test


@pwndbg_test
async def test_memory_map_coalesces_trailing_regions(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib
    from pwndbg.dbg_mod import DebuggerType
    from pwndbg.lib.memory import Page

    if pwndbg.dbg.name() != DebuggerType.LLDB:
        pytest.skip("LLDB-specific memory map coalescing")

    from pwndbg.dbg_mod.lldb import LLDBProcess

    await ctrl.launch(get_binary("reference-binary.native.out"))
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
