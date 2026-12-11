from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller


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
