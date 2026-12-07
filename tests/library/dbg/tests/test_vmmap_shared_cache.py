from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ....host import Controller
from . import pwndbg_test


@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [
        (
            0x1000,
            0x6000,
            [
                (0x1000, 0x2000),
                (0x2000, 0x2800),
                (0x2800, 0x4000),
                (0x4000, 0x5000),
                (0x5000, 0x6000),
            ],
        ),
        (0x1000, 0x3000, [(0x1000, 0x2000), (0x2000, 0x2800), (0x2800, 0x3000)]),
        (0x4500, 0x6000, [(0x4500, 0x5000), (0x5000, 0x6000)]),
        (0x3000, 0x4500, [(0x3000, 0x4000), (0x4000, 0x4500)]),
        (0x2000, 0x2400, [(0x2000, 0x2400)]),
        (0x1000, 0x2000, [(0x1000, 0x2000)]),
        (0x5000, 0x6000, [(0x5000, 0x6000)]),
    ],
    ids=["enclosing", "left-overlap", "right-overlap", "inside", "header", "before", "after"],
)
@pwndbg_test
async def test_vmmap_shared_cache_overlap(
    ctrl: Controller, start: int, end: int, expected: list[tuple[int, int]]
) -> None:
    import pwndbg.aglib
    import pwndbg.aglib.macho
    import pwndbg.aglib.vmmap
    from pwndbg.dbg_mod import MemoryMap
    from pwndbg.lib.arch import Platform
    from pwndbg.lib.memory import Page

    cache = SimpleNamespace(
        base=0x2000,
        size=0x3000,
        images_sorted=[(b"/usr/lib/libA.dylib", 0x2800), (b"/usr/lib/libB.dylib", 0x4000)],
    )
    page = Page(start, end - start, 5, 0x100, 8, "[reserved]", protection_key=3, vm_flags=["rd"])
    original = MemoryMap([page])
    with (
        patch.object(pwndbg.aglib, "arch", SimpleNamespace(platform=Platform.DARWIN, ptrsize=8)),
        patch.object(pwndbg.aglib.macho, "shared_cache", return_value=cache),
    ):
        refined = pwndbg.aglib.vmmap._refine_memory_map(original)

    assert [(part.start, part.end) for part in refined.ranges()] == expected
    assert original.ranges() == (page,)
    for part in refined.ranges():
        assert part.flags == page.flags
        assert part.arch_ptrsize == page.arch_ptrsize
        if part.end <= cache.base or part.start >= cache.base + cache.size:
            assert part.objfile == page.objfile
            assert part.offset == page.offset + part.start - page.start
            assert part.protection_key == page.protection_key
            assert part.vm_flags == page.vm_flags
            assert not part.in_darwin_shared_cache
        else:
            assert part.in_darwin_shared_cache
            assert part.offset == part.start - cache.base
            expected_name = (
                "[SharedCacheHeader]"
                if part.start < 0x2800
                else "/usr/lib/libA.dylib"
                if part.start < 0x4000
                else "/usr/lib/libB.dylib"
            )
            assert part.objfile == expected_name
