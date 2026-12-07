"""Regression test for https://github.com/pwndbg/pwndbg/issues/1563

Calling inferior functions (e.g. ``malloc``) from Python via
``gdb.execute('call ...')`` does not fire ``gdb.events.stop``, so caches
keyed on "stop" — most importantly vmmap — used to become stale.  After
enough ``malloc`` calls the heap would grow via ``brk``, and pwndbg's
cached memory map would no longer cover the new region, causing
``thread_arena`` / ``heap`` to crash with "Cannot build heap object on
an unmapped address".

The fix hooks ``gdb.events.inferior_call`` to clear stop-caches after
each inferior function call completes.
"""

from __future__ import annotations

import pytest

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_bin_pie


@pytest.mark.requires("debugger:gdb", "direct", "libc", os="linux")
@pytest.mark.libcs(kind="glibc", system_only=True, variants=("nodebug",))
async def test_heap_after_many_inferior_mallocs(ctrl: Controller, libc: Libc) -> None:
    """thread_arena must remain accessible after many inferior malloc calls.

    Reproducer from issue #1563: repeatedly call malloc from Python and
    read ``thread_arena`` between calls.  Without the inferior_call cache
    fix this crashes after the heap outgrows the cached vmmap.
    """
    import pwndbg.aglib.heap.glibc

    await ctrl.disable_debuginfod()
    await ctrl.launch(REFERENCE_BINARY.on(libc=libc))
    await ctrl.execute("entry")

    allocator = pwndbg.aglib.heap.glibc.get_allocator()

    # Use a large size (0x10000) to force brk expansion quickly.
    print("Will print next thread arenas, their sizes should increase gradually")
    for _ in range(10):
        await ctrl.execute_and_capture("call (void *)malloc(0x10000)")
        print(allocator.thread_arena)
