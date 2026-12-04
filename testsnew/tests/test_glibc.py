"""
glibc tests: one test case per glibc (the system's, and the downloaded ones of
testsnew/libcs.toml), skipped with the reason where one doesn't fit.
"""

from __future__ import annotations

import pytest

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to


@pytest.mark.libcs(kind="glibc", variants=("debug", "nodebug"))
async def test_glibc_version_detection(ctrl: Controller, libc: Libc) -> None:
    await ctrl.disable_debuginfod()
    await launch_to(ctrl, bins.heap_malloc_chunk.on(libc=libc), "break_here")

    import pwndbg.libc

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC
    expected = tuple(int(part) for part in libc.version.split("."))[:2]
    assert pwndbg.libc.version()[:2] == expected


@pytest.mark.libcs(kind="glibc", features={"tcache"})
async def test_tcache_bins(ctrl: Controller, libc: Libc) -> None:
    await ctrl.disable_debuginfod()
    await launch_to(ctrl, bins.heap_malloc_chunk.on(libc=libc), "break_here")
    out = await ctrl.execute_and_capture("bins")
    assert "tcachebins" in out
