from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

pytestmark = pytest.mark.requires(os="linux")


async def test_musl_dynamic_detection(ctrl: Controller) -> None:
    import pwndbg.libc

    await ctrl.disable_debuginfod()

    await launch_to(ctrl, bins.heap_musl_dyn, "main")

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.MUSL

    # This stops on _dlstart.
    await ctrl.launch(bins.heap_musl_dyn)
    # This wouldn't work for glibc because the libc shared library wouldn't have been loaded yet,
    # but does for musl, because the libc and the ld are the same file.
    assert pwndbg.libc.which() == pwndbg.libc.LibcType.MUSL

    # Sanity check some stuff we expect from musl
    assert pwndbg.libc.filepath() == pwndbg.libc.loader_filepath()
    assert pwndbg.libc.addr() == pwndbg.libc.loader_addr() != 0
    assert pwndbg.libc.has_exported_symbols()
    assert not pwndbg.libc.has_internal_symbols()
    assert not pwndbg.libc.has_debug_info()


async def test_musl_static_detection(ctrl: Controller) -> None:
    import pwndbg.libc

    await ctrl.disable_debuginfod()

    await launch_to(ctrl, bins.heap_musl_static_stripped, "main")

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.MUSL

    await ctrl.launch(bins.heap_musl_static_stripped)
    assert pwndbg.libc.which() == pwndbg.libc.LibcType.MUSL

    # Sanity check that we can still resolve the important info.
    assert pwndbg.libc.filepath() == pwndbg.libc.loader_filepath()
    assert pwndbg.libc.addr() == pwndbg.libc.loader_addr() != 0
    assert not pwndbg.libc.has_exported_symbols()
    assert not pwndbg.libc.has_internal_symbols()
    # This test uses the stripped binary (heap_musl_static_stripped) because on
    # Fedora 43, -g3 caused struct __ptcb to appear in debug info, making
    # has_debug_info() True, while on other distros it didn't.
    assert not pwndbg.libc.has_debug_info()
