from __future__ import annotations

import pytest

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

pytestmark = pytest.mark.requires(os="linux", arch=("x86_64", "aarch64"))


# The initialization flag is a bool from glibc 2.34 until its removal in 2.42.
@pytest.mark.libcs(
    kind="glibc",
    include_system=False,
    versions=tuple(f"2.{minor}" for minor in range(34, 42)),
)
async def test_glibc_initialized_flag(ctrl: Controller, libc: Libc) -> None:
    import pwndbg.aglib.heap.glibc
    import pwndbg.aglib.memory
    import pwndbg.aglib.symbol
    import pwndbg.libc

    await ctrl.disable_debuginfod()
    await launch_to(ctrl, bins.heap_malloc_chunk.on(libc=libc), "break_here")

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC
    expected_version = tuple(int(part) for part in libc.version.split("."))
    assert pwndbg.libc.version()[:2] == expected_version

    flag = pwndbg.aglib.symbol.lookup_symbol_addr("__malloc_initialized")
    assert flag is not None
    original = bytes(pwndbg.aglib.memory.read(flag, 4))
    assert original[0] == 1, "The fixture has already allocated real glibc heap chunks"

    try:
        # Keep the real bool unchanged. Unrelated bytes after it must not
        # make an initialized heap look uninitialized through a signed read.
        pwndbg.aglib.memory.write(flag + 1, b"\xff\xff\xff")
        assert pwndbg.aglib.heap.glibc.GlibcHeap().is_initialized()
    finally:
        # Restore neighboring libc data before the inferior can run again.
        pwndbg.aglib.memory.write(flag + 1, original[1:])

    assert bytes(pwndbg.aglib.memory.read(flag, 4)) == original
