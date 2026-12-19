from __future__ import annotations

import sys

import pytest

from ....buildsystem import Binary
from ....buildsystem import bins
from ....host import Controller
from . import glibc_version_binaries
from . import glibc_version_params
from . import launch_to

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Uses Linux glibc fixtures")

_BINARIES = [
    (version, binary)
    for version, binary in glibc_version_binaries(bins.heap_malloc_chunk, include_system=False)
    if (2, 34) <= tuple(int(part) for part in version.split(".")) < (2, 42)
]


@glibc_version_params(_BINARIES, with_version=True)
async def test_glibc_initialized_flag(ctrl: Controller, glibc_version: str, binary: Binary) -> None:
    import pwndbg.aglib
    import pwndbg.aglib.heap.glibc
    import pwndbg.aglib.memory
    import pwndbg.aglib.symbol
    import pwndbg.libc

    await ctrl.disable_debuginfod()
    await launch_to(ctrl, binary, "break_here")

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC
    assert pwndbg.libc.version()[:2] == tuple(int(part) for part in glibc_version.split("."))
    assert pwndbg.aglib.arch.endian == "little"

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
