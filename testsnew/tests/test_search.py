"""
`search`, ported from tests/library/dbg/tests/test_command_search.py.
"""

from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import get_expr
from testsnew.debugger import launch_to

SEARCH_PATTERN = 0xD00DBEEF
lldb_qemu_user_vmmap = pytest.mark.known_bug(
    "LLDB cannot read the QEMU-user memory map (https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)


@lldb_qemu_user_vmmap
@pytest.mark.known_bug(
    "GDB's Darwin memory map omits the readable malloc allocation",
    debugger="gdb",
    profile="process/direct",
    os="macos",
    arch="aarch64",
)
async def test_search_dword_writable(ctrl: Controller) -> None:
    import pwndbg.aglib.vmmap
    import pwndbg.commands.search

    await ctrl.execute("set vmmap-cache off")
    await launch_to(ctrl, bins.search_memory, "break_here")
    await ctrl.select_frame(1)
    buffer = int(get_expr("p"))
    page = pwndbg.aglib.vmmap.find(buffer)
    assert page is not None and page.write

    # Search the initialized fixture buffer, not the multi-GB dyld shared cache.
    # Mapping labels differ between debuggers; check the actual result addresses.
    limit = 0x101
    output = await ctrl.execute_and_capture(
        f"search --dword -w --save --limit {limit} "
        f"{SEARCH_PATTERN:#x} {buffer:#x}:{buffer + 0x100000:#x}"
    )
    assert len(pwndbg.commands.search.saved) == limit, output
    expected = [buffer + i * 0x100 + offset for i in range(limit) for offset in (0, 0x17)]
    assert sorted(pwndbg.commands.search.saved) == expected[:limit]


@lldb_qemu_user_vmmap
async def test_search_literal_string(ctrl: Controller) -> None:
    await launch_to(ctrl, bins.reference_binary, "break_here")
    # Only in the binary: all of the memory includes e.g. the dyld shared cache on macOS (GBs).
    out = await ctrl.execute_and_capture("search -t string 'Hello World' reference-binary")
    assert "Hello World" in out
