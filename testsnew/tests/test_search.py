"""
`search`, ported from tests/library/dbg/tests/test_command_search.py.
"""

from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

SEARCH_PATTERN = 0xD00DBEEF
lldb_qemu_user_vmmap = pytest.mark.known_bug(
    "LLDB cannot read the QEMU-user memory map (https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)


@lldb_qemu_user_vmmap
@pytest.mark.known_bug("the anonymous mappings aren't named [anon_*] on macOS", os="macos")
async def test_search_dword_writable(ctrl: Controller) -> None:
    await launch_to(ctrl, bins.search_memory, "break_here")
    out = await ctrl.execute_and_capture(f"search --dword {SEARCH_PATTERN:#x} -w")
    hits = [line for line in out.splitlines() if line.startswith("[anon_")]
    assert len(hits) > 0x100


@lldb_qemu_user_vmmap
async def test_search_literal_string(ctrl: Controller) -> None:
    await launch_to(ctrl, bins.reference_binary, "break_here")
    # Only in the binary: all of the memory includes e.g. the dyld shared cache on macOS (GBs).
    out = await ctrl.execute_and_capture("search -t string 'Hello World' reference-binary")
    assert "Hello World" in out
