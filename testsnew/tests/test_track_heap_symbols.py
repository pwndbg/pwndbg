from __future__ import annotations

import re

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

pytestmark = pytest.mark.requires(os="linux")

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _annotation_after(lines: list[str], marker: str) -> str:
    """Return the (stripped) line immediately following the first line containing `marker`."""
    for i, line in enumerate(lines):
        if marker in line:
            return lines[i + 1].strip()
    raise AssertionError(f"no line containing {marker!r} found in output:\n" + "\n".join(lines))


async def test_track_heap_symbols_annotates_caller(ctrl: Controller) -> None:
    """`track-heap enable --where` annotates malloc, realloc, and free with the calling symbol (#3092)."""
    import pwndbg
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() != DebuggerType.GDB:
        pytest.skip("track-heap hooks a GDB-only event (inferior_call_post)")
        return

    await launch_to(ctrl, bins.heap_tracker_symbols, "main")

    await ctrl.execute("track-heap enable --where")
    output = _ANSI.sub("", await ctrl.execute_and_capture("continue")).splitlines()

    assert _annotation_after(output, "[*] malloc(").startswith("@ do_alloc")
    assert _annotation_after(output, "[*] realloc(").startswith("@ do_realloc")
    assert _annotation_after(output, "[*] free(").startswith("@ main")

    # Expect only one realloc annotation as the impossible size (SIZE_MAX) realloc should fail
    assert sum(1 for line in output if line.startswith("[*] realloc(")) == 1


async def test_track_heap_without_symbols_is_unchanged(ctrl: Controller) -> None:
    """Default output must not carry the `@` annotation."""
    import pwndbg
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() != DebuggerType.GDB:
        pytest.skip("track-heap hooks a GDB-only event (inferior_call_post)")
        return

    await launch_to(ctrl, bins.heap_tracker_symbols, "main")

    await ctrl.execute("track-heap enable")
    output = await ctrl.execute_and_capture("continue")

    assert "@" not in output
