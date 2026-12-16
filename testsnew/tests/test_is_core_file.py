from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

CRASH_SIMPLE_BINARY = bins.crash_simple


@pytest.mark.requires("core")
@pytest.mark.known_bug(
    "GDB cannot generate a core file on aarch64-darwin",
    debugger="gdb",
    profile="process/direct",
    os="macos",
    arch="aarch64",
)
async def test_is_core_file(ctrl: Controller) -> None:
    """
    Ensure Process.is_core_file() correctly distinguishes between
    a live inferior and a loaded core file.
    """
    import pwndbg

    await ctrl.launch(CRASH_SIMPLE_BINARY)

    proc = pwndbg.dbg.selected_inferior()
    assert proc is not None
    assert proc.is_core_file() is False

    await ctrl.cont()

    with tempfile.NamedTemporaryFile(delete=False) as f:
        core_path = Path(f.name)

    try:
        # A core may omit shared-library pages that automatic context rendering
        # reads. This test checks process identity, independently of that output.
        await ctrl.execute("set context-sections ''")
        await ctrl.generate_core_file(Path(core_path))

        proc = pwndbg.dbg.selected_inferior()
        assert proc is not None
        assert proc.is_core_file() is True

    finally:
        if core_path.exists():
            core_path.unlink()
