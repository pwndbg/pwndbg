from __future__ import annotations

import tempfile
from pathlib import Path

from ....buildsystem import bins
from ....host import Controller


async def test_is_core_file(ctrl: Controller) -> None:
    """
    Ensure Process.is_core_file() correctly distinguishes between
    a live inferior and a loaded core file.
    """
    import pwndbg

    await ctrl.launch(bins.crash_simple)

    proc = pwndbg.dbg.selected_inferior()
    assert proc is not None
    assert proc.is_core_file() is False

    await ctrl.cont()

    with tempfile.NamedTemporaryFile(delete=False) as f:
        core_path = Path(f.name)

    try:
        await ctrl.generate_core_file(Path(core_path))

        proc = pwndbg.dbg.selected_inferior()
        assert proc is not None
        assert proc.is_core_file() is True

    finally:
        if core_path.exists():
            core_path.unlink()
