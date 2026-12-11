from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_binary


@pytest.mark.known_bug(
    "LLDB cannot read the QEMU-user memory map (https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)
async def test_command_p2p_any(ctrl: Controller) -> None:
    import pwndbg.aglib
    import pwndbg.aglib.memory

    await ctrl.launch(REFERENCE_BINARY)

    sp = pwndbg.aglib.regs.sp
    assert sp is not None
    pwndbg.aglib.memory.write(sp, pwndbg.aglib.arch.pack(sp + 8))

    for name in ("any", "*"):
        out = await ctrl.execute_and_capture(f"p2p {sp:#x}:{sp + 1:#x} {name}")
        assert f"{sp:#x}" in out
        assert "Traceback" not in out
