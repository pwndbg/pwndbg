from __future__ import annotations

from ....buildsystem import bins
from ....host import Controller


async def test_command_p2p_any(ctrl: Controller) -> None:
    import pwndbg.aglib
    import pwndbg.aglib.memory

    await ctrl.launch(bins.reference_binary)

    sp = pwndbg.aglib.regs.sp
    assert sp is not None
    pwndbg.aglib.memory.write(sp, pwndbg.aglib.arch.pack(sp + 8))

    for name in ("any", "*"):
        out = await ctrl.execute_and_capture(f"p2p {sp:#x}:{sp + 1:#x} {name}")
        assert f"{sp:#x}" in out
        assert "Traceback" not in out
