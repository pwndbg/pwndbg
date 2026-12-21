from __future__ import annotations

from ....host import Controller


async def context_disasm(ctrl: Controller) -> str:
    """Return the disassembly exactly as displayed, without terminal colors."""
    import pwndbg.color

    return pwndbg.color.strip(await ctrl.execute_and_capture("context disasm"))
