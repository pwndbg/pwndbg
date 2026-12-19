from __future__ import annotations

import os

from ....host import Controller

BINARIES_PATH = os.environ.get("TEST_BINARIES_ROOT", "/")


def get_binary(name: str) -> str:
    return os.path.join(BINARIES_PATH, name)


async def context_disasm(ctrl: Controller) -> str:
    """Return the disassembly exactly as displayed, without terminal colors."""
    import pwndbg.color

    return pwndbg.color.strip(await ctrl.execute_and_capture("context disasm"))
