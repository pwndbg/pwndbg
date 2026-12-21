from __future__ import annotations

from ....buildsystem import bins
from ....host import Controller


async def test_command_xor_with_gdb_execute(ctrl: Controller) -> None:
    """
    Tests simple xoring
    """
    import pwndbg.aglib
    import pwndbg.aglib.memory

    await ctrl.disable_debuginfod()
    await ctrl.launch(bins.reference_binary)

    before = pwndbg.aglib.regs.sp
    assert before is not None
    pwndbg.aglib.memory.write(before, b"aaaaaaaa")
    await ctrl.execute('xor $sp " " 4')
    after = pwndbg.aglib.memory.read(before, 8)
    assert after == b"AAAAaaaa"
