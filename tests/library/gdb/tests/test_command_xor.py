from __future__ import annotations

from ....host import Controller
from . import get_binary

REFERENCE_BINARY = get_binary("reference-binary.native.out")


async def test_command_xor_with_gdb_execute(ctrl: Controller) -> None:
    """
    Tests simple xoring
    """
    import pwndbg.aglib
    import pwndbg.aglib.memory

    await ctrl.disable_debuginfod()
    await ctrl.launch(REFERENCE_BINARY)

    before = pwndbg.aglib.regs.sp
    assert before is not None
    pwndbg.aglib.memory.write(before, b"aaaaaaaa")
    await ctrl.execute('xor $sp " " 4')
    after = pwndbg.aglib.memory.read(before, 8)
    assert after == b"AAAAaaaa"
