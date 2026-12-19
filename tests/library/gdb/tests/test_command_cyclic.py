from __future__ import annotations

from ....host import Controller
from . import get_binary

REFERENCE_BINARY = get_binary("reference-binary.native.out")


async def test_command_cyclic_detect(ctrl: Controller) -> None:
    """
    Tests the `cyclic --detect` command for:
    1. A direct value in a register.
    2. A pointer to a value on the stack.
    3. A value from a custom alphabet.
    """
    from pwnlib.util.cyclic import cyclic

    import pwndbg.aglib
    import pwndbg.aglib.memory

    await ctrl.disable_debuginfod()
    await ctrl.launch(REFERENCE_BINARY)

    ptr_size = pwndbg.aglib.arch.ptrsize
    endian = pwndbg.aglib.arch.endian

    value_reg, pointer_reg, custom_reg = pwndbg.aglib.arch.reg_set.gpr[:3]
    value_offset = 20
    pattern_default = cyclic(length=100)
    value = int.from_bytes(pattern_default[value_offset : value_offset + ptr_size], endian)
    pwndbg.aglib.regs.write_reg(value_reg, value)

    pointer_offset = 40
    stack_addr = pwndbg.aglib.regs.sp
    pwndbg.aglib.memory.write(
        stack_addr, pattern_default[pointer_offset : pointer_offset + ptr_size]
    )
    pwndbg.aglib.regs.write_reg(pointer_reg, stack_addr)

    custom_offset = 15
    alphabet_custom = b"0123456789ABCDEF"
    pattern_custom = cyclic(length=100, alphabet=alphabet_custom)
    custom_value = int.from_bytes(pattern_custom[custom_offset : custom_offset + ptr_size], endian)
    pwndbg.aglib.regs.write_reg(custom_reg, custom_value)

    out_default = await ctrl.execute_and_capture("cyclic --detect")

    out_custom = await ctrl.execute_and_capture(f"cyclic --detect -a {alphabet_custom.decode()}")

    results_default = {
        parts[0]: int(parts[-1])
        for line in out_default.strip().split("\n")[2:]  # Skip header lines
        if (parts := line.split())
    }

    results_custom = {
        parts[0]: int(parts[-1])
        for line in out_custom.strip().split("\n")[2:]  # Skip header lines
        if (parts := line.split())
    }

    assert results_default[value_reg] == value_offset
    assert results_default[f"{pointer_reg}->"] == pointer_offset
    assert results_custom[custom_reg] == custom_offset
