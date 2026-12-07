from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_binary


async def test_command_cyclic_value(ctrl: Controller) -> None:
    """
    Tests lookup on a constant value
    """
    from pwnlib.util.cyclic import cyclic

    import pwndbg.aglib

    await ctrl.launch(REFERENCE_BINARY)

    ptr_size = pwndbg.aglib.arch.ptrsize
    test_offset = 37
    pattern = cyclic(length=80)
    val = int.from_bytes(pattern[test_offset : test_offset + ptr_size], pwndbg.aglib.arch.endian)
    out = await ctrl.execute_and_capture(f"cyclic -l {hex(val)}")

    assert out == (
        "Finding cyclic pattern of 4 bytes: b'aaak' (hex: 0x6161616b)\nFound at offset 37\n"
    )


@pytest.mark.known_bug(
    "GDB cannot write registers on aarch64-darwin",
    debugger="gdb",
    profile="process/direct",
    os="macos",
    arch="aarch64",
)
async def test_command_cyclic_register(ctrl: Controller) -> None:
    """
    Tests lookup on a register
    """
    from pwnlib.util.cyclic import cyclic

    import pwndbg.aglib

    await ctrl.launch(REFERENCE_BINARY)

    reg_name = pwndbg.aglib.regs.gpr[0]
    ptr_size = pwndbg.aglib.arch.ptrsize

    test_offset = 45
    pattern = cyclic(length=80)
    pwndbg.aglib.regs.write_reg(
        reg_name,
        int.from_bytes(pattern[test_offset : test_offset + ptr_size], pwndbg.aglib.arch.endian),
    )
    out = await ctrl.execute_and_capture(f"cyclic -l ${reg_name}")

    assert out == (
        "Finding cyclic pattern of 4 bytes: b'aaam' (hex: 0x6161616d)\nFound at offset 45\n"
    )


async def test_command_cyclic_address(ctrl: Controller) -> None:
    """
    Tests lookup on a memory address
    """
    from pwnlib.util.cyclic import cyclic

    import pwndbg.aglib
    import pwndbg.aglib.memory

    await ctrl.launch(REFERENCE_BINARY)

    addr = pwndbg.aglib.regs.sp
    test_offset = 48
    pattern = cyclic(length=80)
    pwndbg.aglib.memory.write(addr, pattern)
    out = await ctrl.execute_and_capture(f'cyclic -l "*(unsigned long*){hex(addr + test_offset)}"')

    assert out == (
        "Finding cyclic pattern of 4 bytes: b'maaa' (hex: 0x6d616161)\nFound at offset 48\n"
    )


async def test_command_cyclic_wrong_alphabet(ctrl: Controller) -> None:
    await ctrl.launch(REFERENCE_BINARY)

    out = await ctrl.execute_and_capture("cyclic -l 1234")
    assert out == (
        "Finding cyclic pattern of 4 bytes: b'\\xd2\\x04\\x00\\x00' (hex: 0xd2040000)\n"
        "Pattern contains characters not present in the alphabet\n"
    )


async def test_command_cyclic_wrong_length(ctrl: Controller) -> None:
    await ctrl.launch(REFERENCE_BINARY)

    out = await ctrl.execute_and_capture("cyclic -l qwe")
    assert out == (
        "Lookup pattern must be at least 4 bytes (use `-n <length>` to lookup pattern of different length)\n"
    )


@pytest.mark.requires("debugger:gdb", arch="x86_64")
async def test_command_cyclic_detect(ctrl: Controller) -> None:
    """
    Tests the `cyclic --detect` command for:
    1. A direct value in a register.
    2. A pointer to a value on the stack.
    3. A value from a custom alphabet.
    """

    import gdb
    from pwnlib.util.cyclic import cyclic

    import pwndbg.aglib
    import pwndbg.aglib.memory

    await ctrl.launch(REFERENCE_BINARY)

    ptr_size = pwndbg.aglib.arch.ptrsize
    endian = pwndbg.aglib.arch.endian

    offset_rax = 20
    pattern_default = cyclic(length=100)
    value_rax = int.from_bytes(pattern_default[offset_rax : offset_rax + ptr_size], endian)
    pwndbg.aglib.regs.write_reg("rax", value_rax)

    offset_rbx_ptr = 40
    stack_addr = pwndbg.aglib.regs.sp
    assert stack_addr is not None
    pwndbg.aglib.memory.write(
        stack_addr, pattern_default[offset_rbx_ptr : offset_rbx_ptr + ptr_size]
    )
    pwndbg.aglib.regs.write_reg("rbx", stack_addr)

    offset_rcx = 15
    alphabet_custom = b"0123456789ABCDEF"
    pattern_custom = cyclic(length=100, alphabet=alphabet_custom)
    value_rcx = int.from_bytes(pattern_custom[offset_rcx : offset_rcx + ptr_size], endian)
    pwndbg.aglib.regs.write_reg("rcx", value_rcx)

    out_default = gdb.execute("cyclic --detect", to_string=True)

    out_custom = gdb.execute(f"cyclic --detect -a {alphabet_custom.decode()}", to_string=True)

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

    assert "rax" in results_default, "Pattern in RAX not detected"
    assert results_default["rax"] == offset_rax, (
        f"Incorrect offset for RAX: Got {results_default['rax']}, expected {offset_rax}"
    )

    assert "rbx->" in results_default, "Pattern pointed to by RBX not detected"
    assert results_default["rbx->"] == offset_rbx_ptr, (
        f"Incorrect offset for RBX->: Got {results_default['rbx->']}, expected {offset_rbx_ptr}"
    )

    assert "rcx" in results_custom, "Pattern in RCX with custom alphabet not detected"
    assert results_custom["rcx"] == offset_rcx, (
        f"Incorrect offset for RCX: Got {results_custom['rcx']}, expected {offset_rcx}"
    )
