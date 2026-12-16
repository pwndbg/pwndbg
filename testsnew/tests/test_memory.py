from __future__ import annotations

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

REFERENCE_BINARY = bins.reference_binary
NESTED_STRUCTS_BINARY = bins.nested_structs


async def test_memory_read_write(ctrl: Controller) -> None:
    """
    Tests simple pwndbg's memory read/write operations with different argument types
    """
    import pwndbg.aglib.memory

    await ctrl.launch(REFERENCE_BINARY)
    sp = pwndbg.aglib.regs.sp
    assert sp is not None
    # Reserve scratch bytes below the current stack pointer without needing a
    # process memory map. Initialize the trailing byte checked by the first write.
    stack_addr = sp - 64
    pwndbg.aglib.memory.write(stack_addr, b"\x00" * 51)

    # Testing write(addr, str)
    val = "X" * 50
    pwndbg.aglib.memory.write(stack_addr, val)
    assert pwndbg.aglib.memory.read(stack_addr, len(val) + 1) == bytearray(b"X" * 50 + b"\x00")

    # Testing write(addr, bytearray)
    val = bytearray("Y" * 10, "utf8")
    pwndbg.aglib.memory.write(stack_addr, val)
    assert pwndbg.aglib.memory.read(stack_addr, len(val) + 4) == val + bytearray(b"XXXX")

    # Testing write(addr, bytes)
    val = bytes("Z" * 8, "utf8")
    pwndbg.aglib.memory.write(stack_addr, val)
    assert pwndbg.aglib.memory.read(stack_addr, len(val) + 4) == bytearray("Z" * 8 + "YYXX", "utf8")


async def test_memory_peek_poke(ctrl: Controller) -> None:
    """
    This tests ensures that doing a peek, poke, peek round-robin operations
    ends up with the same value in memory.
    It also sets a given byte in memory via memory.write
    and tests all single-byte values.
    """
    import pwndbg.aglib.memory

    await ctrl.launch(REFERENCE_BINARY)

    # Address 0 is not mapped, so peek should return None
    # and poke should fail
    assert pwndbg.aglib.memory.poke(0) is False
    assert pwndbg.aglib.memory.peek(0) is None

    stack_addr = pwndbg.aglib.regs.sp
    assert stack_addr

    for v in range(256):
        data = bytearray([v, 0, 0, 0])
        pwndbg.aglib.memory.write(stack_addr, data)

        # peek should return the first byte
        assert pwndbg.aglib.memory.peek(stack_addr) == bytearray([v])

        # Now poke it!
        assert pwndbg.aglib.memory.poke(stack_addr) is True

        # Now make sure poke did not change the underlying bytes
        assert pwndbg.aglib.memory.read(stack_addr, 4) == data


async def test_fetch_struct_as_dictionary(ctrl: Controller) -> None:
    """
    Test pwndbg.aglib.memory.fetch_struct_as_dictionary()
    Ensure it can handle nested structs, anonymous structs & nested typedefs.
    """
    import pwndbg.aglib.memory
    import pwndbg.aglib.symbol

    await launch_to(ctrl, NESTED_STRUCTS_BINARY, "break_here")

    expected_result = {
        "outer_x": 1,
        "outer_y": 2,
        "inner": {"inner_a": 3, "inner_b": 4, "anonymous_i": 42, "anonymous_j": 44},
        "anonymous_k": 82,
        "anonymous_l": 84,
        "anonymous_nested": 100,
        "outer_z": 5,
    }

    struct_address = pwndbg.aglib.symbol.lookup_symbol_addr("outer")
    assert struct_address is not None

    result = pwndbg.aglib.memory.fetch_struct_as_dictionary("outer_struct", struct_address)

    assert result == expected_result


async def test_fetch_struct_as_dictionary_include_filter(ctrl: Controller) -> None:
    """
    Test pwndbg.aglib.memory.fetch_struct_as_dictionary()
    Ensure its include_only_fields filter works.
    """
    import pwndbg.aglib.memory
    import pwndbg.aglib.symbol

    await launch_to(ctrl, NESTED_STRUCTS_BINARY, "break_here")

    expected_result = {
        "outer_x": 1,
        "inner": {"inner_a": 3, "inner_b": 4, "anonymous_i": 42, "anonymous_j": 44},
        "anonymous_k": 82,
        "anonymous_nested": 100,
    }

    struct_address = pwndbg.aglib.symbol.lookup_symbol_addr("outer")
    assert struct_address is not None

    result = pwndbg.aglib.memory.fetch_struct_as_dictionary(
        "outer_struct",
        struct_address,
        include_only_fields={"outer_x", "inner", "anonymous_k", "anonymous_nested"},
    )

    assert result == expected_result


async def test_fetch_struct_as_dictionary_exclude_filter(ctrl: Controller) -> None:
    """
    Test pwndbg.aglib.memory.fetch_struct_as_dictionary()
    Ensure its exclude_fields filter works.
    Note that the exclude filter cannot filter fields of anonymous structs.
    """
    import pwndbg.aglib.memory
    import pwndbg.aglib.symbol

    await launch_to(ctrl, NESTED_STRUCTS_BINARY, "break_here")

    expected_result = {
        "outer_y": 2,
        "anonymous_k": 82,
        "anonymous_l": 84,
        "anonymous_nested": 100,
    }

    struct_address = pwndbg.aglib.symbol.lookup_symbol_addr("outer")
    assert struct_address is not None

    result = pwndbg.aglib.memory.fetch_struct_as_dictionary(
        "outer_struct",
        struct_address,
        exclude_fields={"outer_x", "inner", "outer_z"},
    )

    assert result == expected_result
