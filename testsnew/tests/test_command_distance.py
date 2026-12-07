from __future__ import annotations

from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_binary


async def test_command_distance(ctrl: Controller) -> None:
    import pwndbg.aglib
    import pwndbg.aglib.symbol

    await ctrl.launch(REFERENCE_BINARY)

    # Test against regs
    sp = pwndbg.aglib.regs.sp
    assert sp is not None
    ptrsize = pwndbg.aglib.arch.ptrsize
    result = await ctrl.execute_and_capture("distance $sp $sp+0x10")
    assert result == f"{sp:#x}->{sp + 0x10:#x} is 0x10 bytes ({0x10 // ptrsize:#x} words)\n"

    # Test if it works with symbols
    pc = pwndbg.aglib.regs.pc
    assert pc is not None

    main = pwndbg.aglib.symbol.lookup_symbol_addr("main")
    break_here = pwndbg.aglib.symbol.lookup_symbol_addr("break_here")
    assert main is not None
    assert break_here is not None

    diff = break_here - main

    # Test symbol (function address) and its proper &symbol address
    for sym1 in ("main", "&main"):
        for sym2 in ("break_here", "&break_here"):
            result = await ctrl.execute_and_capture(f"distance {sym1} {sym2}")
            assert (
                result
                == f"{main:#x}->{break_here:#x} is {diff:#x} bytes ({diff // ptrsize:#x} words)\n"
            )

    # Test if it works with reg + symbol
    diff = break_here - pc
    result = await ctrl.execute_and_capture("distance $pc &break_here")
    assert result == f"{pc:#x}->{break_here:#x} is {diff:#x} bytes ({diff // ptrsize:#x} words)\n"

    # Test if it works with symbol + reg
    diff = pc - break_here
    result = await ctrl.execute_and_capture("distance &break_here $pc")
    assert result == f"{break_here:#x}->{pc:#x} is {diff:#x} bytes ({diff // ptrsize:#x} words)\n"
