from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_binary


@pytest.mark.requires(arch=("x86", "x86_64", "aarch64"))
async def test_flags_command(ctrl: Controller) -> None:
    import pwndbg.aglib

    await ctrl.launch(REFERENCE_BINARY)

    arch = pwndbg.aglib.arch.name

    match arch:
        case "i386" | "x86-64":
            register_name = "eflags"
            flag_name = "cf"
            flag_bit = 1
        case "aarch64":
            register_name = "cpsr"
            flag_name = "c"
            flag_bit = 1 << 29
        case _:
            pytest.skip(f"Architechture {arch} not supported.")

    old_flags = pwndbg.aglib.regs.read_reg(register_name)
    if old_flags is None:
        pytest.skip(f"{register_name} register is missing")

    await ctrl.execute(f"setflag {flag_name} 0")

    # Verify CF is not set
    cleared_flags = old_flags & ~flag_bit
    assert pwndbg.aglib.regs.read_reg(register_name) == cleared_flags

    await ctrl.execute(f"setflag {flag_name} 1")

    # Verify CF is set and no other flags have changed
    assert (old_flags | flag_bit) == pwndbg.aglib.regs.read_reg(register_name)

    await ctrl.execute(f"setflag {flag_name} 0")

    # Verify CF is not set and no other flags have changed
    assert pwndbg.aglib.regs.read_reg(register_name) == cleared_flags

    # Test setting an invalid value
    await ctrl.execute(f"setflag {flag_name} 2")

    # Verify no flags have changed
    assert cleared_flags == pwndbg.aglib.regs.read_reg(register_name)


@pytest.mark.requires(arch=("x86", "x86_64"))
async def test_flags_command_multibit(ctrl: Controller) -> None:
    import pwndbg.aglib

    await ctrl.launch(REFERENCE_BINARY)

    arch = pwndbg.aglib.arch.name
    if arch not in ("i386", "x86-64"):
        pytest.skip(f"Architecture {arch} not supported.")

    # AC (bit 18) is outside of the IOPL bits (12-13)
    await ctrl.execute("setflag ac 1")

    old_flags = pwndbg.aglib.regs.read_reg("eflags")
    if old_flags is None:
        pytest.skip("eflags register is missing")

    # Verify AC is set
    assert old_flags & (1 << 18)

    await ctrl.execute("setflag iopl 0")

    # Verify no other flags have changed
    cleared_flags = old_flags & ~(3 << 12)
    assert cleared_flags == pwndbg.aglib.regs.read_reg("eflags")

    # Test setting an invalid value
    await ctrl.execute("setflag iopl 4")

    # Verify no flags have changed
    assert cleared_flags == pwndbg.aglib.regs.read_reg("eflags")
