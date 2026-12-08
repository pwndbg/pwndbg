from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_binary


@pytest.mark.requires(arch=("x86", "x86_64", "aarch64"))
@pytest.mark.known_bug(
    "LLDB backend rewrites the stub's eflags to rflags: https://github.com/pwndbg/pwndbg/pull/4350",
    debugger="lldb",
    profile=("process/qemu-user", "process/gdbserver"),
    arch="x86_64",
)
@pytest.mark.known_bug(
    "GDB cannot write registers on aarch64-darwin",
    debugger="gdb",
    profile="process/direct",
    os="macos",
    arch="aarch64",
)
async def test_flags_command(ctrl: Controller) -> None:
    import pwndbg.aglib

    await ctrl.launch(REFERENCE_BINARY)

    register_name, flag_name, flag_bit = {
        "i386": ("eflags", "cf", 1),
        "x86-64": ("eflags", "cf", 1),
        "aarch64": ("cpsr", "c", 1 << 29),
    }[pwndbg.aglib.arch.name]

    old_flags = pwndbg.aglib.regs.read_reg(register_name)
    assert old_flags is not None, f"{register_name} register is missing"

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
@pytest.mark.known_bug(
    "LLDB backend rewrites the stub's eflags to rflags: https://github.com/pwndbg/pwndbg/pull/4350",
    debugger="lldb",
    profile=("process/qemu-user", "process/gdbserver"),
    arch="x86_64",
)
async def test_flags_command_multibit(ctrl: Controller) -> None:
    import pwndbg.aglib

    await ctrl.launch(REFERENCE_BINARY)

    # AC (bit 18) is outside of the IOPL bits (12-13)
    await ctrl.execute("setflag ac 1")

    old_flags = pwndbg.aglib.regs.read_reg("eflags")
    assert old_flags is not None, "eflags register is missing"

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
