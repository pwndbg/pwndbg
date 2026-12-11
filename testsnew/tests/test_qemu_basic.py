from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

# The legacy QEMU fixtures rendered context only when the test requested it.
pytestmark = pytest.mark.usefixtures("manual_context")

# These longer tests catch crashes in instruction annotation/emulation while
# stepping through libc. Keep the original instruction budget on every target.
NUMBER_OF_STEPS = 1500


async def step_with_context(ctrl: Controller) -> None:
    import gdb

    import pwndbg.aglib.proc
    import pwndbg.commands.context

    await ctrl.launch(bins.qemu_basic)
    pwndbg.commands.context.context_disasm()
    for _ in range(NUMBER_OF_STEPS):
        if not pwndbg.aglib.proc.alive():
            break
        gdb.execute("stepi")
        pwndbg.commands.context.context_disasm()


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_basic_aarch64(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_basic_arm(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv64")
async def test_basic_riscv64(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv32")
async def test_basic_riscv32(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="mips64el")
async def test_basic_mips64(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="mips")
async def test_basic_mips32(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="mipsel")
async def test_basic_mipsel32(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="s390x")
async def test_basic_s390x(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="loongarch64")
async def test_basic_loongarch64(ctrl: Controller) -> None:
    await step_with_context(ctrl)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="powerpc64le")
async def test_basic_powerpc64le(ctrl: Controller) -> None:
    await step_with_context(ctrl)
