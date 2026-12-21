from __future__ import annotations

from ....buildsystem import bins
from ....buildsystem.qemu_recipes import QemuArch
from ....host import Controller
from .. import QemuBinaryLauncher

# The tests in this file execute for a long time - they can take 5-15 minutes to run, depending on the machine
# They check for any crashes in the instruction enhancement code that may arise through
# when displaying the context.
# These are worth running after large changes in the instruction enhancement code and updates to Unicorn/Capstone.

NUMBER_OF_STEPS = 1500


# Step through a binary, running "ctx" each time the program stops
# This is meant to detect crashes originating from the annotations/emulation code
async def step_with_context(
    ctrl: Controller, qemu_start_binary: QemuBinaryLauncher, arch: QemuArch
) -> None:
    import pwndbg.aglib.proc
    import pwndbg.commands.context

    await qemu_start_binary(ctrl, bins.qemu_basic(arch), arch)

    pwndbg.commands.context.context_disasm()

    for _ in range(NUMBER_OF_STEPS):
        if not pwndbg.aglib.proc.alive():
            break
        await ctrl.execute("stepi")
        pwndbg.commands.context.context_disasm()


async def test_basic_aarch64(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "aarch64")


async def test_basic_arm(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "arm")


async def test_basic_rv64(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "riscv64")


async def test_basic_rv32(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "riscv32")


async def test_basic_mips64(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "mips64el")


async def test_basic_mips32(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "mips32")


async def test_basic_mipsel32(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "mipsel32")


async def test_basic_s390x(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "s390x")


async def test_basic_loongarch64(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "loongarch64")


async def test_basic_powerpc64le(ctrl: Controller, qemu_start_binary: QemuBinaryLauncher) -> None:
    await step_with_context(ctrl, qemu_start_binary, "powerpc64le")
