"""Launch test programs and inline assembly under QEMU user mode."""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from ...buildsystem import Binary
from ...buildsystem import binary_path
from ...buildsystem.qemu_recipes import QemuArch
from ...buildsystem.qemu_recipes import ZigFreestandingTarget
from ...host import Controller
from . import QemuBinaryLauncher
from . import QemuLauncher

# Zig target, extra compiler arguments and QEMU executable suffix.
COMPILE_AND_RUN_INFO: dict[QemuArch, tuple[ZigFreestandingTarget, tuple[str, ...], str]] = {
    "aarch64": ("aarch64-freestanding", (), "aarch64"),
    "aarch64_be": ("aarch64_be-freestanding", (), "aarch64_be"),
    "arm": ("arm-freestanding", (), "arm"),
    "riscv32": ("riscv32-freestanding", (), "riscv32"),
    "riscv64": ("riscv64-freestanding", (), "riscv64"),
    "mips32": ("mips-freestanding", (), "mips"),
    "mipsel32": ("mipsel-freestanding", (), "mipsel"),
    "mips64el": ("mips64el-freestanding", (), "mips64el"),
    "loongarch64": ("loongarch64-freestanding", (), "loongarch64"),
    "s390x": ("s390x-freestanding", (), "s390x"),
    # -flto forces the use of lld, instead of Zigs linker (which has non-determinism)
    "sparc64": ("sparc64-freestanding", ("-flto",), "sparc64"),
    "powerpc32": ("powerpc-freestanding", (), "ppc"),
    "powerpc64": ("powerpc64-freestanding", (), "ppc64"),
    "powerpc64le": ("powerpc64le-freestanding", (), "ppc64le"),
}


async def _connect_to_qemu(ctrl: Controller, endpoint: Path, qemu: subprocess.Popen[bytes]) -> None:
    from pwndbg.dbg_mod import DebuggerError

    # QEMU may still be starting when GDB first tries to connect.
    deadline = time.monotonic() + 15
    while True:
        try:
            await ctrl.execute(f"target remote {endpoint}")
            return
        except DebuggerError:
            if qemu.poll() is not None or time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


@pytest.fixture
def qemu_start_binary() -> Iterator[QemuBinaryLauncher]:
    """Start QEMU for a test program and stop it when the test ends."""

    async def start(ctrl: Controller, binary: Binary | Path, arch: QemuArch) -> None:
        path = binary_path(binary)
        _, _, suffix = COMPILE_AND_RUN_INFO[arch]
        # Give each launch a short, private socket path independent of the test name.
        directory = cleanup.enter_context(TemporaryDirectory())
        endpoint = Path(directory) / "qemu.sock"
        qemu = cleanup.enter_context(
            subprocess.Popen(
                [f"qemu-{suffix}", "-g", str(endpoint), path], stdin=subprocess.DEVNULL
            )
        )
        # Stop QEMU before Popen waits for it and the socket directory is removed.
        cleanup.callback(qemu.kill)

        os.environ["PWNDBG_IN_TEST"] = "1"
        os.environ["COLUMNS"] = "80"
        await ctrl.execute("set exception-verbose on")
        await ctrl.execute("set context-reserve-lines never")
        await ctrl.execute("set width 80")
        await _connect_to_qemu(ctrl, endpoint, qemu)

    with ExitStack() as cleanup:
        yield start


@pytest.fixture
def qemu_assembly_run(qemu_start_binary: QemuBinaryLauncher, tmp_path: Path) -> QemuLauncher:
    """Compile inline assembly with Zig and launch it using the same QEMU fixture."""
    from pwndbg.lib.compiler.zig import _get_executable

    async def start(ctrl: Controller, asm: str, arch: QemuArch) -> None:
        target, flags, _ = COMPILE_AND_RUN_INFO[arch]
        source = tmp_path / "input.S"
        binary = tmp_path / "out.elf"
        source.write_text(asm)
        subprocess.run(
            [_get_executable(), "cc", *flags, f"--target={target}", source, "-o", binary],
            stdin=subprocess.DEVNULL,
            check=True,
        )

        await ctrl.execute("set heuristic-backwards-disasm off")
        await ctrl.execute("set context-disasm-back-linear-lines 0")
        await qemu_start_binary(ctrl, binary, arch)

    return start
