"""Launch prebuilt binaries and inline assembly under QEMU user mode."""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from ...buildsystem.qemu_recipes import QemuArch
from ...buildsystem.qemu_recipes import ZigFreestandingTarget
from ...host import Controller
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


def reserve_port(ip: str = "127.0.0.1", port: int = 0) -> int:
    """
    https://github.com/Yelp/ephemeral-port-reserve/blob/master/ephemeral_port_reserve.py

    Bind to an ephemeral port, force it into the TIME_WAIT state, and unbind it.

    This means that further ephemeral port alloctions won't pick this "reserved" port,
    but subprocesses can still bind to it explicitly, given that they use SO_REUSEADDR.
    By default on linux you have a grace period of 60 seconds to reuse this port.
    To check your own particular value:
    $ cat /proc/sys/net/ipv4/tcp_fin_timeout
    60

    By default, the port will be reserved for localhost (aka 127.0.0.1).
    To reserve a port for a different ip, provide the ip as the first argument.
    Note that IP 0.0.0.0 is interpreted as localhost.
    """
    import contextlib
    import errno
    from socket import SO_REUSEADDR
    from socket import SOL_SOCKET
    from socket import socket

    port = int(port)
    with contextlib.closing(socket()) as s:
        s.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)
        try:
            s.bind((ip, port))
        except OSError as e:
            # socket.error: EADDRINUSE Address already in use
            if e.errno == errno.EADDRINUSE and port != 0:
                s.bind((ip, 0))
            else:
                raise

        # the connect below deadlocks on kernel >= 4.4.0 unless this arg is greater than zero
        s.listen(1)

        sockname: tuple[str, int] = s.getsockname()

        # these three are necessary just to get the port into a TIME_WAIT state
        with contextlib.closing(socket()) as s2:
            s2.connect(sockname)
            sock, _ = s.accept()
            with contextlib.closing(sock):
                return sockname[1]


async def _connect_to_qemu(ctrl: Controller, port: int) -> None:
    from pwndbg.dbg_mod import DebuggerError

    # QEMU may still be starting when GDB first tries to connect.
    attempts = 20
    for attempt in range(attempts):
        try:
            await ctrl.execute(f"target remote :{port}")
            return
        except DebuggerError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.1)


@pytest.fixture
def qemu_start_binary() -> Iterator[QemuLauncher]:
    """Start QEMU for a prebuilt binary and stop it when the test ends."""
    qemu: subprocess.Popen[bytes] | None = None

    async def start(ctrl: Controller, path: str, arch: QemuArch) -> None:
        nonlocal qemu
        if qemu is not None:
            raise RuntimeError("QEMU is already running for this test")

        _, _, suffix = COMPILE_AND_RUN_INFO[arch]
        port = reserve_port()
        qemu = subprocess.Popen([f"qemu-{suffix}", "-g", str(port), path])

        os.environ["PWNDBG_IN_TEST"] = "1"
        os.environ["COLUMNS"] = "80"
        await ctrl.execute("set exception-verbose on")
        await ctrl.execute("set context-reserve-lines never")
        await ctrl.execute("set width 80")
        await _connect_to_qemu(ctrl, port)

    yield start

    if qemu is not None:
        qemu.kill()
        qemu.wait()


@pytest.fixture
def qemu_assembly_run(qemu_start_binary: QemuLauncher, tmp_path: Path) -> QemuLauncher:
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
        await qemu_start_binary(ctrl, str(binary), arch)

    return start
