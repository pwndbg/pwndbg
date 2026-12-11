"""Boot a per-test kernel guest and provide its debugger socket."""

from __future__ import annotations

import os
import shlex
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from ..binaries.kernel import KernelImage
from ..harness.outcome import RESULT_ENV


@dataclass(frozen=True)
class KernelGuest:
    image: KernelImage
    socket_path: Path


@pytest.fixture
def kernel_guest(kernel: KernelImage) -> Iterator[KernelGuest]:
    """Provide the guest stopped at rest_init and clean it up after the test."""
    # The runner owns this directory, including cleanup if it kills the test on timeout.
    case_dir = Path(os.environ[RESULT_ENV]).parent
    socket_path = case_dir / "kernel.sock"
    qemu_log = case_dir / "qemu.log"
    rootfs = str(kernel.rootfs).replace(",", ",,")
    if kernel.arch == "aarch64":
        machine_args = ["-machine", "virt", "-cpu", "max"]
        console = "console=ttyAMA0"
    else:
        machine_args = ["-cpu", "qemu64,+la57"] if kernel.la57 else []
        console = "8250.nr_uarts=1 console=ttyS0"
    argv = [
        f"qemu-system-{kernel.arch}",
        "-accel",
        "tcg",
        *machine_args,
        "-m",
        "512M",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "none",
        "-nic",
        "none",
        "-no-reboot",
        "-kernel",
        str(kernel.image),
        "-append",
        f"{console} root=/dev/vda nokaslr",
        "-drive",
        f"file={rootfs},if=virtio,format=qcow2,snapshot=on",
        "-S",
        "-gdb",
        f"unix:{str(socket_path).replace(',', ',,')},server=on,wait=off",
    ]
    load_symbols = f"file {shlex.quote(str(kernel.symbols))}"
    connect = f"target remote {socket_path}"
    with qemu_log.open("wb") as log:
        vm = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while not socket_path.is_socket():
                if vm.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"QEMU did not start its GDB socket: {qemu_log.read_text()}")
                time.sleep(0.05)

            # Use a separate debugger for early boot, as in the legacy kernel suite.
            # Pwndbg should first see the guest after its virtual address space exists.
            boot_script = case_dir / "boot.gdb"
            boot_script.write_text(
                f"set debuginfod enabled off\n{load_symbols}\n{connect}\n"
                "tbreak *rest_init\ncontinue\n"
                'python assert int(gdb.parse_and_eval("$pc")) == int(gdb.parse_and_eval("&rest_init")), '
                '"Kernel did not reach rest_init"\n'
                "disconnect\n"
            )
            subprocess.run(
                ["pwndbg", "--silent", "--nx", "--batch", "-x", str(boot_script)],
                check=True,
                timeout=60,
            )
            yield KernelGuest(kernel, socket_path)
        finally:
            vm.kill()
            vm.wait()
