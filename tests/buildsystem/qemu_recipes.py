from __future__ import annotations

from typing import Literal

from . import Binary
from .recipes import ZigTarget

QemuArch = Literal[
    "aarch64",
    "aarch64_be",
    "arm",
    "riscv32",
    "riscv64",
    "loongarch64",
    "powerpc32",
    "powerpc64",
    "powerpc64le",
    "mips32",
    "mipsel32",
    "mips64el",
    "s390x",
    "sparc64",
]

ZigFreestandingTarget = Literal[
    "aarch64-freestanding",
    "aarch64_be-freestanding",
    "arm-freestanding",
    "riscv32-freestanding",
    "riscv64-freestanding",
    "loongarch64-freestanding",
    "powerpc-freestanding",
    "powerpc64-freestanding",
    "powerpc64le-freestanding",
    "mips-freestanding",
    "mipsel-freestanding",
    "mips64el-freestanding",
    "s390x-freestanding",
    "sparc64-freestanding",
]

QEMU_TARGETS: dict[QemuArch, ZigTarget] = {
    "aarch64": "aarch64-linux-musl",
    "arm": "arm-linux-musleabihf",
    "riscv32": "riscv32-linux-musl",
    "riscv64": "riscv64-linux-musl",
    "mips32": "mips-linux-musleabi",
    "mipsel32": "mipsel-linux-musleabi",
    "mips64el": "mips64el-linux-muslabi64",
    "loongarch64": "loongarch64-linux-musl",
    "s390x": "s390x-linux-musl",
    "powerpc64le": "powerpc64le-linux-musl",
}

qemu_reference_aarch64 = Binary(
    "reference-binary",
    "reference-binary.aarch64.c",
    ("-g", f"--target={QEMU_TARGETS['aarch64']}"),
    variant="aarch64",
)

qemu_reference_riscv64 = Binary(
    "reference-binary",
    "reference-binary.riscv64.c",
    ("-g", f"--target={QEMU_TARGETS['riscv64']}"),
    variant="riscv64",
)


def qemu_basic(arch: QemuArch) -> Binary:
    flags = ("-g", f"--target={QEMU_TARGETS[arch]}")
    if arch == "s390x":
        flags += ("-mcpu=z13",)
    return Binary("basic", "basic.c", flags, variant=arch)
