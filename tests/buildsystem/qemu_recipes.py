from __future__ import annotations

from collections.abc import Iterator
from typing import Literal

from .builder import BuildSpec
from .paths import PROGRAM_SOURCES
from .recipes import ZigTarget
from .recipes import compile_c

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

QEMU_REFERENCES: dict[QemuArch, str] = {
    "aarch64": "reference-binary.aarch64.c",
    "riscv64": "reference-binary.riscv64.c",
}


def qemu_user_specs() -> Iterator[BuildSpec]:
    for arch, target in QEMU_TARGETS.items():
        flags = ("-g", f"--target={target}")
        if arch == "s390x":
            flags += ("-mcpu=z13",)
        yield compile_c(PROGRAM_SOURCES / "basic.c", flags, output=f"basic.{arch}.out")
        if arch in QEMU_REFERENCES:
            yield compile_c(PROGRAM_SOURCES / QEMU_REFERENCES[arch], flags)
