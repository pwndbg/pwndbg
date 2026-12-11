"""Recipes for the legacy QEMU-user test fixtures."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from .builder import BuildSpec
from .recipes import compile_c

# The filename suffixes are part of the existing QEMU-user tests' interface.
QEMU_TARGETS = {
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


def qemu_user_specs(directory: Path) -> Iterator[BuildSpec]:
    for arch, target in QEMU_TARGETS.items():
        flags = ("-g", f"--target={target}")
        if arch == "s390x":
            flags += ("-mcpu=z13",)
        yield compile_c(directory / "basic.c", flags, output=f"basic.{arch}.out")
        # These were the source-suffix rules supplied by the old Makefile.
        if arch in ("aarch64", "riscv64"):
            for source in sorted(directory.glob(f"*.{arch}.c")):
                yield compile_c(source, flags)
