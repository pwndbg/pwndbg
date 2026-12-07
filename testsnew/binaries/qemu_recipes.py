"""C programs used by the QEMU-user instruction and process tests."""

from __future__ import annotations

from ..harness import paths
from . import Binary

SOURCES = paths.REPO_ROOT / "tests" / "binaries" / "qemu_user"
LINUX = frozenset({"linux"})

# Keep the old Makefile's flags: Zig selects musl's static linkage itself.
qemu_basic = Binary(
    "qemu-basic",
    SOURCES / "basic.c",
    ("-g",),
    oses=LINUX,
    arches=frozenset(
        {
            "aarch64",
            "arm",
            "riscv32",
            "riscv64",
            "mips",
            "mipsel",
            "mips64el",
            "loongarch64",
            "s390x",
            "powerpc64le",
        }
    ),
    static=False,
    arch_flags={"s390x": ("-mcpu=z13",)},
)
qemu_reference_aarch64 = Binary(
    "qemu-reference-aarch64",
    SOURCES / "reference-binary.aarch64.c",
    ("-g",),
    oses=LINUX,
    arches=frozenset({"aarch64"}),
    static=False,
)
qemu_reference_riscv64 = Binary(
    "qemu-reference-riscv64",
    SOURCES / "reference-binary.riscv64.c",
    ("-g",),
    oses=LINUX,
    arches=frozenset({"riscv64"}),
    static=False,
)
