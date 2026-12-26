from __future__ import annotations

import os
import shlex
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING
from typing import Literal

from .builder import OUT
from .builder import OUT_OBJ
from .builder import SRC
from .builder import Arg
from .builder import BuildSpec
from .builder import Step
from .builder import Tool

if TYPE_CHECKING:
    from pwndbg.lib.arch import PWNDBG_SUPPORTED_ARCHITECTURES_TYPE as Arch

    from . import Binary


CompatArch = Literal["i386", "arm"]
HostArch = Literal["native", "x86-64", "i386", "aarch64", "arm"]

ZigTarget = Literal[
    "x86_64-linux-gnu",
    "x86_64-linux-musl",
    "x86-linux-gnu",
    "x86-linux-musl",
    "aarch64-linux-gnu",
    "aarch64-linux-musl",
    "arm-linux-musleabihf",
    "riscv32-linux-musl",
    "riscv64-linux-musl",
    "mips-linux-musleabi",
    "mipsel-linux-musleabi",
    "mips64el-linux-muslabi64",
    "loongarch64-linux-musl",
    "s390x-linux-musl",
    "powerpc64le-linux-musl",
]

CFLAGS = (
    *shlex.split(os.environ.get("CFLAGS", "")),
    "-Wall",
    "-DDEBUG=1",
    "-ggdb",
    "-O0",
    "-gdwarf-4",
    # LLDB does not support PLT symbolication with -fcf-protection :(
    "-fcf-protection=none",
    "-fno-sanitize=all",
)
DEFAULT_CFLAGS = (*CFLAGS, "-w")
THREADS = ("-pthread", "-lpthread")
X86_TARGETS: dict[Literal["x86-64", "i386"], ZigTarget] = {
    "x86-64": "x86_64-linux-gnu",
    "i386": "x86-linux-gnu",
}
COMPAT_ARCHES: dict[Arch, CompatArch] = {"x86-64": "i386", "aarch64": "arm"}
COMPAT_PROBE_TARGETS: dict[CompatArch, ZigTarget] = {
    "i386": "x86-linux-musl",
    "arm": "arm-linux-musleabihf",
}
GO_ARCHES: dict[HostArch, str] = {
    "x86-64": "amd64",
    "i386": "386",
    "aarch64": "arm64",
    "arm": "arm",
}


def compile_c(
    source: Path,
    flags: tuple[Arg, ...],
    *,
    output: str,
    compiler: Tool = Tool.ZIG_CC,
    libraries: tuple[str, ...] = (),
    strip: bool = False,
    inputs: tuple[Path, ...] = (),
) -> BuildSpec:
    """Use the compiler's default libc for its native target unless the recipe overrides it."""
    steps = (
        Step(
            (
                compiler,
                *flags,
                "-o",
                OUT,
                SRC,
                *libraries,
            )
        ),
    )
    if strip:
        steps += (Step((Tool.STRIP, "--strip-debug", OUT)),)
    return BuildSpec(output, source, steps, inputs)


def compile_musl(binary: Binary, *, library: Path, loader: Path | None) -> Binary:
    """Use headers, startup objects and libc from the same musl installation."""
    lib = library.parent
    crt1 = lib / "crt1.o"
    crti = lib / "crti.o"
    crtn = lib / "crtn.o"

    if loader is None:
        link_flags = ("-static", "-Wl,-u,__libc_version")
    else:
        link_flags = (f"-Wl,--dynamic-linker={loader}", f"-Wl,-rpath={lib}")

    # crt1 and crti must precede the program, and crtn must follow libc.
    return replace(
        binary,
        flags=(
            *binary.flags,
            "-no-pie",
            "-fno-pie",
            "-nostdlibinc",
            "-nostdlib",
            "-isystem",
            str(lib.parent / "include"),
            *link_flags,
            str(crt1),
            str(crti),
        ),
        libs=(*binary.libs, str(library), str(crtn)),
        inputs=(*binary.inputs, crt1, crti, crtn, library),
    )


def compile_go(source: Path, *, arch: HostArch, output: str) -> BuildSpec:
    if arch == "native":
        env: tuple[tuple[str, str], ...] = ()
    else:
        env = (("GOARCH", GO_ARCHES[arch]),)
    return BuildSpec(
        output,
        source,
        (
            Step(
                (
                    Tool.GO,
                    "build",
                    "-gcflags",
                    "-N -l",
                    "-o",
                    OUT,
                    SRC,
                ),
                env,
            ),
        ),
    )


def compile_asm(source: Path, *, output: str) -> BuildSpec:
    assemble = Step(
        (
            Tool.NASM,
            "-f",
            "elf64",
            "-o",
            OUT_OBJ,
            SRC,
        )
    )
    link = Step(
        (
            Tool.LD,
            "-Ttext",
            "0x400080",
            "--section-start",
            ".note.gnu.property=0x8000000",
            "-o",
            OUT,
            OUT_OBJ,
        )
    )
    return BuildSpec(output, source, (assemble, link))
