from __future__ import annotations

import platform
from collections.abc import Iterator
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
from .paths import PROGRAM_SOURCES

if TYPE_CHECKING:
    from pwndbg.lib.arch import PWNDBG_SUPPORTED_ARCHITECTURES_TYPE as Arch


CompatArch = Literal["i386", "arm"]
GoArch = Literal["native", "x86-64", "i386", "aarch64", "arm"]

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
    "-Wall",
    "-DDEBUG=1",
    "-ggdb",
    "-O0",
    "-gdwarf-4",
    # LLDB does not support PLT symbolication with -fcf-protection :(
    "-fcf-protection=none",
    "-fno-sanitize=all",
)
THREADS = ("-pthread", "-lpthread")
X86_TARGETS: dict[Literal["x86-64", "i386"], ZigTarget] = {
    "x86-64": "x86_64-linux-gnu",
    "i386": "x86-linux-gnu",
}
COMPAT_ARCHES: dict[Arch, CompatArch] = {"x86-64": "i386", "aarch64": "arm"}
COMPAT_TARGETS: dict[CompatArch, ZigTarget] = {
    "i386": "x86-linux-gnu",
    "arm": "arm-linux-musleabihf",
}
COMPAT_PROBE_TARGETS: dict[CompatArch, ZigTarget] = {
    "i386": "x86-linux-musl",
    "arm": "arm-linux-musleabihf",
}
GO_ARCHES: dict[GoArch, str] = {
    "x86-64": "amd64",
    "i386": "386",
    "aarch64": "arm64",
    "arm": "arm",
}


def compile_c(
    source: Path,
    flags: tuple[Arg, ...],
    *,
    output: str | None = None,
    compiler: Tool = Tool.ZIG_CC,
    libraries: tuple[str, ...] = (),
    strip: bool = False,
    inputs: tuple[Path, ...] = (),
) -> BuildSpec:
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
    return BuildSpec(output or source.with_suffix(".out").name, source, steps, inputs)


def compile_musl(
    source: Path,
    flags: tuple[str, ...],
    *,
    output: str,
    library: Path,
    loader: Path | None,
) -> BuildSpec:
    lib = library.parent
    crt1 = lib / "crt1.o"
    crti = lib / "crti.o"
    crtn = lib / "crtn.o"
    if loader is None:
        extra = ("-static", "-Wl,-u,__libc_version")
    else:
        extra = (f"-Wl,--dynamic-linker={loader}", f"-Wl,-rpath={lib}")

    return compile_c(
        source,
        (
            *flags,
            "-no-pie",
            "-fno-pie",
            "-nostdlibinc",
            "-nostdlib",
            "-isystem",
            str(lib.parent / "include"),
            *extra,
            str(crt1),
            str(crti),
        ),
        output=output,
        libraries=(str(library), str(crtn)),
        inputs=(crt1, crti, crtn, library),
    )


def compile_go(source: Path, *, arch: GoArch) -> BuildSpec:
    if arch == "native":
        output = source.with_suffix(".out").name
        env: tuple[tuple[str, str], ...] = ()
    else:
        name = source.stem.rsplit(".", 1)[0]
        output = f"{name}.{arch}.out"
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


def compile_asm(source: Path) -> BuildSpec:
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
    return BuildSpec(source.with_suffix(".out").name, source, (assemble, link))


def default_specs(
    flags: tuple[str, ...], excluded: set[str], arch: Arch | None, *, system: str
) -> Iterator[BuildSpec]:
    compat = COMPAT_ARCHES.get(arch) if arch else None
    host_arch = arch or platform.machine()
    for source in sorted(PROGRAM_SOURCES.iterdir()):
        if source.name.startswith(".") or source.name in excluded or not source.is_file():
            continue
        suffix = source.stem.rpartition(".")[2]
        if suffix not in ("native", host_arch, compat):
            continue

        cross = compat if suffix == compat else None
        match source.suffix:
            case ".c":
                target = (f"--target={COMPAT_TARGETS[cross]}",) if cross else ()
                yield compile_c(source, (*flags, "-w", *target))
            case ".go":
                yield compile_go(source, arch=cross or "native")
            case ".asm":
                target_arch = host_arch if suffix == "native" else suffix
                if system != "Linux" or target_arch != "x86-64":
                    raise ValueError(
                        f"{source.name} requires Linux x86-64 for NASM, got {system} {target_arch}"
                    )
                yield compile_asm(source)


def common_specs() -> Iterator[BuildSpec]:
    yield compile_c(
        PROGRAM_SOURCES / "crash_simple.native.c",
        (
            "-O0",
            "-nostdlib",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-sanitize=all",
        ),
    )
    yield compile_c(
        PROGRAM_SOURCES / "div_zero.native.c",
        (
            "-g",
            "-ggdb",
            "-O0",
            "-gdwarf-4",
            "-fsanitize-trap=undefined",
            "-Wno-division-by-zero",
        ),
    )
    yield compile_c(
        PROGRAM_SOURCES / "multiple_threads.native.c",
        ("-g", "-O0"),
        libraries=THREADS,
    )
