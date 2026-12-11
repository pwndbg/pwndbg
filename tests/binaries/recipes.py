"""Build recipes for the legacy test binary names."""

from __future__ import annotations

import os
import platform
import re
import shlex
import subprocess
from collections.abc import Iterator
from pathlib import Path

from .builder import OUT
from .builder import OUT_OBJ
from .builder import SRC
from .builder import Arg
from .builder import BuildSpec
from .builder import Step
from .builder import Tool
from .builder import zig

CFLAGS = (
    "-Wall",
    "-DDEBUG=1",
    "-ggdb",
    "-O0",
    "-gdwarf-4",
    "-fcf-protection=none",
    "-fno-sanitize=all",
)
THREADS = ("-pthread", "-lpthread")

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
    steps = (Step((compiler, *flags, "-o", OUT, SRC, *libraries)),)
    if strip:
        steps += (Step((Tool.STRIP, "--strip-debug", OUT)),)
    return BuildSpec(output or source.with_suffix(".out").name, source, steps, inputs)


def compile_go(source: Path, output: str, goarch: str | None = None) -> BuildSpec:
    env = (("GOARCH", goarch),) if goarch else ()
    return BuildSpec(
        output, source, (Step((Tool.GO, "build", "-gcflags", "-N -l", "-o", OUT, SRC), env),)
    )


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


def _can_link(command: tuple[str, ...], flags: tuple[str, ...] = ()) -> bool:
    try:
        return (
            subprocess.run(
                (*command, "-x", "c", "-o", os.devnull, "-", *flags),
                input="int main(void) { return 0; }\n",
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode
            == 0
        )
    except FileNotFoundError:
        return False


def _jemalloc_flags() -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    pkg_config = shlex.split(os.environ.get("PKG_CONFIG", "pkg-config"))
    try:
        cflags, libraries = (
            tuple(
                shlex.split(
                    subprocess.check_output(
                        (*pkg_config, option, "jemalloc"), stderr=subprocess.DEVNULL, text=True
                    )
                )
            )
            for option in ("--cflags", "--libs")
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None
    static_libraries = ("-Wl,-Bstatic", *libraries, "-Wl,-Bdynamic")
    if _can_link((zig(), "cc"), (*cflags, *static_libraries)):
        return cflags, (*static_libraries, "-lpthread", "-lm", "-lstdc++", "-pthread", "-ldl")
    return None


def _has_ia32(directory: Path) -> bool:
    try:
        return (
            subprocess.run(
                (directory / "check_ia32.i386.out.hardcoded",),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode
            == 0
        )
    except OSError:
        return False


def _host_overrides(directory: Path, flags: tuple[str, ...]) -> dict[str, BuildSpec | None]:
    recipes = [
        compile_c(
            directory / "crash_simple.native.c",
            ("-O0", "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-sanitize=all"),
        ),
        compile_c(
            directory / "div_zero.native.c",
            (
                "-g",
                "-ggdb",
                "-O0",
                "-gdwarf-4",
                "-fsanitize-trap=undefined",
                "-Wno-division-by-zero",
            ),
        ),
        compile_c(
            directory / "heap_find_fake_fast.native.c",
            (*flags, "-w"),
            compiler=Tool.CC,
            libraries=THREADS,
        ),
        compile_c(
            directory / "heap_vis.native.c",
            (*flags, "-g", "-O0", "-Wno-nonnull"),
            libraries=THREADS,
        ),
        compile_c(
            directory / "heap_malloc_chunk.native.c",
            (*flags, "-g", "-O0", "-Wno-nonnull", "-Wno-unused-result"),
            libraries=THREADS,
        ),
        compile_c(
            directory / "exithandlers.native.c", (*flags, "-w"), compiler=Tool.CC, libraries=THREADS
        ),
        compile_c(directory / "multiple_threads.native.c", ("-g", "-O0"), libraries=THREADS),
        compile_c(directory / "issue_1565.native.c", ("-g", "-O0"), libraries=THREADS),
        compile_c(
            directory / "static_ifunc.native.c", ("-static", "-no-pie", "-fno-pie", "-nostdlib")
        ),
        compile_c(
            directory / "linked-lists.native.c", ("-fpie", "-g"), output="linked_lists.native.out"
        ),
        compile_c(
            directory / "reference-binary.native.c",
            ("-fpie",),
            output="reference_bin_pie.native.out",
        ),
        compile_c(
            directory / "reference-binary.native.c",
            ("-fno-pie",),
            output="reference_bin_nopie.native.out",
        ),
        compile_c(
            directory / "reference-binary.native.c",
            ("-fno-pie", "-target", "x86-linux-gnu"),
            output="reference_bin_nopie.i386.out",
        ),
        compile_c(
            directory / "weird_symbols.native.cpp", (*flags, "-std=c++20"), compiler=Tool.ZIG_CXX
        ),
        compile_c(
            directory / "weird_symbols.native.cpp",
            (*flags, "-std=c++20"),
            compiler=Tool.ZIG_CXX,
            output="weird_symbols_nodebug.native.out",
            strip=True,
        ),
        compile_c(directory / "segment_bases.i386.c", (*flags, "-target", "x86-linux-gnu")),
        compile_go(directory / "gosample.native.go", "gosample.i386.out", "386"),
        compile_go(directory / "gosample.native.go", "gosample.x86-64.out", "amd64"),
    ]
    for arch, target, pie, heap_name in (
        ("x86-64", "x86_64-linux-gnu", ("-fpie",), "initialized_heap.x86-64.out"),
        ("i386", "x86-linux-gnu", ("-no-pie", "-fno-pie"), "initialized_heap_big.i386.out"),
    ):
        for name in ("canary", "tls"):
            recipes.append(compile_c(directory / f"{name}.{arch}.c", (*flags, "-target", target)))
        recipes.extend(
            (
                compile_c(
                    directory / "onegadget.native.c",
                    (*flags, "-target", target),
                    output=f"onegadget.{arch}.out",
                ),
                compile_c(
                    directory / "initialized_heap.native.c",
                    (*flags, "-target", target),
                    output=heap_name,
                ),
                compile_c(
                    directory / "reference-binary-plt.native.c",
                    ("-target", target, "-g", "-O0", "-Wl,-z,lazy", "-Wl,-z,norelro", *pie),
                    output=f"reference_bin_plt_{'pie' if arch == 'x86-64' else 'no_pie'}_no_relro.{arch}.out",
                ),
            )
        )
    return {recipe.path: recipe for recipe in recipes}


def _libc_versions(repo: Path, libc: str) -> list[str]:
    path = repo / f"Dockerfile.{libc}-test-libs"
    versions = re.findall(r"^FROM base-builder AS build-([\d.]+)", path.read_text(), re.MULTILINE)
    if not versions:
        raise ValueError(f"no {libc} versions in {path}")
    return versions


def _glibc_specs(directory: Path, flags: tuple[str, ...], arch: str) -> Iterator[BuildSpec]:
    target, ld_name = {
        "x86-64": ("x86_64-linux-gnu", "ld-linux-x86-64.so.2"),
        "aarch64": ("aarch64-linux-gnu", "ld-linux-aarch64.so.1"),
    }[arch]
    for version in _libc_versions(directory.parents[2], "glibc"):
        for suffix, names in (
            (
                "",
                ("heap_malloc_chunk", "heap_malloc_chunk_dump", "heap_bins", "heap_find_fake_fast"),
            ),
            ("-nodebug", ("heap_malloc_chunk",)),
        ):
            lib = directory / f"glibcs{suffix}" / version
            loader = lib / ld_name
            if not loader.is_file():
                continue
            for name in names:
                yield compile_c(
                    directory / f"{name}.native.c",
                    (
                        *flags,
                        "-w",
                        "-target",
                        f"{target}.{version}",
                        f"-Wl,-rpath={lib}",
                        f"-Wl,--dynamic-linker={loader}",
                    ),
                    output=f"{name}.glibc-{version}{suffix}.out",
                    libraries=THREADS,
                    inputs=(loader, lib / "libc.so.6"),
                )


def _musl_specs(directory: Path, flags: tuple[str, ...], arch: str) -> Iterator[BuildSpec]:
    source = directory / "heap_musl.native.c"
    for version in _libc_versions(directory.parents[2], "musl"):
        root = directory / "musls" / version
        lib = root / "lib"
        if not (lib / "libc.a").is_file():
            continue
        common = (
            *flags,
            "-no-pie",
            "-fno-pie",
            "-nostdlibinc",
            "-nostdlib",
            "-isystem",
            str(root / "include"),
        )
        crt = tuple(lib / name for name in ("crt1.o", "crti.o", "crtn.o"))
        before = (str(crt[0]), str(crt[1]))
        linkages = []
        if tuple(map(int, version.split("."))) >= (1, 2, 1):
            linkages.append("static")
        if arch == "x86-64":
            linkages.append("dynamic")
        for linkage in linkages:
            library = lib / ("libc.a" if linkage == "static" else "libc.so")
            if linkage == "static":
                extra = ("-static", "-Wl,-u,__libc_version")
            else:
                loader = lib / "ld-musl-x86_64.so.1"
                extra = (f'-DMUSL_DYNAMIC_INTERP="{loader}"', f"-Wl,-rpath={lib}")
            yield BuildSpec(
                f"heap_musl.musl-{version}-{linkage}.out",
                source,
                (
                    Step(
                        (
                            Tool.ZIG_CC,
                            *common,
                            *extra,
                            "-o",
                            OUT,
                            *before,
                            SRC,
                            str(library),
                            str(crt[2]),
                        )
                    ),
                ),
                (*crt, library),
            )


def host_specs(directory: Path) -> Iterator[BuildSpec]:
    machine = platform.machine()
    arch = {"x86_64": "x86-64", "i686": "i386"}.get(machine, machine)
    arches = {"native", arch}
    if arch == "x86-64" and _has_ia32(directory):
        arches.add("i386")

    flags = (*shlex.split(os.environ.get("CFLAGS", "")), *CFLAGS)
    overrides = _host_overrides(directory, flags)
    jemalloc = _jemalloc_flags()
    for name in ("heap_jemalloc_extent_info", "heap_jemalloc_heap"):
        source = directory / f"{name}.native.c"
        overrides[source.with_suffix(".out").name] = (
            compile_c(
                source,
                ("-g", "-O0", "-Wno-nonnull", "-Wno-unused-result", *jemalloc[0]),
                libraries=jemalloc[1],
            )
            if jemalloc is not None
            else None
        )
    if _can_link((Tool.MUSL_CC.value,)):
        for name, static, strip in (
            ("dyn", (), False),
            ("static", ("-static",), False),
            ("static_stripped", ("-static",), True),
        ):
            recipe = compile_c(
                directory / "heap_musl.native.c",
                ("-g3", "-O0", *static),
                compiler=Tool.MUSL_CC,
                output=f"heap_musl_{name}.native.out",
                strip=strip,
            )
            overrides[recipe.path] = recipe

    for source in sorted(directory.iterdir()):
        stem, suffix = source.stem, source.suffix
        if stem.rpartition(".")[2] not in arches or (output := f"{stem}.out") in overrides:
            continue
        match suffix:
            case ".c":
                yield compile_c(source, (*flags, "-w"))
            case ".go":
                yield compile_go(source, output)
            case ".asm":
                yield BuildSpec(
                    output,
                    source,
                    (
                        Step((Tool.NASM, "-f", "elf64", "-o", OUT_OBJ, SRC)),
                        Step(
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
                        ),
                    ),
                )

    for output, recipe in overrides.items():
        if recipe is not None and Path(output).stem.rpartition(".")[2] in arches:
            yield recipe
    if arch in ("x86-64", "aarch64"):
        yield from _glibc_specs(directory, flags, arch)
        yield from _musl_specs(directory, flags, arch)
