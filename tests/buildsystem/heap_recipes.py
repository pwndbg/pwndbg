from __future__ import annotations

import os
import re
import shlex
import subprocess
from collections.abc import Iterator
from typing import Literal

from .builder import BuildSpec
from .builder import Tool
from .builder import zig
from .paths import LIBCS_DIR
from .paths import PROGRAM_SOURCES
from .paths import REPO_ROOT
from .recipes import THREADS
from .recipes import X86_TARGETS
from .recipes import ZigTarget
from .recipes import compile_c
from .recipes import compile_musl

LibcArch = Literal["x86-64", "aarch64"]
GLIBC_TARGETS: dict[LibcArch, tuple[ZigTarget, str]] = {
    "x86-64": ("x86_64-linux-gnu", "ld-linux-x86-64.so.2"),
    "aarch64": ("aarch64-linux-gnu", "ld-linux-aarch64.so.1"),
}
MUSL_LOADERS: dict[LibcArch, str] = {
    "x86-64": "ld-musl-x86_64.so.1",
    "aarch64": "ld-musl-aarch64.so.1",
}

JEMALLOC_SOURCES = ("heap_jemalloc_extent_info.native.c", "heap_jemalloc_heap.native.c")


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


def heap_specs(flags: tuple[str, ...], *, only: str | None = None) -> Iterator[BuildSpec]:
    yield compile_c(
        PROGRAM_SOURCES / "heap_find_fake_fast.native.c",
        (*flags, "-w"),
        compiler=Tool.CC,
        libraries=THREADS,
    )
    yield compile_c(
        PROGRAM_SOURCES / "heap_vis.native.c",
        (*flags, "-g", "-O0", "-Wno-nonnull"),
        libraries=THREADS,
    )
    yield compile_c(
        PROGRAM_SOURCES / "heap_malloc_chunk.native.c",
        (*flags, "-g", "-O0", "-Wno-nonnull", "-Wno-unused-result"),
        libraries=THREADS,
    )
    for arch, target in X86_TARGETS.items():
        heap_name = (
            "initialized_heap.x86-64.out" if arch == "x86-64" else "initialized_heap_big.i386.out"
        )
        yield compile_c(
            PROGRAM_SOURCES / "initialized_heap.native.c",
            (*flags, "-target", target),
            output=heap_name,
        )

    # Both optional toolchain checks compile a probe. Only run the relevant one.
    jemalloc = _jemalloc_flags() if only is None or only.startswith("heap_jemalloc_") else None
    if jemalloc is not None:
        for name in JEMALLOC_SOURCES:
            yield compile_c(
                PROGRAM_SOURCES / name,
                ("-g", "-O0", "-Wno-nonnull", "-Wno-unused-result", *jemalloc[0]),
                libraries=jemalloc[1],
            )
    if (only is None or only.startswith("heap_musl_")) and _can_link((Tool.MUSL_CC.value,)):
        for name, static, strip in (
            ("dyn", (), False),
            ("static", ("-static",), False),
            ("static_stripped", ("-static",), True),
        ):
            yield compile_c(
                PROGRAM_SOURCES / "heap_musl.native.c",
                ("-g3", "-O0", *static),
                compiler=Tool.MUSL_CC,
                output=f"heap_musl_{name}.native.out",
                strip=strip,
            )


def libc_specs(flags: tuple[str, ...], arch: LibcArch) -> Iterator[BuildSpec]:
    """Yield recipes for heap tests that run against multiple libc versions.

    Add a program to _glibc_specs or _musl_specs to test it across versions.
    The build stages in Dockerfile.<libc>-test-libs define which versions to try.
    """
    yield from _glibc_specs(flags, arch)
    yield from _musl_specs(flags, arch)


def _libc_versions(libc: str) -> list[str]:
    path = REPO_ROOT / f"Dockerfile.{libc}-test-libs"
    versions = re.findall(r"^FROM base-builder AS build-([\d.]+)", path.read_text(), re.MULTILINE)
    if not versions:
        raise ValueError(f"no {libc} versions in {path}")
    return versions


def _glibc_specs(flags: tuple[str, ...], arch: LibcArch) -> Iterator[BuildSpec]:
    target, ld_name = GLIBC_TARGETS[arch]
    for version in _libc_versions("glibc"):
        for lib, suffix, names in (
            (
                LIBCS_DIR / "glibcs" / version,
                "",
                ("heap_malloc_chunk", "heap_malloc_chunk_dump", "heap_bins", "heap_find_fake_fast"),
            ),
            (
                LIBCS_DIR / "glibcs-nodebug" / version,
                "-nodebug",
                ("heap_malloc_chunk",),
            ),
        ):
            library = lib / "libc.so.6"
            loader = lib / ld_name
            # Skip this glibc variant unless both libc.so.6 and its matching loader are present.
            if not library.is_file() or not loader.is_file():
                continue
            for name in names:
                yield compile_c(
                    PROGRAM_SOURCES / f"{name}.native.c",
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
                    inputs=(loader, library),
                )


def _musl_specs(flags: tuple[str, ...], arch: LibcArch) -> Iterator[BuildSpec]:
    for version in _libc_versions("musl"):
        lib = LIBCS_DIR / "musls" / version / "lib"
        for linkage, library, loader in (
            ("dynamic", lib / "libc.so", lib / MUSL_LOADERS[arch]),
            ("static", lib / "libc.a", None),
        ):
            # Check each musl variant separately. Only dynamic binaries need a loader.
            if not library.is_file() or (loader is not None and not loader.is_file()):
                continue
            if linkage == "static" and tuple(map(int, version.split("."))) < (1, 2, 1):
                continue
            for name in ("heap_musl",):
                yield compile_musl(
                    PROGRAM_SOURCES / f"{name}.native.c",
                    flags,
                    output=f"{name}.musl-{version}-{linkage}.out",
                    library=library,
                    loader=loader,
                )
