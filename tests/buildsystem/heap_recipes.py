from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Literal

from .builder import BuildSpec
from .builder import Tool
from .builder import UnsupportedBinary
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


@cache
def _jemalloc_flags() -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    pkg_config = shlex.split(os.environ.get("PKG_CONFIG", "pkg-config"))
    try:
        libdir = subprocess.check_output(
            (*pkg_config, "--variable=libdir", "jemalloc"), stderr=subprocess.DEVNULL, text=True
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None
    # Check the optional archive directly. A failed compiler invocation is a test failure.
    if not (Path(libdir.strip()) / "libjemalloc.a").is_file():
        return None
    cflags, libraries = (
        tuple(shlex.split(subprocess.check_output((*pkg_config, option, "jemalloc"), text=True)))
        for option in ("--cflags", "--libs")
    )
    static_libraries = ("-Wl,-Bstatic", *libraries, "-Wl,-Bdynamic")
    return cflags, (*static_libraries, "-lpthread", "-lm", "-lstdc++", "-pthread", "-ldl")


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

    for name in JEMALLOC_SOURCES:
        source = PROGRAM_SOURCES / name
        if only is not None and only != source.with_suffix(".out").name:
            continue
        if not source.is_file():
            raise FileNotFoundError(source)
        jemalloc = _jemalloc_flags()
        if jemalloc is None:
            if only is None:
                break
            raise UnsupportedBinary(f"{only} requires a static jemalloc library")
        yield compile_c(
            source,
            ("-g", "-O0", "-Wno-nonnull", "-Wno-unused-result", *jemalloc[0]),
            libraries=jemalloc[1],
        )

    # The bulk build omits optional tools. A requested musl binary needs musl-gcc.
    if only is None and shutil.which(Tool.MUSL_CC.value) is None:
        return
    for name, static, strip in (
        ("dyn", (), False),
        ("static", ("-static",), False),
        ("static_stripped", ("-static",), True),
    ):
        output = f"heap_musl_{name}.native.out"
        if only is None or only == output:
            yield compile_c(
                PROGRAM_SOURCES / "heap_musl.native.c",
                ("-g3", "-O0", *static),
                compiler=Tool.MUSL_CC,
                output=output,
                strip=strip,
            )


@dataclass(frozen=True)
class UnavailableLibc:
    """A declared output whose platform or optional library is unavailable."""

    path: str
    reason: str


def libc_specs(
    flags: tuple[str, ...], arch: LibcArch | None
) -> Iterator[BuildSpec | UnavailableLibc]:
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


def _glibc_specs(
    flags: tuple[str, ...], arch: LibcArch | None
) -> Iterator[BuildSpec | UnavailableLibc]:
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
            for name in names:
                source = PROGRAM_SOURCES / f"{name}.native.c"
                if not source.is_file():
                    # Missing sources must not become skips for an optional libc.
                    continue
                output = f"{name}.glibc-{version}{suffix}.out"
                if arch is None:
                    yield UnavailableLibc(
                        output, "Versioned glibc builds require Linux x86-64 or aarch64"
                    )
                    continue
                target, ld_name = GLIBC_TARGETS[arch]
                library = lib / "libc.so.6"
                loader = lib / ld_name
                if not library.is_file() or not loader.is_file():
                    yield UnavailableLibc(
                        output, f"glibc {version}{suffix} requires {library} and {loader}"
                    )
                    continue
                yield compile_c(
                    source,
                    (
                        *flags,
                        "-w",
                        "-target",
                        f"{target}.{version}",
                        f"-Wl,-rpath={lib}",
                        f"-Wl,--dynamic-linker={loader}",
                    ),
                    output=output,
                    libraries=THREADS,
                    inputs=(loader, library),
                )


def _musl_specs(
    flags: tuple[str, ...], arch: LibcArch | None
) -> Iterator[BuildSpec | UnavailableLibc]:
    for version in _libc_versions("musl"):
        lib = LIBCS_DIR / "musls" / version / "lib"
        for linkage, library in (("dynamic", lib / "libc.so"), ("static", lib / "libc.a")):
            for name in ("heap_musl",):
                source = PROGRAM_SOURCES / f"{name}.native.c"
                if not source.is_file():
                    continue
                output = f"{name}.musl-{version}-{linkage}.out"
                if arch is None:
                    yield UnavailableLibc(
                        output, "Versioned musl builds require Linux x86-64 or aarch64"
                    )
                    continue
                if linkage == "static" and tuple(map(int, version.split("."))) < (1, 2, 1):
                    yield UnavailableLibc(output, "Static musl tests require musl 1.2.1 or later")
                    continue
                loader = lib / MUSL_LOADERS[arch] if linkage == "dynamic" else None
                if not library.is_file() or (loader is not None and not loader.is_file()):
                    yield UnavailableLibc(
                        output, f"musl {version} ({linkage}) is not installed in {lib}"
                    )
                    continue
                yield compile_musl(
                    source,
                    flags,
                    output=output,
                    library=library,
                    loader=loader,
                )
