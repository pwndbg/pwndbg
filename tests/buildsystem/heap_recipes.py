from __future__ import annotations

import os
import platform
import re
import shlex
import subprocess
from functools import cache
from pathlib import Path
from typing import Literal

from . import HOST_ARCHES
from . import Binary
from . import _build_error
from .builder import BuildSpec
from .builder import Tool
from .builder import UnsupportedBinary
from .paths import LIBCS_DIR
from .paths import REPO_ROOT
from .recipes import CFLAGS
from .recipes import DEFAULT_CFLAGS
from .recipes import THREADS
from .recipes import X86_TARGETS
from .recipes import ZigTarget
from .recipes import compile_c

LibcArch = Literal["x86-64", "aarch64"]
GLIBC_TARGETS: dict[LibcArch, tuple[ZigTarget, str]] = {
    "x86-64": ("x86_64-linux-gnu", "ld-linux-x86-64.so.2"),
    "aarch64": ("aarch64-linux-gnu", "ld-linux-aarch64.so.1"),
}
MUSL_LOADERS: dict[LibcArch, str] = {
    "x86-64": "ld-musl-x86_64.so.1",
    "aarch64": "ld-musl-aarch64.so.1",
}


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


class _JemallocBinary(Binary):
    def _compile(self, source: Path) -> BuildSpec:
        # Keep pkg-config out of test collection and unrelated builds.
        options = _jemalloc_flags()
        if options is None:
            raise UnsupportedBinary(f"{self.path.name} requires a static jemalloc library")
        flags, libs = options
        return compile_c(source, (*self.flags, *flags), output=self.path.name, libraries=libs)


heap_bins = Binary(
    "heap_bins",
    "heap_bins.native.c",
    DEFAULT_CFLAGS,
)

heap_find_fake_fast = Binary(
    "heap_find_fake_fast",
    "heap_find_fake_fast.native.c",
    DEFAULT_CFLAGS,
    compiler=Tool.CC,
    libs=THREADS,
)

heap_glibc_2_43 = Binary(
    "heap_glibc2.43",
    "heap_glibc2.43.native.c",
    DEFAULT_CFLAGS,
)

heap_jemalloc_extent_info = _JemallocBinary(
    "heap_jemalloc_extent_info",
    "heap_jemalloc_extent_info.native.c",
    ("-g", "-O0", "-Wno-nonnull", "-Wno-unused-result"),
)

heap_jemalloc_heap = _JemallocBinary(
    "heap_jemalloc_heap",
    "heap_jemalloc_heap.native.c",
    ("-g", "-O0", "-Wno-nonnull", "-Wno-unused-result"),
)

heap_malloc_chunk = Binary(
    "heap_malloc_chunk",
    "heap_malloc_chunk.native.c",
    (*CFLAGS, "-g", "-O0", "-Wno-nonnull", "-Wno-unused-result"),
    libs=THREADS,
)

heap_malloc_chunk_dump = Binary(
    "heap_malloc_chunk_dump",
    "heap_malloc_chunk_dump.native.c",
    DEFAULT_CFLAGS,
)

heap_musl_dyn = Binary(
    "heap_musl_dyn",
    "heap_musl.native.c",
    ("-g3", "-O0"),
    compiler=Tool.MUSL_CC,
)

heap_musl_static = Binary(
    "heap_musl_static",
    "heap_musl.native.c",
    ("-g3", "-O0", "-static"),
    compiler=Tool.MUSL_CC,
)

heap_musl_static_stripped = Binary(
    "heap_musl_static_stripped",
    "heap_musl.native.c",
    ("-g3", "-O0", "-static"),
    compiler=Tool.MUSL_CC,
    strip_debug=True,
)

heap_tracker_symbols = Binary(
    "heap_tracker_symbols",
    "heap_tracker_symbols.native.c",
    DEFAULT_CFLAGS,
)

heap_vis = Binary(
    "heap_vis",
    "heap_vis.native.c",
    (*CFLAGS, "-g", "-O0", "-Wno-nonnull"),
    libs=THREADS,
)

initialized_heap = Binary(
    "initialized_heap",
    "initialized_heap.native.c",
    (*CFLAGS, "-target", X86_TARGETS["x86-64"]),
    arch="x86-64",
)

initialized_heap_big_i386 = Binary(
    "initialized_heap_big",
    "initialized_heap.native.c",
    (*CFLAGS, "-target", X86_TARGETS["i386"]),
    arch="i386",
)

# These programs can also be built against the libc versions in the test images.
_GLIBC_PROGRAMS = {
    "": (heap_malloc_chunk, heap_malloc_chunk_dump, heap_bins, heap_find_fake_fast),
    "-nodebug": (heap_malloc_chunk,),
}


@cache
def libc_versions(libc: str) -> tuple[str, ...]:
    path = REPO_ROOT / f"Dockerfile.{libc}-test-libs"
    versions = re.findall(r"^FROM base-builder AS build-([\d.]+)", path.read_text(), re.MULTILINE)
    if not versions:
        raise ValueError(f"no {libc} versions in {path}")
    return tuple(versions)


def _libc_arch() -> LibcArch | None:
    arch = HOST_ARCHES.get(platform.machine())
    if platform.system() == "Linux" and arch in ("x86-64", "aarch64"):
        return arch
    return None


def glibc(binary: Binary, version: str, suffix: str = "") -> Binary:
    """Select a glibc release and its matching loader for one heap program."""
    variant = f"glibc-{version}{suffix}"
    if version not in libc_versions("glibc") or binary not in _GLIBC_PROGRAMS.get(suffix, ()):
        _build_error(ValueError(f"No build recipe for {binary.name}.{variant}.out"))

    arch = _libc_arch()
    if arch is None:
        return Binary(
            binary.name,
            binary.source,
            variant=variant,
            unavailable_reason="Versioned glibc builds require Linux x86-64 or aarch64",
        )
    target, ld_name = GLIBC_TARGETS[arch]
    lib = LIBCS_DIR / f"glibcs{suffix}" / version
    library = lib / "libc.so.6"
    loader = lib / ld_name
    reason = None
    if not library.is_file() or not loader.is_file():
        reason = f"glibc {version}{suffix} requires {library} and {loader}"

    return Binary(
        binary.name,
        binary.source,
        (
            *DEFAULT_CFLAGS,
            "-target",
            f"{target}.{version}",
            f"-Wl,-rpath={lib}",
            f"-Wl,--dynamic-linker={loader}",
        ),
        libs=THREADS,
        variant=variant,
        inputs=(loader, library),
        unavailable_reason=reason,
    )


def heap_musl(version: str, linkage: str) -> Binary:
    """Link the heap fixture with the headers, startup objects and libc of one musl release."""
    variant = f"musl-{version}-{linkage}"
    if version not in libc_versions("musl") or linkage not in ("static", "dynamic"):
        _build_error(ValueError(f"No build recipe for heap_musl.{variant}.out"))

    arch = _libc_arch()
    if arch is None:
        return Binary(
            "heap_musl",
            "heap_musl.native.c",
            variant=variant,
            unavailable_reason="Versioned musl builds require Linux x86-64 or aarch64",
        )
    lib = LIBCS_DIR / "musls" / version / "lib"
    crt1 = lib / "crt1.o"
    crti = lib / "crti.o"
    crtn = lib / "crtn.o"
    library = lib / ("libc.a" if linkage == "static" else "libc.so")
    loader = lib / MUSL_LOADERS[arch] if linkage == "dynamic" else None
    reason = None
    if linkage == "static" and tuple(map(int, version.split("."))) < (1, 2, 1):
        reason = "Static musl tests require musl 1.2.1 or later"
    elif not library.is_file() or (loader is not None and not loader.is_file()):
        reason = f"musl {version} ({linkage}) is not installed in {lib}"

    if loader is None:
        extra = ("-static", "-Wl,-u,__libc_version")
    else:
        extra = (f"-Wl,--dynamic-linker={loader}", f"-Wl,-rpath={lib}")

    return Binary(
        "heap_musl",
        "heap_musl.native.c",
        (
            *CFLAGS,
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
        libs=(str(library), str(crtn)),
        variant=variant,
        inputs=(crt1, crti, crtn, library),
        unavailable_reason=reason,
    )
