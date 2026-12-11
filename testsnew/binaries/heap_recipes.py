"""Allocator fixtures, independent of the legacy test runner."""

from __future__ import annotations

import functools
import shlex
import shutil
import subprocess
from pathlib import Path

from ..harness.model import Target
from ..harness.model import host_target
from . import Binary
from .builder import Tool
from .recipes import CFLAGS

_LINUX = frozenset({"linux"})
_THREADS = ("-pthread", "-lpthread")

heap_malloc_chunk_dump = Binary(
    "heap_malloc_chunk_dump",
    "heap_malloc_chunk_dump.native.c",
    CFLAGS,
    libs=_THREADS,
    oses=_LINUX,
)

heap_bins = Binary(
    "heap_bins",
    "heap_bins.native.c",
    CFLAGS,
    libs=_THREADS,
    oses=_LINUX,
)

heap_find_fake_fast = Binary(
    "heap_find_fake_fast",
    "heap_find_fake_fast.native.c",
    CFLAGS,
    libs=_THREADS,
    oses=_LINUX,
    arches=frozenset({"x86_64"}),
)

heap_glibc_2_43 = Binary(
    "heap_glibc_2_43",
    "heap_glibc2.43.native.c",
    CFLAGS,
    libs=_THREADS,
    oses=_LINUX,
)

heap_vis = Binary(
    "heap_vis",
    "heap_vis.native.c",
    (*CFLAGS, "-Wno-nonnull"),
    libs=_THREADS,
    oses=_LINUX,
)

initialized_heap = Binary(
    "initialized_heap",
    "initialized_heap.native.c",
    CFLAGS,
    oses=_LINUX,
)

heap_tracker_symbols = Binary(
    "heap_tracker_symbols",
    "heap_tracker_symbols.native.c",
    CFLAGS,
    oses=_LINUX,
)

heap_bugs = Binary(
    "heap_bugs",
    "heap_bugs.x86-64.c",
    (*CFLAGS, "-Wno-int-to-pointer-cast", "-Wno-int-conversion", "-Wno-unused-variable"),
    oses=_LINUX,
    arches=frozenset({"x86_64"}),
)

heap_musl = Binary(
    "heap_musl",
    "heap_musl.native.c",
    ("-g3", "-O0"),
    oses=_LINUX,
)

heap_musl_dyn = Binary(
    "heap_musl_dyn",
    "heap_musl.native.c",
    ("-g3", "-O0"),
    compiler=Tool.MUSL_CC,
    static=False,
    oses=_LINUX,
)

heap_musl_static = Binary(
    "heap_musl_static",
    "heap_musl.native.c",
    ("-g3", "-O0"),
    compiler=Tool.MUSL_CC,
    static=True,
    oses=_LINUX,
)

heap_musl_static_stripped = Binary(
    "heap_musl_static_stripped",
    "heap_musl.native.c",
    ("-g3", "-O0"),
    compiler=Tool.MUSL_CC,
    static=True,
    strip_debug=True,
    oses=_LINUX,
)


@functools.cache
def _jemalloc_option(option: str) -> tuple[str, ...]:
    if shutil.which("pkg-config") is None:
        return ()
    result = subprocess.run(["pkg-config", option, "jemalloc"], text=True, capture_output=True)
    return tuple(shlex.split(result.stdout)) if result.returncode == 0 else ()


def _jemalloc_available(target: Target) -> str | None:
    if target.arch != host_target().arch or target.os != host_target().os:
        return "the installed jemalloc library is only available for the host target"
    directories = _jemalloc_option("--variable=libdir")
    if not directories or not (Path(directories[0]) / "libjemalloc.a").exists():
        return "static jemalloc development library not found through pkg-config"
    return None


_JEMALLOC_LIBS = (
    "-Wl,-Bstatic",
    *(_jemalloc_option("--libs") or ("-ljemalloc",)),
    "-Wl,-Bdynamic",
    "-lpthread",
    "-lm",
    "-lstdc++",
    "-pthread",
    "-ldl",
)
heap_jemalloc_extent_info = Binary(
    "heap_jemalloc_extent_info",
    "heap_jemalloc_extent_info.native.c",
    (*CFLAGS, *_jemalloc_option("--cflags")),
    libs=_JEMALLOC_LIBS,
    oses=_LINUX,
    arches=frozenset({"x86_64"}),
    requirements=(_jemalloc_available,),
)

heap_jemalloc_heap = Binary(
    "heap_jemalloc_heap",
    "heap_jemalloc_heap.native.c",
    (*CFLAGS, *_jemalloc_option("--cflags")),
    libs=_JEMALLOC_LIBS,
    oses=_LINUX,
    arches=frozenset({"x86_64"}),
    requirements=(_jemalloc_available,),
)
