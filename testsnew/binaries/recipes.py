"""
The test binaries: the source (in testsnew/fixtures/programs) and its flags.
The target and libc come from the test, or from the cell it runs in.
"""

from __future__ import annotations

from . import Binary

# LLDB does not support PLT symbolication with -fcf-protection
CFLAGS = (
    "-Wall",
    "-DDEBUG=1",
    "-ggdb",
    "-O0",
    "-gdwarf-4",
    "-fcf-protection=none",
    "-fno-sanitize=all",
    "-w",
)

reference_binary = Binary(
    "reference-binary",
    "reference-binary.native.c",
    CFLAGS,
)

kernel_list = Binary(
    "kernel_list",
    "kernel_list.native.c",
    CFLAGS,
)

kernel_compound_head = Binary(
    "kernel_compound_head",
    "kernel_compound_head.native.c",
    CFLAGS,
)

div_zero = Binary(
    "div_zero",
    "div_zero.native.c",
    ("-g", "-ggdb", "-O0", "-gdwarf-4", "-fsanitize-trap=undefined", "-Wno-division-by-zero"),
    oses=frozenset({"linux"}),
)

memory = Binary(
    "memory",
    "memory.native.c",
    CFLAGS,
)

search_memory = Binary(
    "search_memory",
    "search_memory.native.c",
    CFLAGS,
)

telescope_binary = Binary(
    "telescope_binary",
    "telescope_binary.native.c",
    CFLAGS,
)

multiple_threads = Binary(
    "multiple_threads",
    "multiple_threads.native.c",
    ("-g", "-O0"),
    libs=("-pthread", "-lpthread"),
)

crash_simple = Binary(
    "crash_simple",
    "crash_simple.native.c",
    ("-O0", "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-sanitize=all"),
    # Mach-O prefixes C symbols with `_` (so `_start` is `__start`), and its
    # linker looks for `_main` unless told otherwise.
    os_flags={"macos": ("-Wl,-e,__start",)},
)

heap_malloc_chunk = Binary(
    "heap_malloc_chunk",
    "heap_malloc_chunk.native.c",
    (*CFLAGS, "-g", "-O0", "-Wno-nonnull", "-Wno-unused-result"),
    # -pthread -lpthread because of https://sourceware.org/bugzilla/show_bug.cgi?id=24548
    libs=("-pthread", "-lpthread"),
    oses=frozenset({"linux"}),
)
