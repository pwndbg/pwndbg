from __future__ import annotations

from collections.abc import Iterator

from .builder import BuildSpec
from .builder import Tool
from .paths import PROGRAM_SOURCES
from .recipes import THREADS
from .recipes import X86_TARGETS
from .recipes import compile_c
from .recipes import compile_go


def execution_specs(flags: tuple[str, ...]) -> Iterator[BuildSpec]:
    """Add a recipe here when an execution test needs custom flags or a different compiler.

    Reuse the default output name to override its recipe. Use distinct output
    names for additional variants, such as the PIE and non-PIE binaries below.
    """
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
    yield compile_c(
        PROGRAM_SOURCES / "exithandlers.native.c",
        (*flags, "-w"),
        compiler=Tool.CC,
        libraries=THREADS,
    )
    yield compile_c(
        PROGRAM_SOURCES / "static_ifunc.native.c",
        ("-static", "-no-pie", "-fno-pie", "-nostdlib"),
    )
    yield compile_c(
        PROGRAM_SOURCES / "reference-binary.native.c",
        ("-fpie",),
        output="reference_bin_pie.native.out",
    )
    yield compile_c(
        PROGRAM_SOURCES / "reference-binary.native.c",
        ("-fno-pie",),
        output="reference_bin_nopie.native.out",
    )
    yield compile_c(
        PROGRAM_SOURCES / "reference-binary.native.c",
        ("-fno-pie", "-target", X86_TARGETS["i386"]),
        output="reference_bin_nopie.i386.out",
    )
    yield compile_c(
        PROGRAM_SOURCES / "weird_symbols.native.cpp",
        (*flags, "-std=c++20"),
        compiler=Tool.ZIG_CXX,
    )
    yield compile_c(
        PROGRAM_SOURCES / "weird_symbols.native.cpp",
        (*flags, "-std=c++20"),
        compiler=Tool.ZIG_CXX,
        output="weird_symbols_nodebug.native.out",
        strip=True,
    )
    yield compile_c(
        PROGRAM_SOURCES / "segment_bases.i386.c",
        (*flags, "-target", X86_TARGETS["i386"]),
    )
    for arch, target in X86_TARGETS.items():
        yield compile_go(
            PROGRAM_SOURCES / "gosample.native.go",
            arch=arch,
        )
        yield compile_c(
            PROGRAM_SOURCES / f"tls.{arch}.c",
            (*flags, "-target", target),
        )
        yield compile_c(
            PROGRAM_SOURCES / "onegadget.native.c",
            (*flags, "-target", target),
            output=f"onegadget.{arch}.out",
        )
        pie = ("-fpie",) if arch == "x86-64" else ("-no-pie", "-fno-pie")
        yield compile_c(
            PROGRAM_SOURCES / "reference-binary-plt.native.c",
            ("-target", target, "-g", "-O0", "-Wl,-z,lazy", "-Wl,-z,norelro", *pie),
            output=f"reference_bin_plt_{'pie' if arch == 'x86-64' else 'no_pie'}_no_relro.{arch}.out",
        )
