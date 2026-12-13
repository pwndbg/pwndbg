from __future__ import annotations

from collections.abc import Iterator

from .builder import BuildSpec
from .paths import PROGRAM_SOURCES
from .recipes import THREADS
from .recipes import X86_TARGETS
from .recipes import compile_c


def memory_specs(flags: tuple[str, ...]) -> Iterator[BuildSpec]:
    yield compile_c(
        PROGRAM_SOURCES / "issue_1565.native.c",
        ("-g", "-O0"),
        libraries=THREADS,
    )
    yield compile_c(
        PROGRAM_SOURCES / "linked-lists.native.c",
        ("-fpie", "-g"),
        output="linked_lists.native.out",
    )
    for arch, target in X86_TARGETS.items():
        yield compile_c(
            PROGRAM_SOURCES / f"canary.{arch}.c",
            (*flags, "-target", target),
        )
