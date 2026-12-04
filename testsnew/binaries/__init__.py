"""
What the process tests debug: binaries declared once (source and flags), and
built for the target of the cell the tests run in, or for an explicit one.

    from testsnew.binaries import bins

    await launch_to(ctrl, bins.reference_binary, "break_here")       # the cell's target
    await ctrl.launch(bins.reference_binary.on("x86-linux-gnu"))     # an explicit target
    await ctrl.launch(bins.heap_malloc_chunk.on(libc=libc))          # a libc of the catalog
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from pathlib import Path

from ..harness import paths
from ..harness.model import Cell
from ..harness.model import Target
from . import libcs
from .builder import OUT
from .builder import SRC
from .builder import BuildSpec
from .builder import Step
from .builder import Tool
from .libcs import Libc


@dataclasses.dataclass(frozen=True)
class Binary:
    """
    A test binary: one source and its flags, buildable for many targets.
    """

    name: str
    source: str
    "A file in tests/binaries/host."
    flags: tuple[str, ...] = ()
    libs: tuple[str, ...] = ()
    "Flags after the source (libraries)."
    cxx: bool = False
    os_flags: Mapping[str, tuple[str, ...]] = dataclasses.field(default_factory=dict)
    "Extra flags for targets of an OS."
    oses: frozenset[str] = frozenset()
    "The OSes the binary builds for, all if empty."
    strip_debug: bool = False

    def on(self, target: Target | str | None = None, *, libc: Libc | None = None) -> Executable:
        if isinstance(target, str):
            target = Target.parse(target)
        return Executable(self, target, libc)


@dataclasses.dataclass(frozen=True)
class Executable:
    """
    A binary for a target and a libc; None means the ones of the cell.
    """

    binary: Binary
    target: Target | None = None
    libc: Libc | None = None

    def resolve(self, cell: Cell) -> Resolved:
        target = self.target or cell.target
        libc = self.libc or libcs.default_for(target)
        return Resolved(self.binary, target, libc)


@dataclasses.dataclass(frozen=True)
class Resolved:
    binary: Binary
    target: Target
    libc: Libc

    @property
    def path(self) -> Path:
        return paths.BUILD_DIR / self.spec().path

    def unavailable_reason(self) -> str | None:
        if self.binary.oses and self.target.os not in self.binary.oses:
            return f"{self.binary.name} only builds for {'/'.join(sorted(self.binary.oses))}, not {self.target}"
        return self.libc.unavailable_reason(self.target)

    def spec(self) -> BuildSpec:
        b, target, libc = self.binary, self.target, self.libc
        argv = (
            Tool.ZIG_CXX if b.cxx else Tool.ZIG_CC,
            "-target",
            libc.zig_target(target),
            *b.flags,
            *b.os_flags.get(target.os, ()),
            *libc.link_flags(),
            "-o",
            OUT,
            SRC,
            *b.libs,
        )
        steps = [Step(argv)]
        if b.strip_debug:
            strip = ("-S",) if target.os == "macos" else ("--strip-debug",)
            steps.append(Step((Tool.STRIP, *strip, OUT)))
        return BuildSpec(
            path=f"binaries/{target.triple}/{libc.build_dir_name}/{b.name}",
            source=paths.HOST_SOURCES / b.source,
            steps=tuple(steps),
            inputs=libc.inputs(),
        )


def resolve(debuggee: Binary | Executable | Resolved, cell: Cell) -> Resolved:
    if isinstance(debuggee, Resolved):
        return debuggee
    if isinstance(debuggee, Binary):
        debuggee = debuggee.on()
    return debuggee.resolve(cell)


from . import recipes as bins  # noqa: E402

__all__ = ["Binary", "Executable", "Libc", "Resolved", "bins", "resolve"]
