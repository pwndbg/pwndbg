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
import shutil
from collections.abc import Callable
from collections.abc import Mapping
from pathlib import Path

from ..harness import paths
from ..harness.model import Cell
from ..harness.model import Target
from ..harness.model import host_target
from . import libcs
from .builder import OUT
from .builder import OUT_OBJ
from .builder import SRC
from .builder import Arg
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
    compiler: Tool | None = None
    "Override the C/C++ compiler; Zig is the default."
    arches: frozenset[str] = frozenset()
    static: bool | None = None
    "Force static/dynamic linkage, or use the libc's default."
    ldflags: tuple[str, ...] = ()
    requirements: tuple[Callable[[Target], str | None], ...] = ()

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
        if self.binary.arches and self.target.arch not in self.binary.arches:
            return f"{self.binary.name} needs {'/'.join(sorted(self.binary.arches))}, not {self.target}"
        for requirement in self.binary.requirements:
            if reason := requirement(self.target):
                return reason
        if self.binary.strip_debug and self.target.arch != host_target().arch:
            if shutil.which(Tool.LLVM_STRIP.value) is None:
                return "llvm-strip is required to strip debug info for a foreign architecture"
        suffix = Path(self.binary.source).suffix
        if suffix == ".asm":
            if self.target.os != "linux" or self.target.arch != "x86_64":
                return "the NASM fixtures require x86_64-linux"
            required_tools = (
                (Tool.NASM, Tool.LD)
                if host_target().arch == "x86_64" and host_target().os == "linux"
                else (Tool.NASM, Tool.X86_LD)
            )
        elif suffix == ".go":
            required_tools = (Tool.GO,)
        else:
            compiler = self._compiler()
            required_tools = () if compiler in (Tool.ZIG_CC, Tool.ZIG_CXX) else (compiler,)
            native = host_target()
            if required_tools and (self.target.arch, self.target.os) != (native.arch, native.os):
                return f"{compiler.value} builds native fixtures for {host_target()}, not {self.target}"
        for tool in required_tools:
            if shutil.which(tool.value) is None:
                return f"{tool.value} is required to build {self.binary.name}"
        if suffix in (".asm", ".go"):
            return None
        return self.libc.unavailable_reason(self.target)

    def _compiler(self) -> Tool:
        if self.binary.compiler is not None:
            return self.binary.compiler
        if self.libc.kind == "musl" and self.libc.root is not None:
            return Tool.CC
        if self.libc.kind == "musl" and self.libc.id.startswith("system-musl"):
            return Tool.MUSL_CC
        return Tool.ZIG_CXX if self.binary.cxx else Tool.ZIG_CC

    def spec(self) -> BuildSpec:
        b, target, libc = self.binary, self.target, self.libc
        suffix = Path(b.source).suffix
        if suffix == ".asm":
            link: tuple[Arg, ...]
            if host_target().arch == "x86_64" and host_target().os == "linux":
                link = (
                    Tool.LD,
                    "-m",
                    "elf_x86_64",
                    "-Ttext",
                    "0x400080",
                    "--section-start",
                    ".note.gnu.property=0x8000000",
                    *b.ldflags,
                )
            else:
                # Preserve GNU ld's layout (including padding after .text),
                # which the instruction snapshots intentionally verify.
                link = (
                    Tool.X86_LD,
                    "-m",
                    "elf_x86_64",
                    "-Ttext",
                    "0x400080",
                    "--section-start",
                    ".note.gnu.property=0x8000000",
                    *b.ldflags,
                )
            steps = [
                Step((Tool.NASM, "-f", "elf64", *b.flags, "-o", OUT_OBJ, SRC)),
                Step((*link, "-o", OUT, OUT_OBJ)),
            ]
        elif suffix == ".go":
            arch = {"x86": "386", "x86_64": "amd64", "aarch64": "arm64"}.get(
                target.arch, target.arch
            )
            go_os = "darwin" if target.os == "macos" else target.os
            steps = [
                Step(
                    (Tool.GO, "build", "-gcflags", "-N -l", *b.flags, "-o", OUT, SRC),
                    env=(("GOARCH", arch), ("GOOS", go_os), ("CGO_ENABLED", "0")),
                )
            ]
        else:
            compiler = self._compiler()
            target_flags = (
                ("-target", libc.zig_target(target))
                if compiler in (Tool.ZIG_CC, Tool.ZIG_CXX)
                else ()
            )
            argv = (
                compiler,
                *target_flags,
                *b.flags,
                *b.os_flags.get(target.os, ()),
                *libc.link_flags(static=b.static),
                *b.ldflags,
                "-o",
                OUT,
                SRC,
                *b.libs,
                *libc.link_tail_flags(static=b.static),
            )
            steps = [Step(argv)]
        if b.strip_debug:
            if target.os == "macos":
                steps.append(Step((Tool.STRIP, "-S", OUT)))
            else:
                strip_tool = Tool.STRIP if target.arch == host_target().arch else Tool.LLVM_STRIP
                steps.append(Step((strip_tool, "--strip-debug", OUT)))
        return BuildSpec(
            path=f"binaries/{target.triple}/{libc.build_dir_name}/{b.name}",
            source=paths.HOST_SOURCES / b.source,
            steps=tuple(steps),
            inputs=() if suffix in (".asm", ".go") else libc.inputs(),
        )


def resolve(debuggee: Binary | Executable | Resolved, cell: Cell) -> Resolved:
    if isinstance(debuggee, Resolved):
        return debuggee
    if isinstance(debuggee, Binary):
        debuggee = debuggee.on()
    return debuggee.resolve(cell)


from . import bins  # noqa: E402

__all__ = ["Binary", "Executable", "Libc", "Resolved", "bins", "resolve"]
