"""Shared C and C++ fixture recipe construction."""

from __future__ import annotations

from pathlib import Path

from .builder import OUT
from .builder import SRC
from .builder import Arg
from .builder import BuildSpec
from .builder import Step
from .builder import Tool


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
