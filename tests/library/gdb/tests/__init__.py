from __future__ import annotations

from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile
from elftools.elf.segments import InterpSegment

from ... import get_binary as get_binary


def require_loader(binary: Path) -> Path:
    """The host may run static i386 probes without having the i386 ELF loader."""
    if not binary.is_file():
        pytest.skip(f"{binary.name} does not exist. Platform not supported.")
    with binary.open("rb") as stream:
        (interpreter,) = ELFFile(stream).iter_segments(type="PT_INTERP")
        assert isinstance(interpreter, InterpSegment)
        loader = Path(interpreter.get_interp_name())
    if not loader.is_file():
        pytest.skip(f"{binary.name} requires {loader}")
    return loader
