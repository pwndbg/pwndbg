"""Build cache regressions that require inspecting the compiled artifact."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile

from testsnew.binaries.builder import OUT
from testsnew.binaries.builder import SRC
from testsnew.binaries.builder import Builder
from testsnew.binaries.builder import BuildSpec
from testsnew.binaries.builder import BuildStatus
from testsnew.binaries.builder import Step
from testsnew.binaries.builder import Tool


def test_moving_a_source_rebuilds_its_debug_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ZIG_LOCAL_CACHE_DIR", str(tmp_path / "zig-local"))
    monkeypatch.setenv("ZIG_GLOBAL_CACHE_DIR", str(tmp_path / "zig-global"))
    original = tmp_path / "old" / "program.c"
    relocated = tmp_path / "new" / "program.c"
    original.parent.mkdir()
    relocated.parent.mkdir()
    original.write_text("void _start(void) { for (;;) {} }\n")
    spec = BuildSpec(
        path="program",
        source=original,
        steps=(Step((Tool.ZIG_CC, "--target=aarch64-freestanding", "-g", SRC, "-o", OUT)),),
    )
    builder = Builder(tmp_path / "build", jobs=1)

    def compilation_directory() -> Path:
        with builder.output(spec).open("rb") as binary:
            dwarf = ELFFile(binary).get_dwarf_info()
            unit = next(dwarf.iter_CUs())
            value = unit.get_top_DIE().attributes["DW_AT_comp_dir"].value
            return Path(bytes(value).decode())

    first = builder.build_one(spec)
    assert first.status == BuildStatus.BUILT, first.log
    assert compilation_directory().resolve() == original.parent.resolve()
    assert builder.build_one(spec).status == BuildStatus.UP_TO_DATE

    original.rename(relocated)
    moved = dataclasses.replace(spec, source=relocated)
    rebuilt = builder.build_one(moved)
    assert rebuilt.status == BuildStatus.BUILT, rebuilt.log
    assert compilation_directory().resolve() == relocated.parent.resolve()
    assert builder.build_one(moved).status == BuildStatus.UP_TO_DATE
