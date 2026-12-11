"""Inline assembly collection, compilation and cache checks without a debugger."""

from __future__ import annotations

import dataclasses
import textwrap
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile

from testsnew.binaries import Assembly
from testsnew.binaries import Binary
from testsnew.binaries import resolve
from testsnew.binaries.builder import OUT
from testsnew.binaries.builder import SRC
from testsnew.binaries.builder import Builder
from testsnew.binaries.builder import BuildStatus
from testsnew.binaries.builder import InlineSource
from testsnew.binaries.builder import Tool
from testsnew.binaries.libcs import default_for
from testsnew.harness import paths
from testsnew.harness.collect import collect
from testsnew.harness.model import CELL_ENV
from testsnew.harness.model import Cell
from testsnew.harness.model import Target
from testsnew.harness.profiles import load_profiles


def qemu_cell(target: str) -> Cell:
    return Cell("gdb", Target.parse(target), load_profiles()["process/qemu-user"])


def test_assembly_collection_selects_parameters_helpers_and_pinned_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cell = qemu_cell("riscv64-linux-musl")
    monkeypatch.setenv(CELL_ENV, cell.to_json())
    module = tmp_path / "test_inline_declarations.py"
    module.write_text(
        textwrap.dedent(
            """
            import pytest
            from testsnew.binaries import Assembly

            FIRST = Assembly("asm-first", ".global _start\\n_start: nop\\n")
            SECOND = Assembly("asm-second", ".global _start\\n_start: ret\\n")
            UNUSED = Assembly("asm-unused", "invalid source must never be built")
            PINNED = FIRST.on("aarch64-linux-musl")

            async def helper(ctrl):
                raise AssertionError("collecting a dependency must not run this helper")
                await ctrl.launch(PINNED)

            helper.__module__ = "testsnew.tests.assembly_collection_fixture"

            @pytest.mark.parametrize("program", [FIRST, SECOND], ids=["first", "second"])
            async def test_parameter(ctrl, program):
                await ctrl.launch(program)

            async def test_helper(ctrl):
                await helper(ctrl)

            async def test_pinned_call(ctrl):
                await ctrl.launch(SECOND.on("sparc64-linux-musl"))

            @pytest.mark.skip(reason="not selected")
            async def test_skipped(ctrl):
                await ctrl.launch(UNUSED)
            """
        )
    )
    cases = collect(cell, module)
    assert [{spec.path for spec in case.builds} for case in cases] == [
        {"binaries/riscv64-freestanding/asm-first"},
        {"binaries/riscv64-freestanding/asm-second"},
        {"binaries/aarch64-freestanding/asm-first"},
        {"binaries/sparc64-freestanding/asm-second"},
        set(),
    ]
    assert all(isinstance(spec.source, InlineSource) for case in cases for spec in case.builds)
    assert cases[-1].skip_reason == "not selected"
    assert not list(tmp_path.rglob("input.S")), "collection must not materialize assembly"


@pytest.mark.parametrize("arch", ["aarch64", "mips", "powerpc64le", "sparc64"])
def test_assembly_preserves_freestanding_compilation_flags(arch: str) -> None:
    cell = qemu_cell(f"{arch}-linux-musl")
    resolved = resolve(Assembly("instructions", "source text"), cell)
    spec = resolved.spec()
    assert resolved.target == cell.target
    assert resolved.libc is None
    assert resolved.unavailable_reason() is None
    assert spec.inputs == ()
    assert spec.source == InlineSource("input.S", "source text")
    assert spec.steps[0].argv == (
        Tool.ZIG_CC,
        *(("-flto",) if arch == "sparc64" else ()),
        f"--target={arch}-freestanding",
        SRC,
        "-o",
        OUT,
    )


def test_inline_assembly_rebuilds_when_its_text_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ZIG_LOCAL_CACHE_DIR", str(tmp_path / "zig-local"))
    monkeypatch.setenv("ZIG_GLOBAL_CACHE_DIR", str(tmp_path / "zig-global"))
    cell = qemu_cell("aarch64-linux-musl")
    program = Assembly("cache-test", ".text\n.global _start\n_start:\n nop\n")
    spec = resolve(program, cell).spec()
    builder = Builder(tmp_path / "build", jobs=1)

    def text_bytes() -> bytes:
        with builder.output(spec).open("rb") as binary:
            section = ELFFile(binary).get_section_by_name(".text")
            assert section is not None
            return bytes(section.data())

    first = builder.build_one(spec)
    assert first.status == BuildStatus.BUILT, first.log
    assert text_bytes() == bytes.fromhex("1f2003d5")
    assert builder.build_one(spec).status == BuildStatus.UP_TO_DATE

    changed = resolve(dataclasses.replace(program, source=program.source + " nop\n"), cell).spec()
    assert changed.path == spec.path
    assert builder.cache_key(changed) != builder.cache_key(spec)
    rebuilt = builder.build_one(changed)
    assert rebuilt.status == BuildStatus.BUILT, rebuilt.log
    assert text_bytes() == bytes.fromhex("1f2003d5") * 2
    assert not list((tmp_path / "build").rglob("input.S")), "temporary sources must be cleaned"


@pytest.mark.parametrize(
    "triple", ["arm-linux-musleabihf", "mips-linux-musleabi", "mips64el-linux-muslabi64"]
)
def test_musl_abi_variants_select_musl(triple: str) -> None:
    libc = default_for(Target.parse(triple))
    assert libc.id == "zig-musl"
    assert libc.kind == "musl"


def test_qemu_c_source_paths_and_architecture_flags() -> None:
    binary = Binary("basic", "basic.c", ("-g",), static=False, arch_flags={"s390x": ("-mcpu=z13",)})
    cell = qemu_cell("s390x-linux-musl")
    spec = resolve(binary, cell).spec()
    assert spec.source == paths.PROGRAM_SOURCES / "basic.c"
    argv = spec.steps[0].argv
    assert "-g" in argv
    assert "-mcpu=z13" in argv
    assert "-static" not in argv
    assert "s390x-linux-musl" in argv
    other = resolve(binary, qemu_cell("riscv64-linux-musl")).spec()
    assert "-mcpu=z13" not in other.steps[0].argv
