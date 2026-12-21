from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from ..buildsystem import Binary
from ..buildsystem import UnsupportedBinary
from ..buildsystem import binary_path
from ..buildsystem import bins
from ..buildsystem import libc_skip_reason
from ..buildsystem.builder import Tool
from ..buildsystem.heap_recipes import libc_versions
from ..buildsystem.paths import PROGRAM_SOURCES
from ..buildsystem.qemu_recipes import QEMU_TARGETS
from ..buildsystem.recipes import HostArch


def test_binary_declaration_is_lazy(tmp_path: Path) -> None:
    source = tmp_path / "example.c"
    binary = Binary("example", source, ("-g", "-O0"), libs=("-pthread",))

    assert binary.filename == "example.native.out"
    with pytest.raises(FileNotFoundError):
        binary.build()

    source.write_text("int main(void) { return 0; }")
    spec = binary.spec()
    assert spec.source == source
    assert spec.path == binary.filename
    assert spec.steps[0].argv[:3] == (Tool.ZIG_CC, "-g", "-O0")
    assert spec.steps[0].argv[-1] == "-pthread"


def test_named_recipe_uses_its_own_source_and_flags() -> None:
    binary = bins.multiple_threads
    assert binary.name == "multiple_threads"
    assert binary.spec().source == PROGRAM_SOURCES / "multiple_threads.native.c"
    assert binary.flags == ("-g", "-O0")
    assert binary.libs == ("-pthread", "-lpthread")


def test_catalog_has_unique_outputs_and_existing_sources() -> None:
    programs = [value for value in vars(bins).values() if isinstance(value, Binary)]
    programs.extend(bins.qemu_basic(arch) for arch in QEMU_TARGETS)
    for version in libc_versions("musl"):
        programs.extend(
            bins.musl(bins.heap_musl, version, linkage) for linkage in ("static", "dynamic")
        )
    for version in libc_versions("glibc"):
        programs.extend(
            bins.glibc(bins.heap_malloc_chunk, version, suffix) for suffix in ("", "-nodebug")
        )

    outputs = set()
    for binary in programs:
        assert (PROGRAM_SOURCES / binary.source).is_file()
        assert binary.filename not in outputs
        outputs.add(binary.filename)


def test_qemu_binary_has_a_target_specific_filename() -> None:
    binary = bins.qemu_reference_riscv64
    assert binary.filename == "reference-binary.riscv64.out"
    assert bins.reference_binary.filename == "reference-binary.native.out"
    assert "--target=riscv64-linux-musl" in binary.spec().steps[0].argv
    assert "--target=arm-linux-musleabihf" in bins.qemu_basic("arm").spec().steps[0].argv


def test_select_one_output_when_variants_share_a_source() -> None:
    native = bins.reference_binary.spec()
    pie = bins.reference_bin_pie.spec()

    assert native.source == pie.source
    assert native.path == bins.reference_binary.filename
    assert pie.path == bins.reference_bin_pie.filename
    assert "-fpie" in pie.steps[0].argv


def test_program_variants_keep_their_own_steps() -> None:
    regular = bins.weird_symbols.spec()
    stripped = bins.weird_symbols_nodebug.spec()

    assert regular.source == stripped.source
    assert regular.steps == stripped.steps[:-1]
    assert stripped.steps[-1].argv[0] == Tool.STRIP


@pytest.mark.parametrize("filename", ["example.txt", "example.c.bak", "example"])
@pytest.mark.parametrize(
    "binary", [bins.reference_binary, bins.heap_jemalloc_heap], ids=lambda b: b.name
)
def test_unsupported_source_extension(tmp_path: Path, binary: Binary, filename: str) -> None:
    source = tmp_path / filename
    source.touch()
    with pytest.raises(ValueError, match="Unsupported source extension") as error:
        replace(binary, source=source).spec()
    assert filename in str(error.value)


@pytest.mark.parametrize("arch", ["native", "i386", "arm"])
def test_missing_source_is_an_error_even_for_foreign_architectures(arch: HostArch) -> None:
    binary = Binary("missing", "missing.c", arch=arch)
    assert libc_skip_reason(binary) is None
    with pytest.raises(FileNotFoundError):
        binary.build()


def test_libc_variants_preserve_the_program() -> None:
    program = Binary("example", "reference-binary.native.c", ("-DTEST",), libs=("-lm",))
    for binary in (
        bins.musl(program, "1.2.5", "dynamic"),
        bins.musl(program, "1.2.5", "static"),
        bins.glibc(program, "2.39"),
        bins.glibc(program, "2.39", "-nodebug"),
    ):
        assert binary.name == program.name
        assert binary.source == program.source
        assert "-DTEST" in binary.flags
        assert "-lm" in binary.libs
        assert binary.filename != program.filename


def test_unknown_libc_variants_are_errors() -> None:
    with pytest.raises(ValueError, match="No build recipe"):
        bins.glibc(bins.memory, "2.39", "-unknown")
    with pytest.raises(ValueError, match="No build recipe"):
        bins.musl(bins.heap_musl, "1.2.4", "unknown")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="No build recipe"):
        bins.musl(bins.heap_musl, "9.99", "dynamic")
    with pytest.raises(ValueError, match="No build recipe"):
        bins.glibc(bins.heap_malloc_chunk, "9.99")


def test_unsupported_musl_variant_is_skipped() -> None:
    binary = bins.musl(bins.heap_musl, "1.1.24", "static")
    reason = libc_skip_reason(binary)
    assert reason
    with pytest.raises(UnsupportedBinary) as error:
        binary.spec()
    assert str(error.value) == reason
    with pytest.raises(pytest.skip.Exception):
        binary_path(binary)


def test_external_binary_must_exist(tmp_path: Path) -> None:
    binary = tmp_path / "external"
    with pytest.raises(FileNotFoundError):
        binary_path(binary)
    binary.touch()
    assert binary_path(binary) == binary
