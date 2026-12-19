from __future__ import annotations

from pathlib import Path

import pytest

from ..buildsystem import UnsupportedBinary
from ..buildsystem import bins
from ..buildsystem import build_binary
from ..buildsystem import host_specs
from ..buildsystem import libc_skip_reason
from ..host import ensure_binary


def test_select_one_output_when_variants_share_a_source() -> None:
    (native,) = host_specs(only=bins.reference_binary.name)
    (pie,) = host_specs(only=bins.reference_bin_pie.name)

    assert native.source == pie.source
    assert native.path == bins.reference_binary.name
    assert pie.path == bins.reference_bin_pie.name
    assert "-fpie" in pie.steps[0].argv


def test_single_output_uses_custom_recipe_over_default() -> None:
    # crash_simple has a default C recipe, but must be built without the C runtime.
    (spec,) = host_specs(only=bins.crash_simple.name)

    assert spec.path == bins.crash_simple.name
    assert "-nostdlib" in spec.steps[0].argv


@pytest.mark.parametrize(
    "binary",
    [
        bins.reference_binary.with_name("missing.native.out"),
        bins.canary_i386.with_name("missing.i386.out"),
        bins.reference_binary.with_name("basic.out"),
        bins.heap_jemalloc_heap.with_name("heap_jemalloc_typo.native.out"),
        bins.qemu_basic("arm").with_name("missing.arm.out"),
        bins.glibc(bins.memory, "2.39"),
        bins.heap_musl("1.2.4", "unknown"),
    ],
    ids=lambda binary: binary.name,
)
def test_unknown_recipe_is_an_error(binary: Path) -> None:
    assert libc_skip_reason(binary) is None
    with pytest.raises(ValueError, match="No build recipe"):
        ensure_binary(binary)


def test_unsupported_musl_variant_is_skipped() -> None:
    binary = bins.heap_musl("1.1.24", "static")
    reason = libc_skip_reason(binary)
    assert reason
    with pytest.raises(UnsupportedBinary) as error:
        build_binary(binary)
    assert str(error.value) == reason
    with pytest.raises(pytest.skip.Exception):
        ensure_binary(binary)


def test_external_binary_must_exist(tmp_path: Path) -> None:
    binary = tmp_path / "external"
    with pytest.raises(FileNotFoundError):
        ensure_binary(binary)
    binary.touch()
    ensure_binary(binary)
