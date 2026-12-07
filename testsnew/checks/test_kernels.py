"""Kernel catalog selection and debugger-independent collection checks."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from testsnew.binaries import kernel as kernels
from testsnew.harness import paths
from testsnew.harness.collect import collect
from testsnew.harness.model import CELL_ENV
from testsnew.harness.model import Cell
from testsnew.harness.model import Target
from testsnew.harness.profiles import load_profiles


@pytest.fixture
def catalog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setattr(kernels, "TESTSNEW", tmp_path)
    monkeypatch.setattr(kernels, "KERNEL_IMAGES", tmp_path)
    kernels.select.cache_clear()
    yield tmp_path / "kernels.toml"
    kernels.select.cache_clear()


@pytest.mark.parametrize("debugger", ("gdb", "lldb"))
@pytest.mark.parametrize("arch", ("aarch64", "x86_64"))
def test_plain_marker_collects_matching_images_and_cpu_variants(
    catalog: Path, monkeypatch: pytest.MonkeyPatch, debugger: str, arch: str
) -> None:
    catalog.write_text(
        """
[[images]]
bundle = "linux-6.6.18"
release = "6.6.18"
arches = ["aarch64", "x86_64"]

[[images]]
bundle = "vendor-kernel"
release = "5.10.209-custom"
arches = ["x86_64"]

[variants.x86_64]
la57 = true
"""
    )
    target = Target(arch, "linux")
    images = kernels.select(target)
    expected_ids = ["6.6.18"]
    if arch == "x86_64":
        expected_ids += ["vendor-kernel", "6.6.18-la57", "vendor-kernel-la57"]
        assert images[1].release == "5.10.209-custom"
        assert images[1].symbols.name == "vmlinux-vendor-kernel-x86_64"
        assert images[1].image == images[3].image
        assert [image.la57 for image in images] == [False, False, True, True]
    for image in images:
        # Collection only needs the artifacts to exist; it must not boot a guest.
        for path in (image.image, image.symbols, image.rootfs):
            path.touch()

    cell = Cell(debugger, target, load_profiles()["kernel/qemu"])
    monkeypatch.setenv(CELL_ENV, cell.to_json())
    cases = [
        case
        for case in collect(cell, paths.TESTS_DIR / "test_kernel.py")
        if "::test_kversion[" in case.nodeid
    ]
    assert [case.nodeid.rsplit("::", 1)[1] for case in cases] == [
        f"test_kversion[{case_id}]" for case_id in expected_ids
    ]
    assert all(case.skip_reason is None and not case.builds for case in cases)


@pytest.mark.parametrize(
    "source,error",
    (
        ("images = []", "at least one"),
        (
            '[[images]]\nbundle = "linux-test"\nrelease = "1.0"\narches = ["aarch64"]',
            "no images for Linux x86_64",
        ),
        (
            '[[images]]\nbundle = "linux-test"\nrelease = "1.0"\narches = ["x86_46"]',
            "supported arches",
        ),
        (
            (
                '[[images]]\nbundle = "linux-test"\nrelease = "1.0"\narches = ["x86_64"]\n'
                '[[images]]\nbundle = "test"\nrelease = "2.0"\narches = ["x86_64"]'
            ),
            "duplicate Linux x86_64 image IDs",
        ),
        (
            (
                '[[images]]\nbundle = "linux-test"\nrelease = "1.0"\narches = ["x86_64"]\n'
                '[variants.x86_64]\nla57 = "false"'
            ),
            "la57 must be a boolean",
        ),
    ),
)
def test_invalid_catalog_does_not_silently_drop_or_duplicate_cases(
    catalog: Path, source: str, error: str
) -> None:
    catalog.write_text(source)
    with pytest.raises(ValueError, match=error):
        kernels.select(Target("x86_64", "linux"))
