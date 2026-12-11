"""Build the binary fixtures consumed by the debugger tests."""

from __future__ import annotations

from pathlib import Path

from .builder import Builder
from .builder import BuildStatus
from .host_recipes import host_specs
from .qemu_recipes import qemu_user_specs


def build_binaries(directory: Path, jobs: int | None = None) -> bool:
    """Build the group's fixtures and return whether all selected builds succeeded."""
    directory = directory.resolve()
    recipes = {"host": host_specs, "qemu_user": qemu_user_specs}[directory.name]
    results = Builder(directory, jobs=jobs).build(recipes(directory))
    failures = [result for result in results if result.status == BuildStatus.FAILED]
    for failure in failures:
        print(failure.log)
    if failures:
        print(f"[!] Failed to build {len(failures)} test binaries in {directory}")
    return not failures


def clean_binaries(directory: Path) -> None:
    print(f"[+] Cleaning generated test binaries in {directory}")
    for pattern in ("*.out", "*.o", "*.out.stamp", "*.out.failed"):
        for path in directory.glob(pattern):
            path.unlink()
