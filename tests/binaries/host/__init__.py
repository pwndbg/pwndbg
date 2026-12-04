"""
The binaries the `dbg` and `gdb` tests debug.

The sources are in this directory and the targets are declared in `targets.py`.
The binaries are built into `build/<os>-<arch>/`, by the test runner before it
starts the tests, or by hand with `python -m tests.binaries.host`.
"""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from .. import builder
from .targets import SOURCES_DIR as SOURCES_DIR
from .targets import TARGETS as TARGETS

BUILD_DIR = SOURCES_DIR / "build" / builder.HOST.tag


def path_of(name: str) -> Path:
    """
    The path of the binary named `name` (e.g. `reference-binary.native.out`).
    """
    if name not in TARGETS:
        raise ValueError(
            f"unknown test binary {name!r}: add its source to {SOURCES_DIR}, "
            "and a target to tests/binaries/host/targets.py if the default one doesn't fit"
        )
    return BUILD_DIR / name


def target_of(path: str | os.PathLike[str]) -> builder.Target | None:
    """
    The target that builds `path`, or `None` if it isn't one of these binaries.
    """
    p = Path(path)
    if p.parent != BUILD_DIR:
        return None
    return TARGETS.get(p.name)


def unavailable_reason(path: str | os.PathLike[str]) -> str | None:
    """
    Why the binary at `path` can't be built on this host, or `None` if it can.
    """
    t = target_of(path)
    return None if t is None else t.unavailable_reason()


def binary_problem(path: str | os.PathLike[str]) -> tuple[Literal["skip", "fail"], str] | None:
    """
    What a test that launches `path` should do instead, if the binary isn't there.
    """
    t = target_of(path)
    if t is None:
        return None
    reason = t.unavailable_reason()
    if reason is not None:
        return "skip", f"{t.name}: {reason}"
    if os.path.exists(path):
        return None
    try:
        log = new_builder().failure_path(t).read_text()
    except OSError:
        return "fail", (
            f"{t.name} wasn't built before the test started. The test runner builds the "
            "binaries a test module refers to at module level or in the test parameters; "
            "if the test gets the path some other way, move the get_binary() call to module level."
        )
    return "fail", f"{t.name} failed to build:\n{log}"


def new_builder(jobs: int | None = None, log: Callable[[str], None] = print) -> builder.Builder:
    return builder.Builder(SOURCES_DIR, BUILD_DIR, jobs=jobs, log=log)


def clean() -> None:
    """
    Removes the built binaries (also the ones the old Makefile built next to the sources).
    """
    shutil.rmtree(SOURCES_DIR / "build", ignore_errors=True)
    for path in SOURCES_DIR.iterdir():
        if path.suffix in (".out", ".o"):
            path.unlink()
        elif path.suffix == ".dSYM":
            shutil.rmtree(path, ignore_errors=True)


def report(results: list[builder.BuildResult]) -> bool:
    """
    Prints a summary of the builds, and the logs of the failed ones. Returns whether any failed.
    """
    counts = dict.fromkeys(builder.BuildStatus, 0)
    for result in results:
        counts[result.status] += 1
    print(
        f"[*] Test binaries in {BUILD_DIR}: "
        + ", ".join(f"{count} {status.value}" for status, count in counts.items())
    )
    failed = [result for result in results if result.status == builder.BuildStatus.FAILED]
    for result in failed:
        print(f"\n[!] {result.target.name} failed to build:\n{result.detail}", file=sys.stderr)
    return bool(failed)
