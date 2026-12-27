"""
The profiles and CI tiers of testsnew/matrix.toml.
"""

from __future__ import annotations

import functools
import tomllib
from pathlib import Path
from typing import Any

from ..binaries.kernel import LINUX_KERNEL_ARCHES
from . import probes
from .model import Cell
from .model import Profile
from .model import Subject
from .model import Target
from .model import host_target

MATRIX = Path(__file__).resolve().parents[1] / "matrix.toml"


@functools.cache
def _matrix() -> dict[str, Any]:
    with open(MATRIX, "rb") as f:
        return tomllib.load(f)


@functools.cache
def load_profiles() -> dict[str, Profile]:
    profiles = {}
    for name, spec in _matrix()["profiles"].items():
        profiles[name] = Profile(
            name=name,
            subject=Subject(spec["subject"]),
            launcher=spec["launcher"],
            connection=spec["connection"],
            debuggers=frozenset(spec["debuggers"]),
            capabilities=frozenset(spec.get("capabilities", ())),
            host_os=frozenset(spec.get("host_os", ())),
            native_only=spec.get("native_only", True),
            timeout_factor=float(spec.get("timeout_factor", 1.0)),
            implemented=spec.get("implemented", True),
        )
    return profiles


def tier_cells(tier: str) -> list[Cell]:
    profiles = load_profiles()
    cells = []
    for spec in _matrix()["tiers"][tier]["cells"]:
        target = Target.parse(spec["target"]) if "target" in spec else host_target()
        cells.append(Cell(spec["debugger"], target, profiles[spec["profile"]]))
    return cells


def tiers() -> list[str]:
    return list(_matrix()["tiers"])


def cell_problem(cell: Cell) -> str | None:
    """
    Why this host can't run the cell, if it can't.
    """
    profile = cell.profile
    host = host_target()
    if not profile.implemented:
        return f"profile {profile.name} isn't implemented yet"
    if cell.debugger not in profile.debuggers:
        return f"profile {profile.name} doesn't support {cell.debugger}"
    if profile.host_os and host.os not in profile.host_os:
        return f"profile {profile.name} needs a {'/'.join(sorted(profile.host_os))} host"
    if profile.name == "kernel/qemu":
        if cell.target.os != "linux" or cell.target.arch not in LINUX_KERNEL_ARCHES:
            return f"kernel/qemu has no test images for {cell.target}"
        emulator = f"qemu-system-{cell.target.arch}"
        if emulator not in probes.tools():
            return f"{emulator} is missing from PATH"
        if "pwndbg" not in probes.tools():
            return "kernel/qemu needs pwndbg (GDB) on PATH for early boot"
    if profile.native_only and not host_runs(cell.target):
        return f"profile {profile.name} only runs what the host runs ({host}), not {cell.target}"
    return None


def host_runs(target: Target) -> bool:
    """
    Whether the host runs binaries of `target` natively.
    """
    from .probes import ia32

    host = host_target()
    if target.os != host.os:
        return False
    if target.arch == host.arch:
        # musl binaries are built static, so they run on glibc hosts too
        return target.abi in (host.abi, "musl") if host.os == "linux" else True
    return host.os == "linux" and host.arch == "x86_64" and target.arch == "x86" and ia32()
