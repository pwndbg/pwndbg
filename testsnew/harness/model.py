"""
The test matrix: what a test runs on.

A *cell* of the matrix is a debugger, a target (what the debuggee is built
for) and a profile (how the debuggee runs and how the debugger connects to
it). Tests don't know about cells: they declare what they debug (the subject)
and what they need (capabilities), and the harness matches the two.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import os
import platform
from collections.abc import Mapping
from typing import Any

CELL_ENV = "TESTSNEW_CELL"
"The cell the tests run in, as JSON, for the debugger processes (and the collection)."


class Subject(enum.Enum):
    """
    What is debugged.
    """

    PROCESS = "process"
    KERNEL = "kernel"
    FIRMWARE = "firmware"


@dataclasses.dataclass(frozen=True)
class Target:
    """
    What a debuggee is built for, named like a zig target triple.
    """

    arch: str
    "`x86_64`, `x86`, `aarch64`, `riscv64`, ..."
    os: str
    "`linux`, `macos`, `freestanding`"
    abi: str = ""
    "`gnu`, `musl`, or empty"

    @property
    def triple(self) -> str:
        return "-".join(part for part in (self.arch, self.os, self.abi) if part)

    @staticmethod
    def parse(triple: str) -> Target:
        parts = triple.split("-")
        if len(parts) not in (2, 3):
            raise ValueError(f"bad target {triple!r}, expected <arch>-<os>[-<abi>]")
        return Target(*parts)

    def __str__(self) -> str:
        return self.triple


_HOST_ARCHES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "i386": "x86",
    "i686": "x86",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "riscv64": "riscv64",
    "loongarch64": "loongarch64",
}


def host_target() -> Target:
    """
    The target of the binaries that run natively on this host.
    """
    machine = platform.machine().lower()
    arch = _HOST_ARCHES.get(machine, machine)
    system = platform.system().lower()
    if system == "darwin":
        return Target(arch, "macos")
    if system == "linux":
        libc = platform.libc_ver()[0]
        return Target(arch, "linux", "gnu" if libc == "glibc" else "musl")
    return Target(arch, system)


@dataclasses.dataclass(frozen=True)
class Profile:
    """
    How a debuggee runs and how the debugger connects to it.
    """

    name: str
    "e.g. `process/gdbserver`"
    subject: Subject
    launcher: str
    "`host`, `qemu-user`, `qemu-system`, ..."
    connection: str
    "`direct`, `gdbserver`, `lldb-server`, `debugserver`, `gdbstub`, ..."
    debuggers: frozenset[str]
    capabilities: frozenset[str]
    host_os: frozenset[str] = frozenset()
    "The host OSes the profile works on, all if empty."
    native_only: bool = True
    "Whether the target has to be the host's (e.g. not with qemu-user)."
    timeout_factor: float = 1.0
    implemented: bool = True


@dataclasses.dataclass(frozen=True)
class Cell:
    debugger: str
    target: Target
    profile: Profile
    params: Mapping[str, str] = dataclasses.field(default_factory=dict)

    @property
    def name(self) -> str:
        return f"{self.debugger}:{self.profile.name}:{self.target}"

    def capabilities(self) -> frozenset[str]:
        caps = set(self.profile.capabilities)
        if self.target.os != "linux":
            caps.discard("procfs")
        caps.add(f"debugger:{self.debugger}")
        return frozenset(caps)

    def to_json(self) -> str:
        return json.dumps(
            {
                "debugger": self.debugger,
                "target": self.target.triple,
                "profile": self.profile.name,
                "params": dict(self.params),
            }
        )

    @staticmethod
    def from_json(text: str, profiles: Mapping[str, Profile]) -> Cell:
        data: dict[str, Any] = json.loads(text)
        return Cell(
            data["debugger"],
            Target.parse(data["target"]),
            profiles[data["profile"]],
            data.get("params", {}),
        )


def current_cell() -> Cell:
    """
    The cell set by the test runner. Without one (e.g. plain `pytest` on the
    host), the default cell: GDB, debugging native processes directly.
    """
    from .profiles import load_profiles

    profiles = load_profiles()
    text = os.environ.get(CELL_ENV)
    if text:
        return Cell.from_json(text, profiles)
    return Cell("gdb", host_target(), profiles["process/direct"])
