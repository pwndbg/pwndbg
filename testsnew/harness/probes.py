"""
Features of the host, detected once by the test runner and passed to the
debuggers that run the tests through the environment.
"""

from __future__ import annotations

import functools
import json
import os
import platform
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any
from typing import TypeVar

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection

from . import paths

PROBES_ENV = "TESTSNEW_PROBES"
T = TypeVar("T")
_probes: dict[str, Callable[[], Any]] = {}


@functools.cache
def _shared() -> dict[str, Any]:
    shared = json.loads(os.environ.get(PROBES_ENV, "{}"))
    assert isinstance(shared, dict)
    return shared


def probe(detect: Callable[[], T]) -> Callable[[], T]:
    """
    Caches `detect()`; `share()` passes the results to child processes.
    """
    name = detect.__name__

    @functools.cache
    def cached() -> T:
        shared = _shared()
        if name in shared:
            value: T = shared[name]
            return value
        return detect()

    _probes[name] = cached
    return cached


def share() -> None:
    os.environ[PROBES_ENV] = json.dumps({name: detect() for name, detect in _probes.items()})


@probe
def ia32() -> bool:
    """
    Whether the kernel runs IA-32 binaries (`ia32_emulation=off` or `CONFIG_IA32=n` disable it).
    """
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        return False
    try:
        result = subprocess.run(
            [paths.HOST_SOURCES / "check_ia32.i386.out.hardcoded"], capture_output=True
        )
    except OSError:
        return False
    return result.returncode == 0


def _distro() -> str:
    try:
        lines = Path("/etc/os-release").read_text().splitlines()
    except OSError:
        return ""
    release = {k: v.strip('"') for k, _, v in (line.partition("=") for line in lines)}
    return "-".join(part for part in (release.get("ID"), release.get("VERSION_ID")) if part)


@probe
def system_libc() -> dict[str, Any] | None:
    """
    The libc of the host: kind, version, distro, and whether its debug info is installed.
    """
    try:
        gnu = os.confstr("CS_GNU_LIBC_VERSION")
    except (ValueError, OSError):
        gnu = None
    if gnu:
        kind, version = gnu.split()
        return {
            "kind": kind,
            "version": version,
            "distro": _distro(),
            "debug_info": _libc_debug_info_installed(),
        }

    if platform.system() == "Linux":
        try:
            ldd = subprocess.run(["ldd", "--version"], capture_output=True, text=True)
        except OSError:
            return None
        match = re.search(r"musl libc.*?Version ([0-9.]+)", ldd.stdout + ldd.stderr, re.DOTALL)
        if match:
            return {"kind": "musl", "version": match[1], "distro": _distro(), "debug_info": False}
    return None


def _libc_path_from_maps(maps: str) -> Path | None:
    match = re.search(r"(/\S*/libc(?:-[^/\s]+)?\.so(?:\.[^/\s]+)?)$", maps, re.MULTILINE)
    return Path(match[1]) if match is not None else None


def _libc_debug_info_installed() -> bool:
    """
    Whether the separate debug info of the loaded libc is installed (e.g. Debian's
    libc6-dbg), looked up by build ID like GDB does.
    """
    try:
        maps = Path("/proc/self/maps").read_text()
    except OSError:
        return False
    libc_path = _libc_path_from_maps(maps)
    if libc_path is None:
        return False
    try:
        with libc_path.open("rb") as f:
            note = ELFFile(f).get_section_by_name(".note.gnu.build-id")
            if not isinstance(note, NoteSection):
                return False
            build_id = next(
                n["n_desc"] for n in note.iter_notes() if n["n_type"] == "NT_GNU_BUILD_ID"
            )
    except Exception:
        return False
    return Path(f"/usr/lib/debug/.build-id/{build_id[:2]}/{build_id[2:]}.debug").exists()


_DEBUGSERVERS = (
    "/Applications/Xcode.app/Contents/SharedFrameworks/LLDB.framework/Resources/debugserver",
    "/Library/Developer/CommandLineTools/Library/PrivateFrameworks/LLDB.framework/Resources/debugserver",
)


@probe
def tools() -> dict[str, str]:
    """
    The debug servers and emulators of this host.
    """
    found = {}
    for name in (
        "gdbserver",
        "lldb-server",
        "pwndbg",
        "pwndbg-lldb",
        "qemu-system-aarch64",
        "qemu-system-x86_64",
    ):
        path = shutil.which(name)
        if path is not None:
            found[name] = path
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory or not Path(directory).is_dir():
            continue
        for qemu in Path(directory).glob("qemu-*"):
            if re.fullmatch(r"qemu-[a-z0-9_]+", qemu.name) and "system" not in qemu.name:
                found.setdefault(qemu.name, str(qemu))
    for candidate in _DEBUGSERVERS:
        if Path(candidate).exists():
            found.setdefault("debugserver", candidate)
    return found
