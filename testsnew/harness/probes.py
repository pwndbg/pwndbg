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
GDB_COMMANDS_ENV = "TESTSNEW_GDB_COMMANDS"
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


@functools.cache
def gdb_command_names() -> list[str]:
    """Collect registered commands lazily and share their exact IDs with test processes."""
    shared = os.environ.get(GDB_COMMANDS_ENV)
    if shared is None:
        gdb = shutil.which("pwndbg")
        if gdb is None:
            raise RuntimeError("collecting the GDB command smoke tests needs `pwndbg` in PATH")
        prefix = "TESTSNEW_COMMANDS="
        command = (
            "python import json; from pwndbg.commands import command_names; "
            f"print({prefix!r} + json.dumps(sorted(command_names)))"
        )
        result = subprocess.run(
            [gdb, "--batch", "--silent", "--nx", "--eval-command", command],
            cwd=paths.REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        shared = next(
            (
                line.removeprefix(prefix)
                for line in result.stdout.splitlines()
                if line.startswith(prefix)
            ),
            None,
        )
        if shared is None:
            raise RuntimeError(
                f"GDB did not report command names:\n{result.stdout}\n{result.stderr}"
            )
        os.environ[GDB_COMMANDS_ENV] = shared
    names = json.loads(shared)
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise ValueError(f"invalid command list in {GDB_COMMANDS_ENV}")
    return names


@probe
def ia32() -> bool:
    """
    Whether the kernel runs IA-32 binaries (`ia32_emulation=off` or `CONFIG_IA32=n` disable it).
    """
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        return False
    try:
        result = subprocess.run(
            [paths.PROGRAM_SOURCES / "check_ia32.i386.out.hardcoded"], capture_output=True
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
    The libc loaded by native fixtures, rather than by the runner's Python.
    """
    try:
        gnu = os.confstr("CS_GNU_LIBC_VERSION")
    except (ValueError, OSError):
        gnu = None
    if gnu:
        version, libc_path = _native_glibc()
        return {
            "kind": "glibc",
            "version": version,
            "distro": _distro(),
            "debug_info": _libc_debug_info_installed(libc_path),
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


def _native_glibc() -> tuple[str, Path | None]:
    # Nix Python can use a different libc from fixtures built with Zig's explicit
    # native target. Use that same target to query the version and loaded library.
    from ..binaries.builder import OUT
    from ..binaries.builder import SRC
    from ..binaries.builder import Builder
    from ..binaries.builder import BuildSpec
    from ..binaries.builder import BuildStatus
    from ..binaries.builder import InlineSource
    from ..binaries.builder import Step
    from ..binaries.builder import Tool
    from .model import host_target

    target = host_target()
    spec = BuildSpec(
        path=f"probes/{target.triple}/system-libc",
        source=InlineSource(
            "system-libc.c",
            """#include <gnu/libc-version.h>
#include <stdio.h>

int main(void) {
    puts(gnu_get_libc_version());
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps) {
        char line[4096];
        while (fgets(line, sizeof(line), maps))
            fputs(line, stdout);
        fclose(maps);
    }
    return 0;
}
""",
        ),
        steps=(Step((Tool.ZIG_CC, "-target", target.triple, SRC, "-o", OUT)),),
    )
    builder = Builder(paths.BUILD_DIR, jobs=1, log=lambda _: None)
    result = builder.build_one(spec)
    if result.status == BuildStatus.FAILED:
        raise RuntimeError(f"cannot build the native libc probe:\n{result.log}")
    output = subprocess.run(
        [builder.output(spec)], capture_output=True, text=True, timeout=5, check=True
    ).stdout
    version, _, maps = output.partition("\n")
    if not re.fullmatch(r"\d+(?:\.\d+)+", version):
        raise RuntimeError(f"invalid native libc probe output: {output!r}")
    return version, _libc_path_from_maps(maps)


def _libc_path_from_maps(maps: str) -> Path | None:
    match = re.search(r"(/\S*/libc(?:-[^/\s]+)?\.so(?:\.[^/\s]+)?)$", maps, re.MULTILINE)
    return Path(match[1]) if match is not None else None


def _libc_debug_info_installed(libc_path: Path | None) -> bool:
    """
    Whether the separate debug info of the loaded libc is installed (e.g. Debian's
    libc6-dbg), looked up by build ID like GDB does.
    """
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
