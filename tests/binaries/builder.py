"""
A small build system for the binaries the tests debug.

A binary is a `Target`: the name of the output file, the steps (commands) that
build it, and the requirements the host has to meet for it to be built at all.

- A target whose requirements aren't met (another OS or architecture, a missing
  optional toolchain, a libc that wasn't downloaded) is *unavailable*, and the
  tests that need it are skipped with the reason.
- An available target that fails to build makes the tests that need it fail
  with the compiler output. It is never skipped silently.

Outputs go to a directory per host platform, and a target is rebuilt whenever
its commands, its sources or the toolchain change (not only when the sources
are newer than the output, like with make). Builds may run in several
processes at once (e.g. the GDB and LLDB test runs in CI); each target is built
by one of them while the others wait.
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import enum
import functools
import hashlib
import json
import os
import platform
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Iterator
from collections.abc import Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from typing import TypeVar


@dataclasses.dataclass(frozen=True)
class Host:
    os: str
    "`linux`, `darwin`, ..."
    arch: str
    "Pwndbg's name of the architecture: `x86-64`, `i386`, `aarch64`, ..."

    @property
    def tag(self) -> str:
        return f"{self.os}-{self.arch}"


_ARCH_NAMES = {
    "x86_64": "x86-64",
    "amd64": "x86-64",
    "i386": "i386",
    "i686": "i386",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}

HOST_ENV = "PWNDBG_TEST_BINARIES_HOST"
"Overrides the detected host (e.g. `linux-x86-64`), to print the commands of another host."


def _detect_host() -> Host:
    override = os.environ.get(HOST_ENV)
    if override:
        os_name, _, arch = override.partition("-")
        return Host(os_name, arch)
    machine = platform.machine().lower()
    return Host(platform.system().lower(), _ARCH_NAMES.get(machine, machine))


HOST = _detect_host()


class Tool(enum.Enum):
    """
    A program used in a build step, resolved when the step runs.
    """

    ZIG_CC = "zig cc"
    ZIG_CXX = "zig c++"
    CC = "gcc"
    MUSL_CC = "musl-gcc"
    NASM = "nasm"
    LD = "ld"
    GO = "go"
    STRIP = "strip"


class _Placeholder(enum.Enum):
    OUT = "OUT"
    OUT_OBJ = "OUT_OBJ"
    SRC = "SRC"


OUT = _Placeholder.OUT
"The output file of the target."
OUT_OBJ = _Placeholder.OUT_OBJ
"A temporary object file next to the output (`<output>.o`)."
SRC = _Placeholder.SRC
"The source file of the target, relative to the sources directory (the working directory)."


@dataclasses.dataclass(frozen=True)
class Expand:
    """
    Arguments known only when the step runs, e.g. the flags of a library found by a probe.
    """

    args: Callable[[], Sequence[str]]


Arg = str | Tool | _Placeholder | Expand

Requirement = Callable[[], str | None]
"Returns why the target can't be built on this host, or `None` if it can."


@dataclasses.dataclass(frozen=True)
class Step:
    argv: tuple[Arg, ...]
    env: tuple[tuple[str, str], ...] = ()


@dataclasses.dataclass(frozen=True)
class Target:
    name: str
    "The output file name, e.g. `reference-binary.native.out`."
    source: str
    "The main source file, relative to the sources directory."
    steps: tuple[Step, ...]
    requires: tuple[Requirement, ...] = ()
    inputs: tuple[Path, ...] = ()
    "Other files the build reads (e.g. libcs), so that changing them rebuilds the target."

    def unavailable_reason(self) -> str | None:
        for requirement in self.requires:
            reason = requirement()
            if reason is not None:
                return reason
        return None


def step(*argv: Arg, env: dict[str, str] | None = None) -> Step:
    return Step(tuple(argv), tuple(sorted((env or {}).items())))


def linux(why: str) -> Requirement:
    def check() -> str | None:
        if HOST.os == "linux":
            return None
        return f"needs Linux ({why}), the host is {HOST.tag}"

    return check


def linux_arch(*arches: str) -> Requirement:
    def check() -> str | None:
        if HOST.os == "linux" and HOST.arch in arches:
            return None
        return f"needs a Linux {' or '.join(arches)} host, the host is {HOST.tag}"

    return check


def file_exists(path: Path, why_missing: str) -> Requirement:
    def check() -> str | None:
        return None if path.exists() else why_missing

    return check


T = TypeVar("T")

PROBES_ENV = "PWNDBG_TEST_BINARIES_PROBES"
_probes: dict[str, Callable[[], Any]] = {}


@functools.cache
def _shared_probes() -> dict[str, Any]:
    shared = json.loads(os.environ.get(PROBES_ENV, "{}"))
    assert isinstance(shared, dict)
    return shared


def probe(detect: Callable[[], T]) -> Callable[[], T]:
    """
    Turns a function that detects an optional toolchain feature into a cached one.

    The result must be JSON-serializable. `share_probes()` passes the results
    to child processes, so that the debuggers that run the tests don't need to
    detect them again.
    """
    name = detect.__name__

    @functools.cache
    def cached() -> T:
        shared = _shared_probes()
        if name in shared:
            value: T = shared[name]
            return value
        return detect()

    _probes[name] = cached
    return cached


def share_probes() -> None:
    os.environ[PROBES_ENV] = json.dumps({name: detect() for name, detect in _probes.items()})


@functools.cache
def zig() -> str:
    # pwndbg depends on ziglang, which bundles zig
    from pwndbg.lib.compiler.zig import _get_executable

    return _get_executable()


class ToolNotFound(Exception):
    pass


def _tool_argv(tool: Tool) -> list[str]:
    match tool:
        case Tool.ZIG_CC:
            return [zig(), "cc"]
        case Tool.ZIG_CXX:
            return [zig(), "c++"]
    path = shutil.which(tool.value)
    if path is None:
        raise ToolNotFound(f"{tool.value} not found in PATH")
    return [path]


@functools.cache
def _tool_fingerprint(tool: Tool) -> str:
    try:
        path = _tool_argv(tool)[0]
        stat = os.stat(path)
    except (ToolNotFound, OSError) as e:
        return f"{tool.value}: {e}"
    return f"{path}:{stat.st_size}:{stat.st_mtime_ns}"


class BuildStatus(enum.Enum):
    BUILT = "built"
    UP_TO_DATE = "up to date"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"


@dataclasses.dataclass(frozen=True)
class BuildResult:
    target: Target
    status: BuildStatus
    detail: str = ""
    "Why the target is unavailable, or the log of the failed build."


class Builder:
    def __init__(
        self,
        sources_dir: Path,
        build_dir: Path,
        jobs: int | None = None,
        log: Callable[[str], None] = print,
    ):
        self.sources_dir = sources_dir
        self.build_dir = build_dir
        self._jobs = jobs or os.cpu_count() or 1
        self._log = log
        self._lock = threading.Lock()
        self._futures: dict[str, concurrent.futures.Future[BuildResult]] = {}

    def build(self, targets: Iterable[Target]) -> list[BuildResult]:
        """
        Builds the targets in parallel. Each target is built once per `Builder`.
        """
        targets = list(targets)
        with concurrent.futures.ThreadPoolExecutor(max_workers=self._jobs) as executor:
            with self._lock:
                for target in targets:
                    if target.name not in self._futures:
                        self._futures[target.name] = executor.submit(self.build_one, target)
                futures = [self._futures[target.name] for target in targets]
            return [future.result() for future in futures]

    def build_one(self, target: Target) -> BuildResult:
        reason = target.unavailable_reason()
        if reason is not None:
            return BuildResult(target, BuildStatus.UNAVAILABLE, reason)

        out = self.build_dir / target.name
        stamp = self._stamp_path(target)
        failure = self.failure_path(target)
        key = self.cache_key(target)

        self.build_dir.mkdir(parents=True, exist_ok=True)
        with self._process_lock(target):
            if out.exists() and _read(stamp) == key:
                return BuildResult(target, BuildStatus.UP_TO_DATE)

            # Never let a test use an output that doesn't match the target anymore.
            for stale in (out, stamp, failure):
                stale.unlink(missing_ok=True)

            self._log(f"[+] Building {target.name}")
            started = time.monotonic()
            with tempfile.TemporaryDirectory(dir=self.build_dir, prefix=f".{target.name}.") as tmp:
                # The output keeps its name (Mach-O code signatures are named after it).
                tmp_out = Path(tmp) / target.name
                error = self._run_steps(target, tmp_out)
                if error is not None:
                    failure.write_text(error)
                    self._log(f"[!] Failed to build {target.name}")
                    return BuildResult(target, BuildStatus.FAILED, error)
                os.replace(tmp_out, out)
            stamp.write_text(key)
            self._log(f"[+] Built {target.name} ({time.monotonic() - started:.1f}s)")
            return BuildResult(target, BuildStatus.BUILT)

    def commands(self, target: Target, out: Path) -> list[tuple[list[str], dict[str, str]]]:
        """
        The commands (and their extra environment) that build `target` into `out`.
        """
        return [(self._render(target, s, out), dict(s.env)) for s in target.steps]

    def cache_key(self, target: Target) -> str:
        digest = hashlib.sha256()
        for s in target.steps:
            argv: list[str] = []
            for arg in s.argv:
                if isinstance(arg, Tool):
                    argv.append(f"<{_tool_fingerprint(arg)}>")
                elif isinstance(arg, _Placeholder):
                    argv.append(f"<{arg.value}>")
                elif isinstance(arg, Expand):
                    argv.extend(arg.args())
                else:
                    argv.append(arg)
            digest.update(json.dumps([argv, s.env]).encode())
        digest.update(_file_digest(self.sources_dir / target.source).encode())
        for path in target.inputs:
            digest.update(_stat_digest(path).encode())
        return digest.hexdigest()

    def failure_path(self, target: Target) -> Path:
        return self.build_dir / f"{target.name}.failed"

    def _stamp_path(self, target: Target) -> Path:
        return self.build_dir / f"{target.name}.stamp"

    def _render(self, target: Target, s: Step, out: Path) -> list[str]:
        argv: list[str] = []
        for arg in s.argv:
            if isinstance(arg, Tool):
                argv.extend(_tool_argv(arg))
            elif arg is OUT:
                argv.append(str(out))
            elif arg is OUT_OBJ:
                argv.append(f"{out}.o")
            elif arg is SRC:
                argv.append(target.source)
            elif isinstance(arg, Expand):
                argv.extend(arg.args())
            else:
                assert isinstance(arg, str)
                argv.append(arg)
        return argv

    def _run_steps(self, target: Target, out: Path) -> str | None:
        """
        Runs the build steps, and returns the log if one of them fails.
        """
        log: list[str] = []
        for s in target.steps:
            try:
                argv = self._render(target, s, out)
            except ToolNotFound as e:
                log.append(str(e))
                return "\n".join(log)
            env_prefix = "".join(f"{k}={shlex.quote(v)} " for k, v in s.env)
            log.append(
                f"$ cd {shlex.quote(str(self.sources_dir))} && {env_prefix}{shlex.join(argv)}"
            )
            try:
                result = subprocess.run(
                    argv,
                    cwd=self.sources_dir,
                    env={**os.environ, **dict(s.env)},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                )
            except OSError as e:
                log.append(str(e))
                return "\n".join(log)
            output = (result.stdout + result.stderr).rstrip()
            if output:
                log.append(output)
            if result.returncode != 0:
                log.append(f"(exit status {result.returncode})")
                return "\n".join(log)
        if not out.exists():
            log.append(f"the build steps didn't create {target.name}")
            return "\n".join(log)
        return None

    @contextmanager
    def _process_lock(self, target: Target) -> Iterator[None]:
        import fcntl

        locks = self.build_dir / ".locks"
        locks.mkdir(exist_ok=True)
        with open(locks / f"{target.name}.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def _read(path: Path) -> str | None:
    try:
        return path.read_text()
    except OSError:
        return None


def _file_digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as e:
        return f"{path}: {e}"


def _stat_digest(path: Path) -> str:
    try:
        stat = path.stat()
    except OSError as e:
        return f"{path}: {e}"
    return f"{path}:{stat.st_size}:{stat.st_mtime_ns}"
