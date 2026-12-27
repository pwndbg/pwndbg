"""
Builds what the tests debug, on the host, before the tests start.

A `BuildSpec` is one output: the steps that build it and the files it depends
on. Outputs are rebuilt when their commands, sources, inputs or toolchain
change, and builds may run in several processes at once (each output is
built by one of them while the others wait).
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import enum
import functools
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


class Tool(enum.Enum):
    ZIG_CC = "zig cc"
    ZIG_CXX = "zig c++"
    CC = "gcc"
    CXX = "g++"
    MUSL_CC = "musl-gcc"
    NASM = "nasm"
    LD = "ld"
    X86_LD = "x86_64-linux-gnu-ld"
    GO = "go"
    STRIP = "strip"
    LLVM_STRIP = "llvm-strip"


class _Placeholder(enum.Enum):
    OUT = "OUT"
    OUT_OBJ = "OUT_OBJ"
    SRC = "SRC"


OUT = _Placeholder.OUT
"The output file."
OUT_OBJ = _Placeholder.OUT_OBJ
"A temporary object file beside the output."
SRC = _Placeholder.SRC
"The source file, relative to its directory (the working directory of the steps)."

Arg = str | Tool | _Placeholder


@dataclasses.dataclass(frozen=True)
class Step:
    argv: tuple[Arg, ...]
    env: tuple[tuple[str, str], ...] = ()


@dataclasses.dataclass(frozen=True)
class InlineSource:
    """Source text written into the temporary build directory, only when needed."""

    name: str
    text: str


@dataclasses.dataclass(frozen=True)
class BuildSpec:
    path: str
    "The output, relative to the build directory: `binaries/<triple>/<libc>/<name>`."
    source: Path | InlineSource
    steps: tuple[Step, ...]
    inputs: tuple[Path, ...] = ()
    "Other files the build reads (e.g. a libc), so that changing them rebuilds the output."


@functools.cache
def zig() -> str:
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
    FAILED = "failed"


@dataclasses.dataclass(frozen=True)
class BuildResult:
    spec: BuildSpec
    status: BuildStatus
    log: str = ""


class Builder:
    def __init__(
        self, build_dir: Path, jobs: int | None = None, log: Callable[[str], None] = print
    ):
        self.build_dir = build_dir
        self._jobs = jobs or os.cpu_count() or 1
        self._log = log
        self._lock = threading.Lock()
        self._futures: dict[str, concurrent.futures.Future[BuildResult]] = {}

    def output(self, spec: BuildSpec) -> Path:
        return self.build_dir / spec.path

    def failure_path(self, spec: BuildSpec) -> Path:
        return self.build_dir / f"{spec.path}.failed"

    def build(self, specs: Iterable[BuildSpec]) -> list[BuildResult]:
        specs = list(specs)
        with concurrent.futures.ThreadPoolExecutor(max_workers=self._jobs) as executor:
            with self._lock:
                for spec in specs:
                    if spec.path not in self._futures:
                        self._futures[spec.path] = executor.submit(self.build_one, spec)
                futures = [self._futures[spec.path] for spec in specs]
            return [future.result() for future in futures]

    def build_one(self, spec: BuildSpec) -> BuildResult:
        out = self.output(spec)
        stamp = self.build_dir / f"{spec.path}.stamp"
        failure = self.failure_path(spec)
        key = self.cache_key(spec)

        out.parent.mkdir(parents=True, exist_ok=True)
        with self._process_lock(spec):
            if out.exists() and _read(stamp) == key:
                return BuildResult(spec, BuildStatus.UP_TO_DATE)
            for stale in (out, stamp, failure):
                stale.unlink(missing_ok=True)

            started = time.monotonic()
            with tempfile.TemporaryDirectory(dir=out.parent, prefix=f".{out.name}.") as tmp:
                # The output keeps its name (Mach-O code signatures are named after it).
                tmp_out = Path(tmp) / out.name
                error = self._run_steps(spec, tmp_out)
                if error is not None:
                    failure.write_text(error)
                    self._log(f"[!] Failed to build {spec.path}")
                    return BuildResult(spec, BuildStatus.FAILED, error)
                os.replace(tmp_out, out)
            stamp.write_text(key)
            self._log(f"[+] Built {spec.path} ({time.monotonic() - started:.1f}s)")
            return BuildResult(spec, BuildStatus.BUILT)

    def commands(self, spec: BuildSpec, out: Path) -> list[tuple[list[str], dict[str, str]]]:
        return [(self._render(spec, s, out), dict(s.env)) for s in spec.steps]

    def cache_key(self, spec: BuildSpec) -> str:
        digest = hashlib.sha256()
        for s in spec.steps:
            argv = [
                f"<{_tool_fingerprint(a)}>"
                if isinstance(a, Tool)
                else f"<{a.value}>"
                if isinstance(a, _Placeholder)
                else a
                for a in s.argv
            ]
            digest.update(json.dumps([argv, s.env]).encode())
        if isinstance(spec.source, InlineSource):
            digest.update(json.dumps([spec.source.name, spec.source.text]).encode())
        else:
            # The compiler's working directory and source name affect DWARF
            # paths and relative includes, even when the file is unchanged.
            digest.update(
                json.dumps([str(spec.source.absolute()), _file_digest(spec.source)]).encode()
            )
        for path in spec.inputs:
            digest.update(_stat_digest(path).encode())
        return digest.hexdigest()

    def _render(self, spec: BuildSpec, s: Step, out: Path) -> list[str]:
        argv: list[str] = []
        for arg in s.argv:
            if isinstance(arg, Tool):
                argv.extend(_tool_argv(arg))
            elif arg is OUT:
                argv.append(str(out))
            elif arg is OUT_OBJ:
                argv.append(f"{out}.o")
            elif arg is SRC:
                argv.append(spec.source.name)
            else:
                assert isinstance(arg, str)
                argv.append(arg)
        return argv

    def _run_steps(self, spec: BuildSpec, out: Path) -> str | None:
        if isinstance(spec.source, InlineSource):
            source = out.parent / spec.source.name
            source.write_text(spec.source.text)
        else:
            source = spec.source
        log: list[str] = []
        for s in spec.steps:
            try:
                argv = self._render(spec, s, out)
            except ToolNotFound as e:
                return str(e)
            env_prefix = "".join(f"{k}={shlex.quote(v)} " for k, v in s.env)
            log.append(f"$ cd {shlex.quote(str(source.parent))} && {env_prefix}{shlex.join(argv)}")
            try:
                result = subprocess.run(
                    argv,
                    cwd=source.parent,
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
            log.append(f"the build steps didn't create {out.name}")
            return "\n".join(log)
        return None

    @contextmanager
    def _process_lock(self, spec: BuildSpec) -> Iterator[None]:
        import fcntl

        locks = self.build_dir / ".locks"
        locks.mkdir(parents=True, exist_ok=True)
        with open(locks / spec.path.replace("/", "__"), "w") as lock:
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
