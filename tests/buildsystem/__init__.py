from __future__ import annotations

import errno
import platform
import subprocess
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING
from typing import Never

from .builder import Builder
from .builder import BuildSpec
from .builder import Tool
from .builder import UnsupportedBinary as UnsupportedBinary
from .paths import BUILD_DIR
from .paths import PROGRAM_SOURCES
from .recipes import COMPAT_ARCHES
from .recipes import COMPAT_PROBE_TARGETS
from .recipes import CompatArch
from .recipes import HostArch
from .recipes import compile_asm
from .recipes import compile_c
from .recipes import compile_go

if TYPE_CHECKING:
    from pwndbg.lib.arch import PWNDBG_SUPPORTED_ARCHITECTURES_TYPE as Arch


HOST_ARCHES: dict[str, Arch] = {
    "x86_64": "x86-64",
    "x86-64": "x86-64",
    "i386": "i386",
    "i686": "i386",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "arm": "arm",
    "armv7l": "arm",
    "armv8l": "arm",
    "riscv32": "rv32",
    "riscv64": "rv64",
}


@cache
def _can_run_32bit(arch: CompatArch) -> bool:
    # Test 32-bit execution independently of the host's installed loaders.
    probe = compile_c(
        PROGRAM_SOURCES / "check_32bit.c",
        (f"--target={COMPAT_PROBE_TARGETS[arch]}", "-static"),
        output=f"check_32bit.{arch}.out",
    )
    binary = Builder(BUILD_DIR).build(probe)
    try:
        subprocess.run([binary], check=True)
    except OSError as exc:
        if exc.errno == errno.ENOEXEC:
            return False
        raise
    return True


def _host_supports(arch: HostArch) -> bool:
    if arch == "native":
        return True
    host = HOST_ARCHES.get(platform.machine())
    if arch == host:
        return True
    compat = COMPAT_ARCHES.get(host) if host else None
    return platform.system() == "Linux" and arch == compat and _can_run_32bit(arch)


@dataclass(frozen=True)
class Binary:
    """A test program and the options used to build it on demand.

    Sources are relative to tests/fixtures/programs or absolute. The host must
    support arch. Explicit cross builds and versioned libcs use a variant label
    in the output filename instead of the host architecture.
    """

    name: str
    source: str | Path
    flags: tuple[str, ...] = ()
    libs: tuple[str, ...] = ()
    arch: HostArch = "native"
    compiler: Tool = Tool.ZIG_CC
    strip_debug: bool = False
    variant: str | None = None
    inputs: tuple[Path, ...] = ()
    unavailable_reason: str | None = None

    @property
    def filename(self) -> str:
        """Return the output name without building. Use build() for the executable path."""
        return f"{self.name}.{self.variant or self.arch}.out"

    def spec(self) -> BuildSpec:
        """Resolve this declaration without looking up other programs."""
        source = PROGRAM_SOURCES / self.source
        if not source.is_file():
            raise FileNotFoundError(source)
        if self.unavailable_reason:
            raise UnsupportedBinary(self.unavailable_reason)
        if not _host_supports(self.arch):
            raise UnsupportedBinary(
                f"{self.filename} requires {self.arch} support on "
                f"{platform.system()} {platform.machine()}"
            )
        return self._compile(source)

    def _compile(self, source: Path) -> BuildSpec:
        if source.suffix == ".asm":
            if self.arch != "x86-64":
                raise ValueError(f"{source.name} has an invalid NASM target: {self.arch}")
            if platform.system() != "Linux":
                raise UnsupportedBinary(f"{source.name} requires Linux x86-64")
            return compile_asm(source, output=self.filename)
        if source.suffix == ".go":
            return compile_go(source, arch=self.arch, output=self.filename)
        if source.suffix in (".c", ".cpp"):
            return self._compile_c(source)
        raise ValueError(f"Unsupported source extension for {source.name!r}")

    def _compile_c(self, source: Path) -> BuildSpec:
        return compile_c(
            source,
            self.flags,
            output=self.filename,
            compiler=self.compiler,
            libraries=self.libs,
            strip=self.strip_debug,
            inputs=self.inputs,
        )

    def build(self) -> Path:
        """Return the compiled program, skipping only explicitly unsupported variants."""
        try:
            return Builder(BUILD_DIR).build(self.spec())
        except UnsupportedBinary as exc:
            import pytest

            pytest.skip(str(exc))
        except Exception as exc:
            _build_error(exc)


def _build_error(exc: Exception) -> Never:
    # Each debugger runs one pytest case. An unrelated xfail must not hide a build error.
    if getattr(sys, "_pwndbg_unittest_run", False):
        import pytest

        pytest.exit(f"{type(exc).__name__}: {exc}", returncode=1)
    raise exc


def binary_path(binary: Binary | Path) -> Path:
    """Build a catalog entry or check that a caller-provided file exists."""
    if isinstance(binary, Binary):
        return binary.build()
    if not binary.is_file():
        _build_error(FileNotFoundError(binary))
    return binary


def libc_skip_reason(binary: Binary) -> str | None:
    """A missing program source must still fail when an optional libc is absent."""
    if not (PROGRAM_SOURCES / binary.source).is_file():
        return None
    return binary.unavailable_reason


def clean_binaries() -> None:
    print(f"[+] Cleaning generated test binaries in {BUILD_DIR}")
    for pattern in ("*.out", "*.o", "*.out.stamp", "*.out.failed"):
        for path in BUILD_DIR.glob(pattern):
            path.unlink()
