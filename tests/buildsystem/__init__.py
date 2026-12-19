from __future__ import annotations

import errno
import os
import platform
import shlex
import subprocess
from collections.abc import Iterator
from functools import cache
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING

from .builder import DEFAULT_JOBS
from .builder import Builder
from .builder import BuildResult
from .builder import BuildSpec
from .builder import BuildStatus
from .builder import UnsupportedBinary as UnsupportedBinary
from .execution_recipes import execution_specs
from .heap_recipes import JEMALLOC_SOURCES
from .heap_recipes import UnavailableLibc
from .heap_recipes import heap_specs
from .heap_recipes import libc_specs
from .memory_recipes import memory_specs
from .paths import BUILD_DIR
from .paths import PROGRAM_SOURCES
from .qemu_recipes import QEMU_REFERENCES
from .qemu_recipes import qemu_user_specs
from .recipes import CFLAGS
from .recipes import COMPAT_ARCHES
from .recipes import COMPAT_PROBE_TARGETS
from .recipes import CompatArch
from .recipes import compile_c
from .recipes import default_specs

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


def _can_run_32bit(arch: CompatArch) -> bool:
    # Test 32-bit execution independently of the host's installed loaders.
    probe = compile_c(
        PROGRAM_SOURCES / "check_32bit.c",
        (f"--target={COMPAT_PROBE_TARGETS[arch]}", "-static"),
        output=f"check_32bit.{arch}.out",
    )
    builder = Builder(BUILD_DIR / "host")
    result = builder.build_one(probe)
    if result.status == BuildStatus.FAILED:
        raise RuntimeError(result.log)
    try:
        subprocess.run([builder.output(probe)], check=True)
    except OSError as exc:
        if exc.errno == errno.ENOEXEC:
            return False
        raise
    return True


def _host_flags() -> tuple[str, ...]:
    return (*shlex.split(os.environ.get("CFLAGS", "")), *CFLAGS)


@cache
def _libc_recipes() -> dict[str, BuildSpec | UnavailableLibc]:
    """Index every declared libc variant by its recipe or the reason it is unavailable."""
    arch = HOST_ARCHES.get(platform.machine())
    if platform.system() == "Linux" and arch in ("x86-64", "aarch64"):
        variants = libc_specs(_host_flags(), arch)
    else:
        variants = libc_specs(_host_flags(), None)
    return {variant.path: variant for variant in variants}


def libc_skip_reason(binary: Path) -> str | None:
    """Only skip known unavailable variants. Unknown names must fail at build time."""
    recipe = _libc_recipes().get(binary.name)
    return recipe.reason if isinstance(recipe, UnavailableLibc) else None


def host_specs(*, only: str | None = None) -> Iterator[BuildSpec]:
    """Resolve all host recipes or just one output, including any required probes."""
    machine = platform.machine()
    arch = HOST_ARCHES.get(machine)
    system = platform.system()

    flags = _host_flags()
    # QEMU-only programs and optional jemalloc builds must never use the default C flags.
    excluded = {*QEMU_REFERENCES.values(), *JEMALLOC_SOURCES}
    all_specs = chain(
        default_specs(flags, excluded, arch, system=system, only=only),
        execution_specs(flags),
        memory_specs(flags),
        heap_specs(flags, only=only),
    )
    # A custom recipe replaces the default when both produce the same filename.
    specs_by_path = {spec.path: spec for spec in all_specs if only is None or spec.path == only}

    if only is not None and only not in specs_by_path:
        variant = _libc_recipes().get(only)
        if isinstance(variant, UnavailableLibc):
            raise UnsupportedBinary(variant.reason)
        if variant is not None:
            yield variant
        return

    # Other hosts can still use their machine name as a fixture suffix.
    arches = {"native", arch or machine}
    compat = COMPAT_ARCHES.get(arch) if arch else None
    if (
        system == "Linux"
        and compat
        and any(name.endswith(f".{compat}.out") for name in specs_by_path)
    ):
        if _can_run_32bit(compat):
            arches.add(compat)

    for spec in specs_by_path.values():
        # Host binaries use <name>.<arch>.out, e.g. tls.i386.out or gosample.native.out.
        arch_suffix = Path(spec.path).stem.rpartition(".")[2]
        if arch_suffix in arches:
            yield spec
        elif only is not None:
            if not spec.source.is_file():
                raise FileNotFoundError(spec.source)
            raise UnsupportedBinary(
                f"{spec.path} requires {arch_suffix} support on {system} {machine}"
            )

    if only is None:
        yield from (recipe for recipe in _libc_recipes().values() if isinstance(recipe, BuildSpec))


BUILD_GROUPS = {"host": host_specs, "qemu_user": qemu_user_specs}


def build_binary(binary: Path) -> BuildResult:
    """Build a catalog entry. Only known unsupported targets raise UnsupportedBinary."""
    if binary.parent == BUILD_DIR / "host":
        spec = next(host_specs(only=binary.name), None)
    elif binary.parent == BUILD_DIR / "qemu_user":
        spec = next((s for s in qemu_user_specs() if s.path == binary.name), None)
    else:
        raise ValueError(f"Unknown test binary directory: {binary.parent}")
    if spec is None:
        raise ValueError(f"No build recipe for {binary}")
    if not spec.source.is_file():
        raise FileNotFoundError(spec.source)
    return Builder(binary.parent).build_one(spec)


def build_binaries(group: str, jobs: int = DEFAULT_JOBS) -> bool:
    directory = BUILD_DIR / group
    results = Builder(directory, jobs=jobs).build(BUILD_GROUPS[group]())
    failures = [result for result in results if result.status == BuildStatus.FAILED]
    for failure in failures:
        print(failure.log)
    if failures:
        print(f"[!] Failed to build {len(failures)} test binaries in {directory}")
    return not failures


def clean_binaries() -> None:
    for group in BUILD_GROUPS:
        directory = BUILD_DIR / group
        print(f"[+] Cleaning generated test binaries in {directory}")
        for pattern in ("*.out", "*.o", "*.out.stamp", "*.out.failed"):
            for path in directory.glob(pattern):
                path.unlink()
