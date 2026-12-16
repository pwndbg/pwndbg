"""Libc versions and linkage variants used by the process test matrix."""

from __future__ import annotations

import dataclasses
import functools
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any

from ..harness import paths
from ..harness import probes
from ..harness.model import Target
from ..harness.model import host_target

LIBCS_TOML = paths.TESTSNEW / "libcs.toml"
_GLIBC_LD = {"x86_64": "ld-linux-x86-64.so.2", "aarch64": "ld-linux-aarch64.so.1"}
_MUSL_LD = {"x86_64": "ld-musl-x86_64.so.1", "aarch64": "ld-musl-aarch64.so.1"}


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


@dataclasses.dataclass(frozen=True)
class Libc:
    id: str
    kind: str
    version: str = ""
    features: frozenset[str] = frozenset()
    debug: bool = True
    root: Path | None = None
    arch: str = ""
    system: bool = False
    linkage: str = "dynamic"

    def __str__(self) -> str:
        return self.id

    @property
    def build_dir_name(self) -> str:
        # Loading system debug info does not change the executable's link command.
        if self.system:
            return "system" if self.linkage == "dynamic" else "system-static"
        return self.id

    def unavailable_reason(self, target: Target) -> str | None:
        host = host_target()
        if self.system:
            if (target.os, target.arch, target.abi) != (host.os, host.arch, host.abi):
                return f"the system libc is for {host}, not {target}"
            if not self.kind:
                return "the system libc wasn't detected"
        if self.id.startswith("system-musl"):
            if target.os != "linux" or target.arch != host.arch:
                return f"the host musl compiler is for {host.arch}-linux, not {target}"
            if shutil.which("musl-gcc") is None:
                return "musl-gcc is required for the host musl fixtures"
        if self.root is not None:
            if target.os != "linux" or self.arch != target.arch:
                return f"{self.id} is for {self.arch}-linux, not {target}"
            required = self.inputs()
            missing = next((p for p in required if not p.exists()), None)
            if missing is not None:
                return f"{missing.relative_to(paths.REPO_ROOT)} isn't downloaded (./scripts/download-test-libs.sh {self.kind})"
        return None

    def zig_target(self, target: Target) -> str:
        if self.kind == "glibc" and self.root is not None:
            return f"{target.arch}-linux-gnu.{self.version}"
        return target.triple

    def _static(self, static: bool | None) -> bool:
        if static is not None:
            return static
        return self.linkage == "static" or self.id == "zig-musl"

    def link_flags(self, *, static: bool | None = None) -> tuple[str, ...]:
        use_static = self._static(static)
        flags: tuple[str, ...] = ("-static",) if use_static else ()
        if self.kind == "glibc" and self.root is not None:
            ld = self.root / _GLIBC_LD.get(self.arch, "ld.so")
            return (*flags, f"-Wl,-rpath={self.root}", f"-Wl,--dynamic-linker={ld}")
        if self.kind == "musl" and self.root is not None:
            lib = self.root / "lib"
            loader = lib / _MUSL_LD.get(self.arch, "ld.so")
            dynamic_flags = (
                () if use_static else (f"-Wl,--dynamic-linker={loader}", f"-Wl,-rpath={lib}")
            )
            return (
                *flags,
                "-no-pie",
                "-fno-pie",
                "-nostdinc",
                "-nostdlib",
                "-isystem",
                str(self.root / "include"),
                *dynamic_flags,
                "-Wl,-u,__libc_version",
                str(lib / "crt1.o"),
                str(lib / "crti.o"),
            )
        return flags

    def link_tail_flags(self, *, static: bool | None = None) -> tuple[str, ...]:
        if self.kind == "musl" and self.root is not None:
            lib = self.root / "lib"
            return (
                str(lib / ("libc.a" if self._static(static) else "libc.so")),
                str(lib / "crtn.o"),
            )
        return ()

    def inputs(self) -> tuple[Path, ...]:
        if self.root is None:
            return ()
        if self.kind == "musl":
            lib = self.root / "lib"
            return (
                lib / ("libc.a" if self.linkage == "static" else "libc.so"),
                lib / "crt1.o",
                lib / "crti.o",
                lib / "crtn.o",
                self.root / "include" / "stdlib.h",
            )
        return (self.root / _GLIBC_LD.get(self.arch, "ld.so"),)


@functools.cache
def _catalog() -> dict[str, Any]:
    with open(LIBCS_TOML, "rb") as f:
        return tomllib.load(f)


def _features(kind: str, version: str) -> frozenset[str]:
    parsed_version = _version_tuple(version)
    return frozenset(
        feature
        for feature, since in _catalog()[kind]["features"].items()
        if parsed_version >= _version_tuple(since)
    )


def glibc_features(version: str) -> frozenset[str]:
    return _features("glibc", version)


def musl_features(version: str) -> frozenset[str]:
    return _features("musl", version)


@functools.cache
def system() -> Libc:
    detected = probes.system_libc()
    if host_target().os == "macos":
        return Libc("system", "libsystem", system=True)
    if detected is None:
        return Libc("system", "", system=True)
    kind, version = detected["kind"], detected["version"]
    features = glibc_features(version) if kind == "glibc" else musl_features(version)
    return Libc("system", kind, version, features, debug=bool(detected["debug_info"]), system=True)


@probes.probe
def _native_musl_version() -> str:
    if host_target().os != "linux" or shutil.which("musl-gcc") is None:
        return ""
    candidates = [Path("/lib") / _MUSL_LD.get(host_target().arch, "ld.so")]
    candidates.extend(Path("/usr/lib").glob("*musl*/libc.so"))
    for loader in candidates:
        if not loader.exists():
            continue
        try:
            proc = subprocess.run([str(loader)], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if match := re.search(r"Version ([0-9.]+)", proc.stdout + proc.stderr):
            return match[1]
    return ""


def native_musl(linkage: str = "dynamic") -> Libc:
    version = _native_musl_version()
    return Libc(
        f"system-musl-{linkage}",
        "musl",
        version,
        musl_features(version),
        debug=False,
        arch=host_target().arch,
        linkage=linkage,
    )


@functools.cache
def catalog() -> tuple[Libc, ...]:
    arch = host_target().arch
    result = []
    glibc = _catalog()["glibc"]["upstream"]
    for version in glibc["versions"]:
        for debug, directory, suffix in (
            (True, "debug_dir", ""),
            (False, "nodebug_dir", "-nodebug"),
        ):
            result.append(
                Libc(
                    f"glibc-{version}{suffix}",
                    "glibc",
                    version,
                    glibc_features(version),
                    debug=debug,
                    root=paths.LIBCS_DIR / glibc[directory] / version,
                    arch=arch,
                )
            )
    musl = _catalog().get("musl", {}).get("upstream", {})
    for version in musl.get("versions", ()):
        for linkage in ("dynamic", "static"):
            result.append(
                Libc(
                    f"musl-{version}-{linkage}",
                    "musl",
                    version,
                    musl_features(version),
                    root=paths.LIBCS_DIR / musl["dir"] / version,
                    arch=arch,
                    linkage=linkage,
                )
            )
    return tuple(result)


def default_for(target: Target) -> Libc:
    if target.os == "macos":
        return system()
    if target.abi.startswith("musl"):
        return Libc("zig-musl", "musl", linkage="static")
    host = host_target()
    if target.os == host.os and target.arch == host.arch:
        return system()
    return Libc("zig-glibc", "glibc")


def select(
    kind: str,
    features: frozenset[str],
    variants: tuple[str, ...],
    target: Target,
    *,
    include_system: bool = True,
    system_only: bool = False,
    versions: tuple[str, ...] | None = None,
    linkages: tuple[str, ...] = ("dynamic",),
) -> list[tuple[Libc, str | None]]:
    result: list[tuple[Libc, str | None]] = []
    if include_system or system_only:
        for linkage in linkages:
            sys_libc = (
                native_musl(linkage)
                if kind == "musl"
                else dataclasses.replace(system(), linkage=linkage)
            )
            if versions is not None and sys_libc.version not in versions:
                continue
            for variant in variants:
                why = None
                if sys_libc.kind != kind:
                    why = f"the system libc is {sys_libc.kind or 'unknown'}, not {kind}"
                elif missing := features - sys_libc.features:
                    why = f"the system {kind} {sys_libc.version or '(unknown version)'} has no {', '.join(sorted(missing))}"
                elif variant == "debug" and kind == "glibc" and not sys_libc.debug:
                    why = "no debug info for the system glibc (e.g. install libc6-dbg)"
                libc = (
                    sys_libc
                    if variant == "debug"
                    else dataclasses.replace(sys_libc, id=f"{sys_libc.id}-nodebug", debug=False)
                )
                result.append((libc, why))
    if not system_only:
        for libc in catalog():
            if (
                libc.kind != kind
                or libc.linkage not in linkages
                or ("debug" if libc.debug else "nodebug") not in variants
            ):
                continue
            if versions is not None and libc.version not in versions:
                continue
            if target.os != "linux" or target.arch != libc.arch:
                continue
            missing = features - libc.features
            result.append(
                (libc, f"{libc.id} has no {', '.join(sorted(missing))}" if missing else None)
            )
    return result
