"""
The libcs a process test can run against: the host's own one ("system"), the
ones of testsnew/libcs.toml, and the ones zig bundles for foreign targets.
"""

from __future__ import annotations

import dataclasses
import functools
import tomllib
from pathlib import Path

from ..harness import paths
from ..harness import probes
from ..harness.model import Target
from ..harness.model import host_target

LIBCS_TOML = paths.TESTSNEW / "libcs.toml"

_GLIBC_LD = {"x86_64": "ld-linux-x86-64.so.2", "aarch64": "ld-linux-aarch64.so.1"}


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


@dataclasses.dataclass(frozen=True)
class Libc:
    id: str
    "Stable across machines, it ends up in the test IDs: `system`, `glibc-2.35-nodebug`, ..."
    kind: str
    "`glibc`, `musl`, `libsystem`"
    version: str = ""
    features: frozenset[str] = frozenset()
    debug: bool = True
    "Whether the libc has debug info."
    root: Path | None = None
    "The directory of a downloaded libc (`ld.so` and `libc.so.6`), None for the system's or zig's."
    arch: str = ""
    "The architecture a downloaded libc is built for."
    system: bool = False
    "Whether it's the host's own libc (with or without its debug info)."

    def __str__(self) -> str:
        return self.id

    @property
    def build_dir_name(self) -> str:
        """
        The binaries against the system libc are the same with and without its
        debug info (the debugger just doesn't load it), the downloaded ones differ.
        """
        return "system" if self.system else self.id

    def unavailable_reason(self, target: Target) -> str | None:
        """
        Why a binary for `target` can't be built and run against this libc.
        """
        host = host_target()
        if self.system:
            if (target.os, target.arch, target.abi) != (host.os, host.arch, host.abi):
                return f"the system libc is for {host}, not {target}"
            if not self.kind:
                return "the system libc wasn't detected"
            return None
        if self.root is not None:
            if target.os != "linux" or self.arch != target.arch:
                return f"{self.id} is for {self.arch}-linux, not {target}"
            if not (self.root / _GLIBC_LD.get(self.arch, "?")).exists():
                return f"{self.root.relative_to(paths.REPO_ROOT)} isn't downloaded (./scripts/download-test-libs.sh {self.kind})"
        return None

    def zig_target(self, target: Target) -> str:
        if self.kind == "glibc" and self.root is not None:
            return f"{target.arch}-linux-gnu.{self.version}"
        return target.triple

    def link_flags(self) -> tuple[str, ...]:
        """
        Makes the binary load this libc at runtime, instead of the system's.
        """
        if self.kind == "glibc" and self.root is not None:
            ld = self.root / _GLIBC_LD.get(self.arch, "ld.so")
            return (f"-Wl,-rpath={self.root}", f"-Wl,--dynamic-linker={ld}")
        if self.kind == "musl":
            return ("-static",)
        return ()

    def inputs(self) -> tuple[Path, ...]:
        if self.root is None:
            return ()
        return (self.root / _GLIBC_LD.get(self.arch, "ld.so"),)


@functools.cache
def _catalog() -> dict[str, object]:
    with open(LIBCS_TOML, "rb") as f:
        return tomllib.load(f)


def glibc_features(version: str) -> frozenset[str]:
    first = _catalog()["glibc"]["features"]  # type: ignore[index]
    return frozenset(
        feature
        for feature, since in first.items()
        if _version_tuple(version) >= _version_tuple(since)
    )


@functools.cache
def system() -> Libc:
    detected = probes.system_libc()
    host = host_target()
    if host.os == "macos":
        return Libc("system", "libsystem", system=True)
    if detected is None:
        return Libc("system", "", system=True)
    kind, version = detected["kind"], detected["version"]
    features = glibc_features(version) if kind == "glibc" else frozenset()
    return Libc("system", kind, version, features, debug=bool(detected["debug_info"]), system=True)


@functools.cache
def catalog() -> tuple[Libc, ...]:
    """
    The downloadable glibcs, for the host's architecture (that's what the
    test-libs images ship).
    """
    upstream = _catalog()["glibc"]["upstream"]  # type: ignore[index]
    arch = host_target().arch
    libcs = []
    for version in upstream["versions"]:
        features = glibc_features(version)
        libcs.append(
            Libc(
                f"glibc-{version}",
                "glibc",
                version,
                features,
                debug=True,
                root=paths.REPO_ROOT / upstream["debug_dir"] / version,
                arch=arch,
            )
        )
        libcs.append(
            Libc(
                f"glibc-{version}-nodebug",
                "glibc",
                version,
                features,
                debug=False,
                root=paths.REPO_ROOT / upstream["nodebug_dir"] / version,
                arch=arch,
            )
        )
    return tuple(libcs)


def default_for(target: Target) -> Libc:
    """
    The libc a binary for `target` uses when the test doesn't pick one.
    """
    if target.os == "macos":
        return system()
    if target.abi == "musl":
        return Libc("zig-musl", "musl", features=frozenset())
    host = host_target()
    if target.os == host.os and target.arch == host.arch:
        return system()
    return Libc("zig-glibc", "glibc")


def select(
    kind: str, features: frozenset[str], variants: tuple[str, ...], target: Target
) -> list[tuple[Libc, str | None]]:
    """
    The libcs of a `libcs` mark for a target, each with why it doesn't fit
    (None if it does). The system libc is always there, so that the test is
    reported as skipped rather than missing; the downloaded libcs for other
    targets are left out.
    """
    result: list[tuple[Libc, str | None]] = []
    sys_libc = system()
    for variant in variants:
        why: str | None = None
        if sys_libc.kind != kind:
            why = f"the system libc is {sys_libc.kind or 'unknown'}, not {kind}"
        elif missing := features - sys_libc.features:
            why = f"the system {kind} {sys_libc.version} has no {', '.join(sorted(missing))}"
        elif variant == "debug" and not sys_libc.debug:
            why = f"no debug info for the system {kind} (e.g. install libc6-dbg)"
        libc = (
            sys_libc if variant == "debug" else dataclasses.replace(sys_libc, id="system-nodebug")
        )
        result.append((libc, why))
    for libc in catalog():
        if libc.kind != kind or ("debug" if libc.debug else "nodebug") not in variants:
            continue
        if target.os != "linux" or target.arch != libc.arch:
            continue
        missing = features - libc.features
        result.append((libc, f"{libc.id} has no {', '.join(sorted(missing))}" if missing else None))
    return result
