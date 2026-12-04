"""
The binaries the tests debug, built from the sources in this directory.

Every `<stem>.<arch>.<c|cpp|asm|go>` source gets a default target, `<stem>.<arch>.out`.
`native` sources are built for the host, `x86-64`/`i386`/... ones only on Linux
hosts of that architecture. The binaries that need other flags, sources or
toolchains are declared explicitly below.

To add a test binary, add its source here; declare a target only if the default
one doesn't fit.
"""

from __future__ import annotations

import dataclasses
import os
import re
import shutil
import subprocess
from pathlib import Path

from ..builder import HOST
from ..builder import OUT
from ..builder import OUT_OBJ
from ..builder import SRC
from ..builder import Arg
from ..builder import Expand
from ..builder import Requirement
from ..builder import Step
from ..builder import Target
from ..builder import Tool
from ..builder import file_exists
from ..builder import linux
from ..builder import linux_arch
from ..builder import probe
from ..builder import step
from ..builder import zig

SOURCES_DIR = Path(__file__).resolve().parent
_REPO_ROOT = SOURCES_DIR.parents[2]

# LLDB does not support PLT symbolication with -fcf-protection
CFLAGS = (
    "-Wall",
    "-DDEBUG=1",
    "-ggdb",
    "-O0",
    "-gdwarf-4",
    "-fcf-protection=none",
    "-fno-sanitize=all",
)

# Apple's strip has no --strip-debug; -S removes the debug symbols and keeps the symbol table
STRIP_DEBUG = ("-S",) if HOST.os == "darwin" else ("--strip-debug",)

ARCHES = ("x86-64", "i386", "aarch64")


def _compiles(cc: list[str], *flags: str) -> bool:
    """
    Whether `cc` compiles and links a trivial program with `flags`.
    """
    try:
        result = subprocess.run(
            [*cc, "-x", "c", "-o", os.devnull, "-", *flags],
            input="int main(void){return 0;}",
            capture_output=True,
            text=True,
        )
    except OSError:
        return False
    return result.returncode == 0


@probe
def ia32() -> bool:
    """
    Whether the kernel runs IA-32 binaries (it may be disabled with `ia32_emulation=off` or `CONFIG_IA32=n`).
    """
    if HOST.os != "linux" or HOST.arch != "x86-64":
        return False
    try:
        result = subprocess.run(
            [SOURCES_DIR / "check_ia32.i386.out.hardcoded"], capture_output=True
        )
    except OSError:
        return False
    return result.returncode == 0


@probe
def musl() -> bool:
    """
    Whether musl-gcc compiles and links a program.

    GCC 16's specs add -latomic_asneeded, which musl-gcc can't find (it doesn't
    search /usr/lib), so the link fails even when musl-gcc is installed.
    https://gcc.gnu.org/bugzilla/show_bug.cgi?id=123654
    """
    return shutil.which("musl-gcc") is not None and _compiles(["musl-gcc"])


@probe
def jemalloc() -> list[list[str]] | None:
    """
    The `pkg-config` cflags and libs of jemalloc, if it links statically
    (some distros, e.g. Arch, only ship the shared library).
    """
    if shutil.which("pkg-config") is None:
        return None
    try:
        if subprocess.run(["pkg-config", "--exists", "jemalloc"]).returncode != 0:
            return None
        cflags = subprocess.check_output(["pkg-config", "--cflags", "jemalloc"], text=True).split()
        libs = subprocess.check_output(["pkg-config", "--libs", "jemalloc"], text=True).split()
    except (OSError, subprocess.CalledProcessError):
        return None
    if not _compiles([zig(), "cc"], *cflags, "-Wl,-Bstatic", *libs, "-Wl,-Bdynamic"):
        return None
    return [cflags, libs]


def _needs_musl() -> str | None:
    return None if musl() else "musl-gcc not found, or it can't link"


def _needs_jemalloc() -> str | None:
    return None if jemalloc() else "static jemalloc not found via pkg-config"


def _needs_ia32() -> str | None:
    if HOST.os == "linux" and HOST.arch == "i386":
        return None
    if HOST.os == "linux" and HOST.arch == "x86-64":
        return None if ia32() else "the kernel doesn't run IA-32 binaries"
    return (
        f"needs a Linux i386 host, or x86-64 one that runs IA-32 binaries, the host is {HOST.tag}"
    )


def _arch_requirements(name: str) -> tuple[Requirement, ...]:
    """
    The requirements implied by the `<arch>` in `<stem>.<arch>.out`.
    """
    arch = name.removesuffix(".out").rpartition(".")[2]
    if arch == "i386":
        return (_needs_ia32,)
    if arch in ARCHES:
        return (linux_arch(arch),)
    return ()


def target(
    name: str,
    source: str,
    *steps: Step,
    requires: tuple[Requirement, ...] = (),
    inputs: tuple[Path, ...] = (),
) -> Target:
    return Target(name, source, steps, _arch_requirements(name) + requires, inputs)


def cc(
    name: str,
    source: str,
    *argv: Arg,
    requires: tuple[Requirement, ...] = (),
    inputs: tuple[Path, ...] = (),
) -> Target:
    """
    A target built by `zig cc <argv>`.
    """
    return target(name, source, step(Tool.ZIG_CC, *argv), requires=requires, inputs=inputs)


def _default_target(source: str) -> Target | None:
    match = re.fullmatch(
        r"(?P<stem>.+)\.(?P<arch>native|[a-z0-9-]+)\.(?P<ext>c|cpp|asm|go)", source
    )
    if match is None or (match["arch"] != "native" and match["arch"] not in ARCHES):
        return None
    name = f"{match['stem']}.{match['arch']}.out"
    match match["ext"]:
        case "c":
            return target(name, source, step(Tool.ZIG_CC, *CFLAGS, "-w", "-o", OUT, SRC))
        case "cpp":
            return target(name, source, step(Tool.ZIG_CXX, *CFLAGS, "-std=c++20", "-o", OUT, SRC))
        case "asm":
            return target(
                name,
                source,
                step(Tool.NASM, "-f", "elf64", "-o", OUT_OBJ, SRC),
                step(
                    Tool.LD,
                    "-Ttext",
                    "0x400080",
                    "--section-start",
                    ".note.gnu.property=0x8000000",
                    "-o",
                    OUT,
                    OUT_OBJ,
                ),
            )
        case "go":
            return target(name, source, step(Tool.GO, "build", "-gcflags", "-N -l", "-o", OUT, SRC))
    return None


_JEMALLOC_CFLAGS = Expand(lambda: (jemalloc() or [[], []])[0])
_JEMALLOC_LIBS = Expand(lambda: (jemalloc() or [[], []])[1])

_GLIBC_2_33 = SOURCES_DIR / "glibcs" / "2.33"

_EXPLICIT = [
    # zig links a libc++ that has its own debug info
    target(
        "weird_symbols_nodebug.native.out",
        "weird_symbols.native.cpp",
        step(Tool.ZIG_CXX, *CFLAGS, "-std=c++20", "-o", OUT, SRC),
        step(Tool.STRIP, *STRIP_DEBUG, OUT),
    ),
    cc(
        "crash_simple.native.out",
        "crash_simple.native.c",
        "-O0",
        "-nostdlib",
        "-ffreestanding",
        "-fno-stack-protector",
        "-fno-sanitize=all",
        # Mach-O prefixes C symbols with `_` (so `_start` is `__start`), and its
        # linker looks for `_main` unless told otherwise
        *(("-Wl,-e,__start",) if HOST.os == "darwin" else ()),
        "-o",
        OUT,
        SRC,
    ),
    cc(
        "div_zero.native.out",
        "div_zero.native.c",
        "-g",
        "-ggdb",
        "-O0",
        "-gdwarf-4",
        "-fsanitize-trap=undefined",
        "-Wno-division-by-zero",
        "-o",
        OUT,
        SRC,
    ),
    target(
        "gosample.i386.out",
        "gosample.native.go",
        step(Tool.GO, "build", "-gcflags", "-N -l", "-o", OUT, SRC, env={"GOARCH": "386"}),
    ),
    target(
        "gosample.x86-64.out",
        "gosample.native.go",
        step(Tool.GO, "build", "-gcflags", "-N -l", "-o", OUT, SRC, env={"GOARCH": "amd64"}),
    ),
    cc(
        "heap_bugs.x86-64.out",
        "heap_bugs.x86-64.c",
        *CFLAGS,
        "-Wno-int-to-pointer-cast",
        "-Wno-int-conversion",
        "-Wno-unused-variable",
        "-target",
        "x86_64-linux-gnu.2.33",
        f"-Wl,-rpath={_GLIBC_2_33}",
        f"-Wl,--dynamic-linker={_GLIBC_2_33}/ld-linux-x86-64.so.2",
        "-o",
        OUT,
        SRC,
        inputs=(_GLIBC_2_33 / "ld-linux-x86-64.so.2",),
    ),
    # -pthread -lpthread because of https://sourceware.org/bugzilla/show_bug.cgi?id=24548 on CI
    cc(
        "heap_vis.native.out",
        "heap_vis.native.c",
        *CFLAGS,
        "-g",
        "-O0",
        "-Wno-nonnull",
        "-o",
        OUT,
        SRC,
        "-pthread",
        "-lpthread",
    ),
    cc(
        "heap_malloc_chunk.native.out",
        "heap_malloc_chunk.native.c",
        *CFLAGS,
        "-g",
        "-O0",
        "-Wno-nonnull",
        "-Wno-unused-result",
        "-o",
        OUT,
        SRC,
        "-pthread",
        "-lpthread",
    ),
    target(
        "heap_find_fake_fast.native.out",
        "heap_find_fake_fast.native.c",
        step(Tool.CC, *CFLAGS, "-w", "-o", OUT, SRC, "-pthread", "-lpthread"),
    ),
    *(
        cc(
            f"{stem}.native.out",
            f"{stem}.native.c",
            "-g",
            "-O0",
            "-Wno-nonnull",
            "-Wno-unused-result",
            _JEMALLOC_CFLAGS,
            "-o",
            OUT,
            SRC,
            "-Wl,-Bstatic",
            _JEMALLOC_LIBS,
            "-Wl,-Bdynamic",
            "-lpthread",
            "-lm",
            "-lstdc++",
            "-pthread",
            "-ldl",
            requires=(_needs_jemalloc,),
        )
        for stem in ("heap_jemalloc_extent_info", "heap_jemalloc_heap")
    ),
    target(
        "heap_musl_dyn.native.out",
        "heap_musl.native.c",
        step(Tool.MUSL_CC, "-g3", "-O0", "-o", OUT, SRC),
        requires=(_needs_musl,),
    ),
    # Ideally this would be stripped, so that the mallocng commands are tested on
    # a musl with no symbols, but that also makes it very hard to write the tests.
    target(
        "heap_musl_static.native.out",
        "heap_musl.native.c",
        step(Tool.MUSL_CC, "-g3", "-O0", "-static", "-o", OUT, SRC),
        requires=(_needs_musl,),
    ),
    # The same with the debug info stripped (keeping the symbol table), for the musl
    # detection test, so that has_debug_info() is False on every distro (with -g3,
    # struct __ptcb is in the debug info on Fedora 43, but not on other distros).
    target(
        "heap_musl_static_stripped.native.out",
        "heap_musl.native.c",
        step(Tool.MUSL_CC, "-g3", "-O0", "-static", "-o", OUT, SRC),
        step(Tool.STRIP, *STRIP_DEBUG, OUT),
        requires=(_needs_musl,),
    ),
    cc(
        "multiple_threads.native.out",
        "multiple_threads.native.c",
        "-g",
        "-O0",
        "-o",
        OUT,
        SRC,
        "-pthread",
        "-lpthread",
    ),
    cc("tls.x86-64.out", "tls.x86-64.c", *CFLAGS, "-target", "x86_64-linux-gnu", "-o", OUT, SRC),
    cc("tls.i386.out", "tls.i386.c", *CFLAGS, "-target", "x86-linux-gnu", "-o", OUT, SRC),
    cc(
        "issue_1565.native.out",
        "issue_1565.native.c",
        "-g",
        "-O0",
        "-o",
        OUT,
        SRC,
        "-pthread",
        "-lpthread",
    ),
    # TODO: Link against a specific GLIBC version >= 2.26
    cc(
        "initialized_heap_big.i386.out",
        "initialized_heap.native.c",
        *CFLAGS,
        "-target",
        "x86-linux-gnu",
        "-o",
        OUT,
        SRC,
    ),
    # TODO: Link against a specific GLIBC version.
    cc(
        "initialized_heap.x86-64.out",
        "initialized_heap.native.c",
        *CFLAGS,
        "-target",
        "x86_64-linux-gnu",
        "-o",
        OUT,
        SRC,
    ),
    cc(
        "onegadget.x86-64.out",
        "onegadget.native.c",
        *CFLAGS,
        "-target",
        "x86_64-linux-gnu",
        "-o",
        OUT,
        SRC,
    ),
    cc(
        "onegadget.i386.out",
        "onegadget.native.c",
        *CFLAGS,
        "-target",
        "x86-linux-gnu",
        "-o",
        OUT,
        SRC,
    ),
    cc("linked_lists.native.out", "linked-lists.native.c", "-fpie", "-g", "-o", OUT, SRC),
    cc(
        "reference_bin_plt_pie_no_relro.x86-64.out",
        "reference-binary-plt.native.c",
        "-target",
        "x86_64-linux-gnu",
        "-g",
        "-O0",
        "-Wl,-z,lazy",
        "-Wl,-z,norelro",
        "-fpie",
        "-o",
        OUT,
        SRC,
    ),
    cc(
        "reference_bin_plt_no_pie_no_relro.i386.out",
        "reference-binary-plt.native.c",
        "-target",
        "x86-linux-gnu",
        "-g",
        "-O0",
        "-Wl,-z,lazy",
        "-Wl,-z,norelro",
        "-no-pie",
        "-fno-pie",
        "-o",
        OUT,
        SRC,
    ),
    cc("reference_bin_pie.native.out", "reference-binary.native.c", "-fpie", "-o", OUT, SRC),
    cc("reference_bin_nopie.native.out", "reference-binary.native.c", "-fno-pie", "-o", OUT, SRC),
    cc(
        "reference_bin_nopie.i386.out",
        "reference-binary.native.c",
        "-fno-pie",
        "-target",
        "x86-linux-gnu",
        "-o",
        OUT,
        SRC,
    ),
    cc(
        "static_ifunc.native.out",
        "static_ifunc.native.c",
        "-static",
        "-no-pie",
        "-fno-pie",
        "-nostdlib",
        "-o",
        OUT,
        SRC,
    ),
    cc(
        "canary.x86-64.out",
        "canary.x86-64.c",
        *CFLAGS,
        "-target",
        "x86_64-linux-gnu",
        "-o",
        OUT,
        SRC,
    ),
    cc("canary.i386.out", "canary.i386.c", *CFLAGS, "-target", "x86-linux-gnu", "-o", OUT, SRC),
    target(
        "exithandlers.native.out",
        "exithandlers.native.c",
        step(Tool.CC, *CFLAGS, "-w", "-o", OUT, SRC, "-pthread", "-lpthread"),
    ),
]

# Native binaries that only build (or only make sense) on Linux.
_LINUX_ONLY = {
    "exithandlers.native.out": "it includes <malloc.h>",
    "heap_bins.native.out": "it includes <malloc.h>",
    "heap_find_fake_fast.native.out": "a glibc heap test, built with the system gcc",
    "heap_glibc2.43.native.out": "it includes <malloc.h>",
    "reference-binary-netlink.native.out": "it includes <linux/netlink.h>",
    "static_ifunc.native.out": "it links statically",
}


def _dockerfile_versions(libc: str) -> list[str]:
    """
    The versions of the `build-<version>` stages in Dockerfile.<libc>-test-libs (the source of truth).
    """
    dockerfile = _REPO_ROOT / f"Dockerfile.{libc}-test-libs"
    versions = re.findall(r"(?m)^FROM base-builder AS build-([0-9][0-9.]*)", dockerfile.read_text())
    assert versions, f"no 'FROM base-builder AS build-<version>' stages in {dockerfile}"
    return versions


GLIBC_VERSIONS = _dockerfile_versions("glibc")
MUSL_VERSIONS = _dockerfile_versions("musl")

# Binaries built against every downloaded glibc version (scripts/download-test-libs.sh glibc).
GLIBC_VERSION_STEMS = (
    "heap_malloc_chunk",
    "heap_malloc_chunk_dump",
    "heap_bins",
    "heap_find_fake_fast",
)
# ... and against the stripped copy of every glibc version.
GLIBC_NODEBUG_VERSION_STEMS = ("heap_malloc_chunk",)
# Binaries built against every downloaded musl version (scripts/download-test-libs.sh musl).
MUSL_VERSION_STEMS = ("heap_musl",)
# The first version with mallocng, the oldest one the binaries are linked statically against.
MUSL_MALLOCNG_MIN = (1, 2, 1)

_ZIG_LIBC_TARGET, _GLIBC_LD = {
    "aarch64": ("aarch64-linux-gnu", "ld-linux-aarch64.so.1"),
}.get(HOST.arch, ("x86_64-linux-gnu", "ld-linux-x86-64.so.2"))
_MUSL_LD = "ld-musl-aarch64.so.1" if HOST.arch == "aarch64" else "ld-musl-x86_64.so.1"


def _downloaded(path: Path, libc: str) -> Requirement:
    libs_dir, version = path.relative_to(SOURCES_DIR).parts[:2]
    return file_exists(
        path,
        f"{libs_dir}/{version} isn't downloaded (./scripts/download-test-libs.sh {libc})",
    )


def _glibc_target(stem: str, version: str, libs: str, suffix: str) -> Target:
    libdir = SOURCES_DIR / libs / version
    ld = libdir / _GLIBC_LD
    return cc(
        f"{stem}.glibc-{version}{suffix}.out",
        f"{stem}.native.c",
        *CFLAGS,
        "-w",
        "-target",
        f"{_ZIG_LIBC_TARGET}.{version}",
        f"-Wl,-rpath={libdir}",
        f"-Wl,--dynamic-linker={ld}",
        "-o",
        OUT,
        SRC,
        "-pthread",
        "-lpthread",
        requires=(linux_arch("x86-64", "aarch64"), _downloaded(ld, "glibc")),
        inputs=(ld,),
    )


def _musl_targets(stem: str, version: str) -> list[Target]:
    musl_dir = SOURCES_DIR / "musls" / version
    lib = musl_dir / "lib"
    crt_begin = (str(lib / "crt1.o"), str(lib / "crti.o"))
    crt_end = str(lib / "crtn.o")
    crts = (lib / "crt1.o", lib / "crti.o", lib / "crtn.o")
    old = tuple(int(part) for part in version.split(".")) < MUSL_MALLOCNG_MIN

    def no_static_build() -> str | None:
        return (
            f"musl {version} has no mallocng, so the binary isn't linked statically"
            if old
            else None
        )

    return [
        cc(
            f"{stem}.musl-{version}-static.out",
            f"{stem}.native.c",
            *CFLAGS,
            "-static",
            "-no-pie",
            "-fno-pie",
            "-nostdlibinc",
            "-nostdlib",
            "-isystem",
            str(musl_dir / "include"),
            "-Wl,-u,__libc_version",
            "-o",
            OUT,
            *crt_begin,
            SRC,
            str(lib / "libc.a"),
            crt_end,
            requires=(
                linux_arch("x86-64", "aarch64"),
                no_static_build,
                _downloaded(lib / "libc.a", "musl"),
            ),
            inputs=(lib / "libc.a", *crts),
        ),
        cc(
            f"{stem}.musl-{version}-dynamic.out",
            f"{stem}.native.c",
            *CFLAGS,
            "-no-pie",
            "-fno-pie",
            "-nostdlibinc",
            "-nostdlib",
            "-isystem",
            str(musl_dir / "include"),
            f'-DMUSL_DYNAMIC_INTERP="{lib / _MUSL_LD}"',
            f"-Wl,-rpath={lib}",
            "-o",
            OUT,
            *crt_begin,
            SRC,
            str(lib / "libc.so"),
            crt_end,
            requires=(linux_arch("x86-64"), _downloaded(lib / "libc.a", "musl")),
            inputs=(lib / "libc.so", *crts),
        ),
    ]


def _all_targets() -> dict[str, Target]:
    targets: dict[str, Target] = {}
    for source in sorted(os.listdir(SOURCES_DIR)):
        default = _default_target(source)
        if default is not None:
            targets[default.name] = default
    for explicit in _EXPLICIT:
        targets[explicit.name] = explicit
    for stem in GLIBC_VERSION_STEMS:
        for version in GLIBC_VERSIONS:
            t = _glibc_target(stem, version, "glibcs", "")
            targets[t.name] = t
    for stem in GLIBC_NODEBUG_VERSION_STEMS:
        for version in GLIBC_VERSIONS:
            t = _glibc_target(stem, version, "glibcs-nodebug", "-nodebug")
            targets[t.name] = t
    for stem in MUSL_VERSION_STEMS:
        for version in MUSL_VERSIONS:
            for t in _musl_targets(stem, version):
                targets[t.name] = t
    for name, why in _LINUX_ONLY.items():
        targets[name] = dataclasses.replace(
            targets[name], requires=(linux(why), *targets[name].requires)
        )
    return targets


TARGETS = _all_targets()
