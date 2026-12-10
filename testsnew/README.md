# testsnew

The runner for all debugger tests: native and remote processes, architecture-specific
QEMU-user cases, and Linux kernels under GDB and LLDB. Debugger-independent unit
tests live in `testsnew/unit_tests/` and run with `./unit-tests.sh`.

```bash
./tests.sh -d gdb                 # GDB, debuggee started by GDB, host target
./tests.sh -d lldb tcache         # LLDB, the tests matching "tcache"
./tests.sh -d gdb --profile process/gdbserver
./tests.sh -d gdb --profile process/qemu-user --target riscv64-linux-musl
./tests.sh -d gdb --profile kernel/qemu --target aarch64-linux
./tests.sh -d lldb --profile kernel/qemu --target x86_64-linux
./tests.sh --tier pr              # every cell of a CI tier this host can run
./tests.sh --tier qemu-user -j 4 'test_qemu_'
./tests.sh --list                 # profiles and tiers, and why a cell can't run here
./tests.sh --collect-only -d lldb
```

Select a debugger with `-d gdb` or `-d lldb` for a single matrix cell.
`--tier` selects debuggers from the matrix. `--list` needs no debugger selection.

`tests.sh` runs from the repository root and automatically enables the `tests`
dependency group through uv. If you need packaged debuggers, install them with
`uv sync --group tests --extra gdb --extra lldb`.
Set `TESTSNEW_PYTHON` to use an already prepared Python environment, as in CI.
Relative interpreter paths are resolved from the repository root.
`python -m testsnew` remains available as an equivalent entry point.

Other options: `-j` (parallel test cases), `-s` (serial), `-p` (post-mortem
pdb, implies `-s`), `-v` (output of every test), `--timeout` (seconds per test
case, scaled by the profile's `timeout_factor`).
The kernel profile uses a factor of three: its default limit is 360 seconds,
including the VM boot and command checks.

Use `./tests.sh -d gdb --coverage` (also `-c` or `--cov`) to measure Python code
executed by the selected debugger tests. Each test process writes its data under
`.cov/`. Run `uv run --group tests coverage combine` and
`uv run --group tests coverage report` to combine and report the results.

On GNU/Linux, collection builds and runs a cached native libc probe with the
fixture toolchain. This includes `--collect-only`: the probe identifies the libc
that native fixtures load, which can differ from the runner's libc under Nix.

## The matrix

A test runs in a *cell*: a debugger x a target x a profile.

- **debugger**: `gdb` or `lldb`.
- **target**: what the debuggee is built for, as a zig triple
  (`aarch64-linux-gnu`, `x86-linux-gnu`, `riscv64-linux-musl`, `aarch64-macos`).
  By default, the host's.
- **profile** (`matrix.toml`): how the debuggee runs (`launcher`), how the
  debugger reaches it (`connection`: `direct`, `gdbserver`, `lldb-server`,
  `debugserver`, the gdbstub of qemu-user, ...), and what that combination can
  do (`capabilities`: `procfs`, `threads`, `attach`, `core`, `remote`, ...).

### Shared debugger tests

The 244 test functions from the former 59 shared debugger modules now live
here. Test function names are preserved, except
`test_next_command_doesnt_freeze_crashed_binary`, which was already in
`test_process_features.py`. The tests use no legacy runner or helper imports.
Program sources remain in `testsnew/fixtures/programs`; the migrated DBG, GDB and
QEMU-system test copies are removed, along with the legacy runner. Former GDB-specific tests use
`@pytest.mark.requires("debugger:gdb")`. Tests that start separate native GDB
sessions or manage local core files also require the `direct` capability, so
other matrix profiles do not claim to exercise those local sessions.

```bash
./tests.sh -d gdb -j 4 --profile process/direct
./tests.sh -j 4 -d lldb --profile process/direct
./tests.sh -d gdb 'test_command_search|test_command_plist'
```

Capabilities and architecture requirements replace implicit skips caused by
missing old build outputs. For example, NASM instruction snapshots require
x86-64 Linux, Unix socket peer discovery needs a local process, and tests
which create real `search --asmbp` breakpoints currently require GDB.

For x86-64 NASM fixtures on an ARM Linux host, install `nasm` and
`binutils-x86-64-linux-gnu`; stripping foreign ELF fixtures also needs
`llvm-strip`. Dynamic QEMU-user fixtures need a matching target sysroot:
set `QEMU_LD_PREFIX=/path/to/sysroot` for both QEMU's loader and LLDB's symbol
lookup. LLDB's missing remote memory maps remain tracked in #2631.

Download allocator fixtures with `./scripts/download-test-libs.sh glibc` and
`./scripts/download-test-libs.sh musl` into `testsnew/fixtures/libcs/`. Glibc cases
include debug and stripped variants where appropriate; musl cases select dynamic
or static linkage.
Install the system libc's debug package (e.g. `libc6-dbg`) for tests of its
allocator internals. Missing libraries or optional compilers produce explicit
skips; compilation errors remain failures. Go, NASM, native musl and static
jemalloc fixtures use their respective toolchains in addition to Zig.

### Architecture-specific QEMU-user tests

`test_qemu_*.py` contains all 65 functions from the former QEMU-user suite,
including instruction snapshots, branch and syscall annotations, ARM/Thumb
transitions, memory reads and stack canaries. These existing tests explicitly
require GDB and the `qemu-user` capability. Shared process tests remain usable
with either debugger on the same profile.

The `qemu-user` tier selects 12 guest targets: AArch64 in both byte orders, ARM,
RISC-V 32/64, MIPS and MIPSel, MIPS64el, LoongArch64, s390x, PowerPC64le and SPARC64.
Install the corresponding QEMU-user emulators and Zig. The runner builds inline
`Assembly` fixtures for the cell's architecture with the old freestanding layout;
C fixture sources share `testsnew/fixtures/programs` with the native fixtures
and use binary recipes.
There is no separate Makefile or legacy test launcher.
The snapshot modules use the `manual_context` fixture: automatic context output
is disabled, and each test explicitly renders the context it checks. This keeps
the initial disassembly history the same as in the original suite.

```bash
./tests.sh --tier qemu-user -j 4 'test_qemu_'
./tests.sh -d gdb --profile process/qemu-user --target arm-linux-musleabihf test_qemu_arm
```

### Kernel tests

Declare each upstream Linux or Android Common Kernel image in `kernels.toml`
with the same fields:

```toml
[[images]]
bundle = "linux-6.6.18"
release = "6.6.18"
arches = ["aarch64", "x86_64"]

[[images]]
bundle = "ack-android13-5.10-lts"
release = "5.10.209-g20a2cc181f16"
arches = ["aarch64", "x86_64"]

[variants.x86_64]
la57 = true
```

`bundle` identifies the downloaded files; `release` is the expected `UTS_RELEASE`
reported by the kernel, including any suffix. `arches` lists the target architectures
that have that image. To add an image, add an `[[images]]` entry and provide its boot
image and `vmlinux` symbols for each listed architecture.

A plain `@pytest.mark.kernels` collects the full catalog for the target,
including Android images and configured CPU variants. Local runs and the `pr`
tier use the same catalog. The optional `[variants.x86_64]` section enables an
additional run of every x86_64 image with LA57 (five-level paging); CPU settings
are separate from image metadata.

Test IDs use the bundle name with a leading `linux-` removed. Examples include
`test_kversion[6.6.18]`, `test_kversion[ack-android13-5.10-lts]` and, on x86_64,
`test_kversion[6.6.18-la57]`. The version test checks the release declared in
the catalog against Pwndbg's output.

For a local run, the test ID filter can select two releases from the list.

```bash
./tests.sh -d gdb --profile kernel/qemu --target aarch64-linux '6\.1\.79|6\.6\.18'
```

Each cell needs GDB and the QEMU emulator for its target. The fixtures live in
`testsnew/fixtures/kernel-images/`, alongside the matching `vmlinux-<bundle>-<arch>` symbols.

| Target | Emulator | Boot image | Root filesystem |
| --- | --- | --- | --- |
| `aarch64-linux` | `qemu-system-aarch64` | `Image-<bundle>-arm64` | `alpine-arm64.img` |
| `x86_64-linux` | `qemu-system-x86_64` | `bzImage-<bundle>-x86_64` | `alpine-x86_64.img` |

If a file is missing, each affected case reports a skip with the filename, even
when selected on its own. To fetch the suite's images on Linux, run
`./scripts/download-kernel-images.sh`. To reuse a previously downloaded bundle,
move its `kimages` directory to `testsnew/fixtures/kernel-images` before downloading.

Each run boots a fresh VM with software emulation and a temporary disk overlay.
A separate GDB process stops the guest at `rest_init`. The selected debugger
(GDB or LLDB) loads the matching `vmlinux` symbols and runs one test per boot.
The task test continues to `finalize_exec` for PID 1, so it checks a real user
task and its console file descriptors with `kfile`.
The fixture passes `nokaslr` to each guest, so the current matrix covers a
fixed kernel address layout. Testing with KASLR enabled requires a separate run.
The 22 active tests and two previously commented MSR tests from the QEMU-system
suite use the same controller API under GDB and LLDB. The MSR read/write cases
are collected but skipped with `known_bug(..., hangs=True)` because
`exec_shellcode` can deadlock.

| Module | Coverage |
| --- | --- |
| `test_kernel.py` | Configuration, logs, version, CPUs, stack, registers, modules, slab list and disabled MSR read/write |
| `test_kernel_tasks.py` | Syscalls, tasks, current task, kernel stack, namespaces and files |
| `test_kernel_allocators.py` | Slab cache details, object membership, buddy lookup and filters |
| `test_kernel_memory.py` | Memory maps, page walking, address translations, kernel base and kallsyms |

Pass `test_kdmesg` as the filter to check the boot log on every release, or
`test_kernel` to select all four modules. Test bodies import Pwndbg after the
controller connects to the guest, so collection also works outside a debugger.

On images without DWARF, commands requiring additional type information report
`XFAIL` for LLDB's unimplemented `add_symbol_file`. The tests still execute,
other exceptions fail normally, and a successful run reports `XPASS`.

CI runs the kernel matrix with both GDB and LLDB for `aarch64-linux` and
`x86_64-linux`, with four parallel cases per cell. Both the regular environment
and the Nix packages run this suite. Before testing, CI runs
`python -m testsnew.binaries.kernel` to fail on missing catalog images rather
than silently skipping them.

## Writing a test

Run the debugger-independent collector and probe checks with
`uv run --group tests python -m pytest -q testsnew/checks`. CI also checks
this directory with Ruff and strict mypy.

```python
from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to


@pytest.mark.requires("procfs")
@pytest.mark.known_bug("why it fails", debugger="lldb", os="macos")
async def test_something(ctrl: Controller) -> None:
    await launch_to(ctrl, bins.reference_binary, "break_here")
    out = await ctrl.execute_and_capture("procinfo")
    assert "pid" in out
```

- Process tests are `async def` and run in the debugger. `ctrl` drives it the same way
  in every cell; the Pwndbg API (`pwndbg.aglib`, ...) is importable in the test.
- `Assembly(name, source)` from `testsnew.binaries` declares an inline assembly
  fixture at module scope. The runner builds it before the debugger starts;
  `await ctrl.launch(program)` runs it for the current target. See the
  [inline assembly example](../docs/contributing/writing-tests.md#qemu-tests).
- `bins.<name>` (exported by `binaries/bins.py`) is a binary for the cell's target;
  `bins.<name>.on("x86-linux-gnu")` pins a target, `.on(libc=libc)` a libc.
  Recipes are grouped in `binaries/*recipes.py`. The runner builds the fixtures
  referenced by a case and its helpers into `testsnew/build/` before starting
  the debugger. Explicit executable parameters retain their target and libc.
- `@pytest.mark.requires(*capabilities, arch=..., os=...)`: skipped, with the
  reason, in the cells that don't have them.
- `@pytest.mark.known_bug(reason, debugger=..., profile=..., os=..., arch=..., hangs=False)`:
  xfail in the matching cells (skip, if the bug makes the test hang). When the
  bug is fixed, the report lists the test as XPASS.
- `@pytest.mark.libcs(kind="glibc", features={"tcache"}, variants=("debug", "nodebug"))`:
  one test case per libc, passed as the `libc` argument: the host's own libc
  ("system") and the downloaded glibcs of `libcs.toml`
  (`./scripts/download-test-libs.sh glibc`) that fit the target.
  Use `kind="musl", linkages=("dynamic", "static")` for both musl link modes;
  `features={"mallocng"}` requires musl 1.2.1 or later. `versions=("2.43",)`,
  `include_system=False` and `system_only=True` select narrower catalogs.
- `@pytest.mark.kernels` selects kernel cells and collects all matching images
  and CPU variants from `kernels.toml`, passed as the `kernel` argument. Request
  the `kernel_guest` fixture to boot that image, then call
  `await ctrl.connect_kernel(kernel_guest)`.
- Use `@pytest.mark.subject("kernel")` for a kernel test that does not take a
  catalog image. Unmarked tests run in process cells.

## How a test case runs

1. The runner collects the tests of the cell in its own process (the cell is
   passed in `TESTSNEW_CELL`), so the skips are known before any debugger
   starts, and finds the binaries the test modules refer to.
2. It builds the missing binaries (in parallel, cached by their commands,
   sources and toolchain).
3. For each test case it starts a debugger (`pwndbg`, or
   `python -m testsnew.debugger.lldb_launcher`) in a new process group. The
   debugger runs that one test with pytest, and the `outcome` plugin writes
   the result to a JSON file.
4. If the debugger doesn't exit in time, the runner kills the process group,
   with any debug servers and emulators the test started.

## Layout

- `harness/`: the runner side: the matrix model (`model.py`, `profiles.py`),
  host probes, collection, the runner.
- `debugger/`: the debugger side: the controllers of GDB and LLDB, and the
  debug servers they connect to.
- `binaries/`: the binary recipes, the builder, and the libc and kernel catalogs.
- `fixtures/programs/`: C, assembly and other source fixtures, shared across targets.
- `fixtures/libcs/`: downloaded `glibcs/`, `glibcs-nodebug/` and `musls/`; only
  the pinned glibc 2.33 fixture is committed.
- `fixtures/kernel-images/`: downloaded kernel images and root filesystems.
- `tests/`: the tests and `conftest.py`, which turns the marks into skips and
  xfails for the cell.
