# testsnew

A prototype runner for process and kernel tests under GDB and LLDB. It lives
alongside the legacy test groups while their cases are migrated.

```bash
uv run python -m testsnew                       # GDB, debuggee started by GDB, host target
uv run python -m testsnew -d lldb tcache        # LLDB, the tests matching "tcache"
uv run python -m testsnew --profile process/gdbserver
uv run python -m testsnew --profile process/qemu-user --target riscv64-linux-musl
uv run --group tests --extra gdb python -m testsnew --profile kernel/qemu --target aarch64-linux
uv run --group tests --extra gdb --extra lldb python -m testsnew -d lldb --profile kernel/qemu --target x86_64-linux
uv run python -m testsnew --tier pr             # every cell of a CI tier this host can run
uv run python -m testsnew --list                # profiles and tiers, and why a cell can't run here
uv run python -m testsnew --collect-only -d lldb
```

Other options: `-j` (parallel test cases), `-s` (serial), `-p` (post-mortem
pdb, implies `-s`), `-v` (output of every test), `--timeout` (seconds per test
case, scaled by the profile's `timeout_factor`).
The kernel profile uses a factor of three: its default limit is 360 seconds,
including the VM boot and command checks.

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

### Kernel tests

List the upstream Linux versions for each architecture under `[linux.aarch64]`
or `[linux.x86_64]` in `kernels.toml`.
For a test marked `@pytest.mark.kernels`, pytest collects one case per version
for the target. For example, `test_kversion[6.1.79]` boots that release and
checks the version printed by Pwndbg. Local runs and the `pr` tier use the same
catalog.

All migrated kernel tests use `@pytest.mark.kernels(variants=True)` to also run
on the arm64 and x86_64 Android Common Kernel images. On x86_64 each upstream
and Android image also runs with five-level paging enabled in the emulated CPU.
The Android entries in `kernels.toml` map the bundle name to the release
reported by the running kernel.
For example, the test IDs include `test_kversion[ack-android13-5.10-lts]`
on arm64 and `test_kversion[6.1.79-la57]` on x86_64.

For a local run, the test ID filter can select two releases from the list.

```bash
uv run --group tests --extra gdb python -m testsnew --profile kernel/qemu --target aarch64-linux '6\.1\.79|6\.6\.18'
```

Each cell needs GDB and the QEMU emulator for its target. The fixtures live in
`tests/binaries/kernel-images/`, alongside the matching `vmlinux-linux-<release>-<arch>` symbols.

| Target | Emulator | Boot image | Root filesystem |
| --- | --- | --- | --- |
| `aarch64-linux` | `qemu-system-aarch64` | `Image-linux-<release>-arm64` | `alpine-arm64.img` |
| `x86_64-linux` | `qemu-system-x86_64` | `bzImage-linux-<release>-x86_64` | `alpine-x86_64.img` |

If a file is missing, each affected case reports a skip with the filename, even
when selected on its own. To fetch the suite's images on Linux, run
`./scripts/download-kernel-images.sh`. To reuse a previously downloaded bundle,
move its `kimages` directory to `tests/binaries/kernel-images` before downloading.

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

The legacy GDB suite uses the same image bundle and keeps its original tests and runner.

CI runs the kernel matrix with both GDB and LLDB for `aarch64-linux` and
`x86_64-linux`, with four parallel cases per cell. Both the regular environment
and the Nix packages run this suite. Before testing, CI runs
`python -m testsnew.binaries.kernel` to fail on missing catalog images rather
than silently skipping them. The legacy QEMU-system runner remains available
for local comparisons.

## Writing a test

```python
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
- `bins.<name>` (`binaries/recipes.py`) is a binary for the cell's target;
  `bins.<name>.on("x86-linux-gnu")` pins a target, `.on(libc=libc)` a libc.
  The runner builds what the test modules refer to (with `zig cc`, into
  `testsnew/build/`) before the debuggers start.
- `@pytest.mark.requires(*capabilities, arch=..., os=...)`: skipped, with the
  reason, in the cells that don't have them.
- `@pytest.mark.known_bug(reason, debugger=..., profile=..., os=..., arch=..., hangs=False)`:
  xfail in the matching cells (skip, if the bug makes the test hang). When the
  bug is fixed, the report lists the test as XPASS.
- `@pytest.mark.libcs(kind="glibc", features={"tcache"}, variants=("debug", "nodebug"))`:
  one test case per libc, passed as the `libc` argument: the host's own libc
  ("system") and the downloaded glibcs of `libcs.toml`
  (`./scripts/download-test-libs.sh glibc`) that fit the target.
- `@pytest.mark.kernels` selects kernel cells and passes each matching image
  from `kernels.toml` as the `kernel` argument. Request the `kernel_guest`
  fixture to boot that image, then call `await ctrl.connect_kernel(kernel_guest)`.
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
- `tests/`: the tests and `conftest.py`, which turns the marks into skips and
  xfails for the cell.
