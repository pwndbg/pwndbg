# testsnew

A prototype of a new architecture for the dbg tests (the ones that run in both
GDB and LLDB). It lives next to the current tests, and doesn't touch the
`gdb`, `qemu_user` and `qemu_system` groups.

```bash
uv run python -m testsnew                       # GDB, debuggee started by GDB, host target
uv run python -m testsnew -d lldb tcache        # LLDB, the tests matching "tcache"
uv run python -m testsnew --profile process/gdbserver
uv run python -m testsnew --profile process/qemu-user --target riscv64-linux-musl
uv run python -m testsnew --tier pr             # every cell of a CI tier this host can run
uv run python -m testsnew --list                # profiles and tiers, and why a cell can't run here
uv run python -m testsnew --collect-only -d lldb
```

Other options: `-j` (parallel test cases), `-s` (serial), `-p` (post-mortem
pdb, implies `-s`), `-v` (output of every test), `--timeout` (seconds per test
case, scaled by the profile's `timeout_factor`).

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

The kernel and firmware profiles (qemu-system, kgdb, OpenOCD) are listed in
`matrix.toml` but not implemented yet.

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

- Tests are `async def` and run in the debugger. `ctrl` drives it the same way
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
- `@pytest.mark.subject("kernel")`: what the test debugs (a process by default).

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
- `binaries/`: the binary recipes, the builder, and the libc catalog.
- `tests/`: the tests and `conftest.py`, which turns the marks into skips and
  xfails for the cell.
