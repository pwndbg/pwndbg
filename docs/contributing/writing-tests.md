# Writing Tests

## Overview

!!! note
    This is written under the assumption you already know how to [run the tests](../contributing/index.md#running-tests).

In Pwndbg we have four types of tests: extensive (mostly x86_64) userspace tests, cross-architecture tests, linux kernel tests
and unit-tests. They are all located in subdirectories of [`./tests`](https://github.com/pwndbg/pwndbg/tree/dev/tests).

The **userspace tests** encompass most of the Pwndbg testing suite. If your tests do not belong in any of the other
categories, they should go here. We run the same tests under both GDB and LLDB, and thus they use an abstraction layer to
perform stuff like "set a breakpoint" or "continue execution". They are located in the [`./tests/library/dbg`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/dbg) directory and can be run with `./tests.sh --driver gdb --group dbg` and `./tests.sh -d lldb -g dbg`.

These tests are also run on an aarch64 host in the Pwndbg CI, so most of them should be architecture agnostic.

The tests which are run with `--group gdb` (in [`./tests/library/gdb`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/gdb))
are legacy code. No new tests should go here, all of these tests should be ported to `./tests/library/dbg` eventually. If you implement
some GDB-only functionality, put it in `./tests/library/dbg` and gate it behind something like this:
```python
if pwndbg.dbg.name() != DebuggerType.GDB:
    pytest.skip("track-heap hooks a GDB-only event (inferior_call_post)")
    return
```

The **cross-architecture tests** are run using qemu-user emulation. They test architecture-specific logic and
are located in the [`./tests/library/qemu_user`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/qemu_user)
directory. They can be run with `./tests.sh -d gdb -g cross-arch-user`.

The **linux kernel tests** are run using qemu-system emulation. They are located in the
[`./tests/library/qemu_system`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/qemu_system)
directory and run for a variety kernel configurations and architectures.

The **unit tests** are not run from within a debugger, but rather directly with pytest. They are located
in the [`./tests/unit_tests/`](https://github.com/pwndbg/pwndbg/tree/dev/tests/unit_tests)
directory.

Here are the options supported by `./tests.sh` which you can get by running `./tests.sh --help`.
```
usage: tests.py [-h] -g {gdb,lldb,dbg,cross-arch-user} -d {gdb,lldb} [-p] [-c] [-v] [-s] [--nix] [--collect-only] [--clean] [test_name_filter]

Run tests.

positional arguments:
  test_name_filter      run only tests that match the regex

options:
  -h, --help            show this help message and exit
  -g {gdb,lldb,dbg,cross-arch-user}, --group {gdb,lldb,dbg,cross-arch-user}
  -d {gdb,lldb}, --driver {gdb,lldb}
  -p, --pdb             enable pdb (Python debugger) post mortem debugger on failed tests
  -c, --cov             enable codecov
  -v, --verbose         display all test output instead of just failing test output
  -s, --serial          run tests one at a time instead of in parallel
  --nix                 run tests using built for nix environment
  --collect-only        only show the output of test collection, don't run any tests
  --clean               clean (delete) all the test binaries
```
## Writing tests

Write shared GDB and LLDB tests as `async def test_…` functions in `tests/library/dbg/tests/`. The [pytest hook](https://github.com/pwndbg/pwndbg/blob/dev/tests/library/conftest.py) runs each async test in an isolated debugger session. Add a `ctrl: Controller` parameter when you need to control the debugger. You can also request regular pytest fixtures such as `tmp_path`.

Use `await ctrl.cont()` to resume execution and `await ctrl.execute_and_capture("telescope")` to capture Pwndbg command output. Check results with Python assertions. If a test needs a debugger-specific command, add a method to [`Controller`](https://github.com/pwndbg/pwndbg/blob/dev/tests/host/__init__.py) so the test works with both debuggers.

The cross-arch-user QEMU tests use [pytest fixtures](https://github.com/pwndbg/pwndbg/blob/dev/tests/library/qemu_user/conftest.py) to start the target.

Group related assertions in one test when they can share a debugger session. Starting a new debugger for each assertion slows down the suite.

This example is adapted from [`tests/library/dbg/tests/test_mallocng.py`](https://github.com/pwndbg/pwndbg/blob/dev/tests/library/dbg/tests/test_mallocng.py).

```python
from __future__ import annotations

from pathlib import Path

import pytest

from ....host import Controller
from . import get_binary
from . import launch_to

HEAP_MALLOCNG_DYN = get_binary("heap_musl_dyn.native.out")
HEAP_MALLOCNG_STATIC = get_binary("heap_musl_static.native.out")
```

The [test helpers](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/dbg/tests/__init__.py) use [`Controller`](https://github.com/pwndbg/pwndbg/blob/dev/tests/host/__init__.py) to run the same test under GDB and LLDB. For these tests, `get_binary(name)` returns a `Path` under `tests/build/host/`. QEMU-user tests use binaries from `tests/build/qemu_user/`.

Both groups share [program sources](https://github.com/pwndbg/pwndbg/tree/dev/tests/fixtures/programs). Reuse an existing program when possible. Put new sources in `tests/fixtures/programs/` and any custom build recipes in `tests/buildsystem/`. The runner builds the binaries automatically.

Use `@pytest.mark.parametrize` to run the same test with both binaries.

```python
@pytest.mark.parametrize(
    "binary", [HEAP_MALLOCNG_DYN, HEAP_MALLOCNG_STATIC], ids=["dynamic", "static"]
)
async def test_mallocng_slot_start(ctrl: Controller, binary: Path) -> None:
    import pwndbg.color as color

    await ctrl.disable_debuginfod()
    await launch_to(ctrl, binary, "break_here")
    await ctrl.finish()

    # Check `ng slots` is the same as `ng slotu` when p == start
    # and that they aren't the same when p != start.

    slotu_buffer2_out = color.strip(await ctrl.execute_and_capture("ng slotu buffer2"))
    slots_buffer2_out = color.strip(await ctrl.execute_and_capture("ng slots buffer2"))
    slotu_buffer5_out = color.strip(await ctrl.execute_and_capture("ng slotu buffer5"))
    slots_buffer5_out = color.strip(await ctrl.execute_and_capture("ng slots buffer5"))

    assert "not cyclic" in slotu_buffer2_out
    assert slotu_buffer2_out == slots_buffer2_out

    if binary == HEAP_MALLOCNG_STATIC:
        assert "not cyclic" not in slotu_buffer5_out
        # Doing `ng slots buffer5` will give you garbage since buffer5 is not
        # a valid slot start.
        assert slotu_buffer5_out != slots_buffer5_out
```

Keep Pwndbg imports inside the test function so collection works before Pwndbg is loaded. In this example, `launch_to` runs the binary until `break_here`, then `ctrl.finish()` returns to `main`. The assertions check the output of `ctrl.execute_and_capture`.

Here is what [`heap_musl.native.c`](https://github.com/pwndbg/pwndbg/blob/dev/tests/fixtures/programs/heap_musl.native.c) looks like:

```c
#include <stdlib.h>
#include <string.h>

void break_here() {};

int main () {
  char* buffer1 = malloc(0x50);
  char* buffer2 = malloc(0x50);
  char* buffer3 = malloc(0x50);
  char* buffer4 = malloc(0x211);
  char* buffer5 = malloc(0x211);

  break_here();

  memset(buffer1, 0xA, 0x50);
  memset(buffer2, 0xB, 0x50);
  // ....
}
```

## QEMU Tests

Write QEMU-user tests in [`tests/library/qemu_user/tests/`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/qemu_user/tests). They use the same async pytest hook as the shared debugger tests. The `cross-arch-user` group currently runs under GDB.

Use `await qemu_start_binary(ctrl, path, arch)` for a prebuilt binary or `await qemu_assembly_run(ctrl, asm, arch)` to compile assembly with Zig. Both fixtures start QEMU, connect the debugger and stop QEMU after the test.

```python
from ....host import Controller
from .. import QemuLauncher
from . import context_disasm
from . import get_binary


async def test_arm_entry(ctrl: Controller, qemu_start_binary: QemuLauncher) -> None:
    await qemu_start_binary(ctrl, get_binary("basic.arm.out"), "arm")
    assert "DISASM / arm" in await context_disasm(ctrl)
```

## Libc Version Testing

`tests/library/dbg/tests/test_heap_glibc_versions.py` and `test_musl_versions.py` exercise pwndbg against many libc versions, and are where you should start to get a better understanding of the libc version testing.

Rather than write new per-version tests, we parametrize the existing tests over the available versions:

- **glibc** (2.35-2.43): version detection; the heap commands (allocator, bins, `malloc-chunk`, `dt`, `find-fake-fast`); and `main_arena` resolution three ways, once via debug symbols, once with the heuristic forced on while symbols are present, and once via the heuristic alone against a fully stripped libc.
- **musl** (1.1.24-1.2.6): detection and exact version, static (where the mallocng fingerprint exists) and dynamic, plus the full `test_mallocng.py` suite.

`./scripts/download-test-libs.sh` extracts the libraries built by the `Dockerfile.*-test-libs` images into `tests/fixtures/libcs/`. The `glibcs/` directory contains builds with debug info, `glibcs-nodebug/` contains stripped copies for heuristic tests, and `musls/` contains musl builds. The runner links a separate test binary for each available version under `tests/build/host/`. Tests run locally on the host or in the `ubuntu24.04` container in CI.

**Why both musl linkages?** A statically linked binary has the whole libc (including the mallocng allocator and its symbols) compiled into the ELF, while a dynamically linked one loads `libc.so` as a separate mapping. pwndbg locates and parses the allocator differently in each case, so the mallocng suite runs against both to confirm detection and that the `ng` heap commands work regardless of how musl was linked.

**Adding or removing a glibc or musl version is a one-file change** in the relevant `Dockerfile.*-test-libs`: add (or remove) the `FROM base-builder AS build-<version>` stage, its `RUN` line (which passes the release tarball's sha256), and its scratch-stage `COPY` line(s). The version ranges quoted in these docs need a manual bump too.

**Running locally**:

```bash
./scripts/download-test-libs.sh glibc # or musl (Note: this step needs Docker)
./tests.sh -d gdb -g dbg test_heap_glibc_versions
```
