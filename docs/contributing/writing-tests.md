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

Each test is an `async def` Python function that runs inside of an isolated debugger session, which [`conftest.py`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/dbg/conftest.py) dispatches it to, passing the debugger's `Controller` as the `ctrl` parameter. The cross-arch-user QEMU tests are passed an appropriate starting function using [`pytest`](https://docs.pytest.org/en/latest/) [`fixtures`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/qemu_user/conftest.py). Each test runs some commands and uses Python `assert` statements to verify correctness. We can access Pwndbg library code like `pwndbg.aglib.regs.sp`, execute common debugger actions through the test control API like `await ctrl.cont()`, or use the same to execute Pwndbg commands e.g. `await ctrl.execute_and_capture("telescope")`. Do not `ctrl.execute()` debugger-specific commands! - add a new function to the `Controller` in [`tests/host/__init__.py`](https://github.com/pwndbg/pwndbg/blob/dev/tests/host/__init__.py) if you need it.

If sensible, prefer to make less big test functions rather than many smaller test functions. This makes the tests run faster because less debugger instances need to be spun up.

We can take a look at [`tests/library/dbg/tests/test_mallocng.py`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/dbg/tests/test_mallocng.py)
as an example test file.

```python
from __future__ import annotations

import re
from pathlib import Path

import pytest

from ....host import Controller
from . import break_at_sym
from . import get_binary
from . import launch_to

HEAP_MALLOCNG_DYN = get_binary("heap_musl_dyn.native.out")
HEAP_MALLOCNG_STATIC = get_binary("heap_musl_static.native.out")

# Userland only
re_addr = r"0x[0-9a-fA-F]{1,12}"
```

We import some convenience functions provided to us by [`tests/library/dbg/tests/__init__.py`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/dbg/tests/__init__.py) and the [`Controller`](https://github.com/pwndbg/pwndbg/blob/dev/tests/host/__init__.py) class which implements the debugger-agnostic control. The `get_binary` function returns the [`pathlib.Path`](https://docs.python.org/3/library/pathlib.html#pathlib.Path) of a binary built from the sources in the [`binaries`](https://github.com/pwndbg/pwndbg/tree/dev/tests/binaries/host) directory. You should be able to reuse the binaries in this folder for most tests, but if not feel free to add a new one: a `<name>.native.c` source is built into `<name>.native.out` with the default flags, and the binaries that need other flags, sources or toolchains are declared in [`targets.py`](https://github.com/pwndbg/pwndbg/blob/dev/tests/binaries/host/targets.py). The test runner builds the binaries a test module refers to before it starts the tests, so call `get_binary` at module level, like below. A binary that can't be built on the host (e.g. a Linux-only one on macOS) makes the tests that launch it skip, with the reason; one that fails to build makes them fail. To build the binaries by hand, run `uv run python -m tests.binaries.host` (`--list` shows the ones that can't be built on the host, and why).

Here's a function form the file:

```python
@pytest.mark.parametrize(
    "binary", [HEAP_MALLOCNG_DYN, HEAP_MALLOCNG_STATIC], ids=["dynamic", "static"]
)
async def test_mallocng_slot_start(ctrl: Controller, binary: Path):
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

`pytest` will run any function that starts with `test_` as a new test, and as explained before, an `async def` one runs in the debugger with its `Controller` as `ctrl`. As we want to run this specific function both for the dynamically compiled binary and the statically compiled binary, we decorate it with `@pytest.mark.parametrize`. We put all pwndbg imports inside the function itself - putting them at the top of the test file is currently not supported. We use `launch_to` to run the binary until our `break_here` function, and then exit from that helper function back to main with `ctrl.finish()`. Finally, we assert on the output of `ctrl.execute_and_capture` to check whether the output of our command is as expected.

Here is what [`heap_musl.native.c`](https://github.com/pwndbg/pwndbg/blob/dev/tests/binaries/host/heap_musl.native.c) looks like:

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

To test architecture specific features, like disassembly annotations, we use emulate the appropriate architecure with qemu-user and attach to its debug port. These tests are located in [`tests/library/qemu_user/tests`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/qemu_user/tests). They are currently `gdb-only` and thus follow the same format as the `gdb/` tests. They require a Python function with a Pytest fixture name as the parameter (it matches based on the name). You call the argument/fixture to start debugging a binary. The `qemu_assembly_run` fixture takes in a Python string of assembly code, compiles it in the appropriate architecture, and runs it - no need to create an external file or edit a Makefile.

## Libc Version Testing

`tests/library/dbg/tests/test_heap_glibc_versions.py` and `test_musl_versions.py` exercise pwndbg against many libc versions, and are where you should start to get a better understanding of the libc version testing.

Rather than write new per-version tests, we parametrize the existing tests over the available versions:

- **glibc** (2.35-2.43): version detection; the heap commands (allocator, bins, `malloc-chunk`, `dt`, `find-fake-fast`); and `main_arena` resolution three ways, once via debug symbols, once with the heuristic forced on while symbols are present, and once via the heuristic alone against a fully stripped libc.
- **musl** (1.1.24-1.2.6): detection and exact version, static (where the mallocng fingerprint exists) and dynamic, plus the full `test_mallocng.py` suite.

**How it works:** Each version's libc is compiled inside the `Dockerfile.*-test-libs` images. For glibc this happens twice: with full debug info, and as a stripped no-debug copy under `glibcs-nodebug/` for the no-symbol heuristic tests. `download-test-libs.sh` then copies those artifacts out of the image onto the host (`docker cp`) under `tests/binaries/host/`. The tests never run inside the libc-building image; they run on the host locally, or in the `ubuntu24.04` container in CI, with the per-version test binaries linked against the extracted libcs.

**Why both musl linkages?** A statically linked binary has the whole libc (including the mallocng allocator and its symbols) compiled into the ELF, while a dynamically linked one loads `libc.so` as a separate mapping. pwndbg locates and parses the allocator differently in each case, so the mallocng suite runs against both to confirm detection and that the `ng` heap commands work regardless of how musl was linked.

**Adding or removing a glibc or musl version is a one-file change** in the relevant `Dockerfile.*-test-libs`: add (or remove) the `FROM base-builder AS build-<version>` stage, its `RUN` line (which passes the release tarball's sha256), and its scratch-stage `COPY` line(s). The version ranges quoted in these docs need a manual bump too.

**Running locally**:

```bash
./scripts/download-test-libs.sh glibc # or musl (Note: this step needs Docker)
./tests.sh -d gdb -g dbg test_heap_glibc_versions
```
