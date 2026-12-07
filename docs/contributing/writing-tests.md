# Writing Tests

## Overview

!!! note
    This is written under the assumption you already know how to [run the tests](../contributing/index.md#running-tests).

Pwndbg has userspace, cross-architecture, Linux kernel and unit tests.
Shared userspace and kernel tests live in [`testsnew/tests`](https://github.com/pwndbg/pwndbg/tree/dev/testsnew/tests).
The remaining legacy groups and debugger-independent unit tests live under [`tests`](https://github.com/pwndbg/pwndbg/tree/dev/tests).

The **userspace tests** encompass most of the Pwndbg testing suite. If your tests do not belong in any of the other
categories, they should go here. We run the same tests under both GDB and LLDB, and thus they use an abstraction layer to
perform actions like "set a breakpoint" or "continue execution". Run them with
`uv run --group tests --extra gdb python -m testsnew` and
`uv run --group tests --extra lldb python -m testsnew -d lldb`.

These tests are also run on an aarch64 host in the Pwndbg CI, so most of them should be architecture agnostic.

The tests which are run with `--group gdb` (in [`./tests/library/gdb`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/gdb))
are legacy code. Add new tests to `testsnew/tests`. For GDB-only functionality,
declare the requirement before the debugger starts:
```python
@pytest.mark.requires("debugger:gdb")
async def test_gdb_feature(ctrl: Controller) -> None:
    ...
```

The **cross-architecture tests** use QEMU-user emulation. Shared tests can run with
`python -m testsnew --profile process/qemu-user --target aarch64-linux-musl`.
The remaining architecture-specific cases in [`tests/library/qemu_user`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/qemu_user)
still run with `./tests.sh -d gdb -g cross-arch-user`.

The **Linux kernel tests** use QEMU-system emulation and live in
`testsnew/tests/test_kernel*.py`. Run them with
`python -m testsnew --profile kernel/qemu --target aarch64-linux`, or select
`x86_64-linux` and `-d lldb`. Download the images first with
`./scripts/download-kernel-images.sh`; the versions and variants are listed in
[`testsnew/kernels.toml`](https://github.com/pwndbg/pwndbg/blob/dev/testsnew/kernels.toml).

The **unit tests** are not run from within a debugger, but rather directly with pytest. They are located
in the [`./tests/unit_tests/`](https://github.com/pwndbg/pwndbg/tree/dev/tests/unit_tests)
directory.

Append a test-name regular expression to select cases. Use `-j 4` for four parallel
cases, `--collect-only` to inspect collection and skips, and `-p` to debug failures
serially. See `python -m testsnew --help` and the
[runner guide](https://github.com/pwndbg/pwndbg/blob/dev/testsnew/README.md) for all options.

## Writing tests

Each test is an `async def test_...` function that receives the `ctrl` fixture and
runs inside an isolated debugger process. No `@pwndbg_test` decorator is needed.
Use Python `assert` statements to check commands and Pwndbg APIs such as
`pwndbg.aglib.regs.sp`. Use the shared controller for debugger operations:
`await ctrl.cont()`, `await ctrl.select_frame(1)` and
`await ctrl.break_at_source(path, line)`. Capture Pwndbg commands with
`await ctrl.execute_and_capture("telescope")`. Add any missing debugger operation
to [`testsnew/debugger/Controller`](https://github.com/pwndbg/pwndbg/blob/dev/testsnew/debugger/__init__.py)
and both implementations instead of writing GDB/LLDB command branches in a test.

If sensible, prefer to make less big test functions rather than many smaller test functions. This makes the tests run faster because less debugger instances need to be spun up.

We can take a look at [`testsnew/tests/test_mallocng.py`](https://github.com/pwndbg/pwndbg/blob/dev/testsnew/tests/test_mallocng.py)
as an example test file.

```python
from __future__ import annotations

import pytest

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to
```

`bins.<name>` refers to a binary recipe for the cell's target. Use `.on(libc=libc)`
to choose a libc, or `.on("x86-linux-gnu")` to pin an architecture. The runner
builds referenced fixtures into `testsnew/build/` before starting the debugger.
Reuse sources from [`tests/binaries/host`](https://github.com/pwndbg/pwndbg/tree/dev/tests/binaries/host)
where possible; add recipes to `testsnew/binaries/*recipes.py` and export them
through `testsnew/binaries/bins.py`. Those sources remain shared with legacy groups.

Here's a function form the file:

```python
@pytest.mark.requires(os="linux")
@pytest.mark.libcs(kind="musl", features={"mallocng"}, linkages=("dynamic", "static"))
async def test_mallocng_slot_start(ctrl: Controller, libc: Libc) -> None:
    import pwndbg.color as color

    binary = bins.heap_musl.on(libc=libc)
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

    if libc.linkage == "static":
        assert "not cyclic" not in slotu_buffer5_out
        # Doing `ng slots buffer5` will give you garbage since buffer5 is not
        # a valid slot start.
        assert slotu_buffer5_out != slots_buffer5_out
```

`@pytest.mark.libcs` creates one case per matching libc and linkage; ordinary
input values can still use `@pytest.mark.parametrize`. Keep Pwndbg imports inside
the function so collection works outside a debugger. `launch_to` continues to
`break_here`, and `ctrl.finish()` returns to its caller. The assertions compare
the captured Pwndbg command output.

Declare requirements with `@pytest.mark.requires("procfs", os="linux", arch="x86_64")`
when the test needs them. Use `@pytest.mark.known_bug("reason or issue URL", debugger="lldb", profile="process/qemu-user")`
only for a confirmed bug: the case still runs and reports `XPASS` if it starts
working. Add `hangs=True` only when executing it would hang.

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

The `process/qemu-user` profile runs shared tests through QEMU's debug stub with
GDB or LLDB. Choose the guest architecture with `--target`; the controller starts
and connects to the emulator. See [cross-architecture testing](testing-crossarch.md).

For kernel tests, use `@pytest.mark.kernels(variants=True)`, request
`kernel_guest: KernelGuest` from `testsnew.debugger.kernel`, and connect with
`await ctrl.connect_kernel(kernel_guest)`. The fixture boots a fresh VM for each
catalog image and case. A separate `subject("kernel")` marker is unnecessary when
the test already uses `kernels`.

The remaining [`tests/library/qemu_user/tests`](https://github.com/pwndbg/pwndbg/tree/dev/tests/library/qemu_user/tests)
are GDB-only legacy tests. Their `qemu_assembly_run` fixture accepts assembly,
compiles it for the selected architecture and starts debugging it. These cases
still use `./tests.sh -d gdb -g cross-arch-user`.

## Libc Version Testing

`testsnew/tests/test_heap_glibc_versions.py` and `test_musl_versions.py` exercise pwndbg against many libc versions, and are where you should start to get a better understanding of the libc version testing.

Rather than write new per-version tests, we parametrize the existing tests over the available versions:

- **glibc** (2.35-2.43): version detection; the heap commands (allocator, bins, `malloc-chunk`, `dt`, `find-fake-fast`); and `main_arena` resolution three ways, once via debug symbols, once with the heuristic forced on while symbols are present, and once via the heuristic alone against a fully stripped libc.
- **musl** (1.1.24-1.2.6): detection and exact version, static (where the mallocng fingerprint exists) and dynamic, plus the full `test_mallocng.py` suite.

**How it works:** Each version's libc is compiled inside the `Dockerfile.*-test-libs` images. For glibc this happens twice: with full debug info, and as a stripped no-debug copy under `glibcs-nodebug/` for the no-symbol heuristic tests. `download-test-libs.sh` then copies those artifacts out of the image onto the host (`docker cp`) under `tests/binaries/host/`. The tests never run inside the libc-building image; they run on the host locally, or in the `ubuntu24.04` container in CI, with the per-version test binaries linked against the extracted libcs.

**Why both musl linkages?** A statically linked binary has the whole libc (including the mallocng allocator and its symbols) compiled into the ELF, while a dynamically linked one loads `libc.so` as a separate mapping. pwndbg locates and parses the allocator differently in each case, so the mallocng suite runs against both to confirm detection and that the `ng` heap commands work regardless of how musl was linked.

**Adding or removing a glibc or musl version:** update `testsnew/libcs.toml` and the
relevant `Dockerfile.*-test-libs`. Add or remove the `FROM base-builder AS build-<version>`
stage, its `RUN` line (which passes the release tarball's sha256), and its scratch-stage
`COPY` lines. Keep the version ranges quoted in these docs in sync.

**Running locally**:

```bash
./scripts/download-test-libs.sh glibc # or musl (Note: this step needs Docker)
uv run --group tests --extra gdb python -m testsnew -j 4 test_heap_glibc_versions
uv run --group tests --extra lldb python -m testsnew -j 4 -d lldb test_heap_glibc_versions
```

The runner builds these fixtures on demand. Missing optional libraries produce
explicit skips; compiler errors are failures. Install the system libc's debug
package (for example `libc6-dbg`) to run its allocator-internals tests.
