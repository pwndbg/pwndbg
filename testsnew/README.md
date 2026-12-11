# Pwndbg test runner

This directory contains a shared pytest runner for GDB and LLDB. The runner
selects a debugger, a target, and a launch profile, then runs each selected
case in its own debugger process. The existing suites, test scripts, and CI
still use their current entry points. The suites and their fixture files are
part of [the test migration](https://github.com/pwndbg/pwndbg/pull/4341).

## Inspect the matrix and run the harness checks

From the repository root:

```bash
uv run --group tests python -m testsnew --list
uv run --group tests python -m pytest -q testsnew/checks
```

`--list` shows supported profiles and reports missing host tools.
The harness checks exercise collection, fixture build recipes, host probes,
and the kernel catalog without launching GDB or LLDB. Some checks require a
host compiler or Zig and skip when that tool is unavailable.

The smoke test builds and launches the existing reference binary, then checks
that the debugger can resolve its `break_here` symbol:

```bash
uv run --group tests --extra gdb python -m testsnew -d gdb
uv run --group tests --extra lldb python -m testsnew -d lldb
```

## How a run works

1. The runner selects one configuration or a named tier from `matrix.toml`.
2. Pytest collects cases and evaluates profile and fixture requirements. The
   builder compiles only the declared binaries for runnable, selected cases.
3. Each runnable case gets its own GDB or LLDB process. Tests use the shared
   `Controller` to launch a process, connect to a debug server, or debug a guest.
   Kernel cases boot a fresh QEMU-system VM. A separate GDB advances the guest
   to `rest_init` before the selected debugger connects.
4. The runner collects outcomes and logs, enforces per-case timeouts, and
   reports timings and skip reasons. `-j N` controls parallel cases within a
   configuration.

## Fixture catalogs

- `libcs.toml` lists glibc and musl bundle versions and the first version that
  supports each feature. The runner can select glibc debug or stripped bundles
  and musl dynamic or static variants. Bundles live under `fixtures/libcs/`.
- `kernels.toml` lists image bundles, expected kernel releases, and supported
  target architectures. It can also add CPU variants such as x86-64 LA57.
  Guest images, symbol files, and root filesystems live in
  `fixtures/kernel-images/`.

The smoke test's recipe in `binaries/bins.py` points to the existing reference
source. The builder caches its outputs in `build/`.
