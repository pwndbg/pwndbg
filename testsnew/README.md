# Pwndbg test runner

This directory contains a shared pytest runner for GDB and LLDB. The runner
selects a debugger, a target, and a launch profile, then runs each selected
case in its own debugger process. The existing suites, test scripts, and CI
still use their current entry points. The suites and their fixture files are
part of [the test migration](https://github.com/pwndbg/pwndbg/pull/4341).

## Run debugger tests with pytest

From the repository root, run the reference binary test with GDB or LLDB.

```bash
uv run --group tests --extra gdb pytest testsnew/tests
uv run --group tests --extra lldb pytest testsnew/tests --debugger=lldb
```

In an activated development environment, invoke pytest directly.

```bash
pytest testsnew/tests
pytest testsnew/tests --debugger=lldb -k test_launches
pytest testsnew/tests --tier=pr --collect-only
pytest testsnew/tests --tier=pr -n 2 --durations=10 -rs
```

`pytest testsnew/tests` is equivalent to `pytest testsnew/tests --tier=default`.
Edit `[tiers.default].cells` in `matrix.toml` to change the default run.
Use `--tier=pr` for the PR matrix or select a single configuration with
`--debugger`, `--profile` and `--target`.
Each test ID includes its debugger, profile and target, so `-k` can select
individual configurations.

The smoke test requires a direct connection and checks that the debugger can
resolve `break_here`. It skips remote process profiles. This branch has no
kernel test cases yet.

Use `-n N` for parallel pytest workers and `--case-timeout SECONDS` for the
base timeout (default 120). Use `--coverage` to record coverage inside each
debugger, `--junitxml=report.xml` for CI reports or `--html=report.html` with
the optional `pytest-html` plugin.

### Run from PyCharm

Select a pytest test under `testsnew/tests/`. **Run with Coverage** includes
the Python code executed inside GDB or LLDB. No extra pytest flags are needed.

For **Debug**, enable **Attach to subprocess automatically while debugging**
and set a breakpoint inside the test. The runner connects GDB's embedded Python
to the active session. PyCharm attaches to LLDB's Python process automatically.
The case timeout is disabled while debugging subprocesses.

## Inspect the matrix and run the harness checks

```bash
uv run --group tests python -m testsnew --list
uv run --group tests python -m pytest -q testsnew/checks
```

`--list` shows supported profiles and reports missing host tools.
The harness checks exercise collection, fixture build recipes, host probes,
and the kernel catalog without launching GDB or LLDB. Some checks require a
host compiler or Zig and skip when that tool is unavailable.

The standalone runner remains available with its own options, including
`-j N` for parallel cases within a configuration:

```bash
uv run --group tests --extra gdb python -m testsnew -d gdb
uv run --group tests --extra lldb python -m testsnew -d lldb
```

## How a run works

1. The pytest plugin or standalone runner selects one configuration or a
   named tier from `matrix.toml`.
2. Pytest collects cases and evaluates profile and fixture requirements. The
   builder compiles only the declared binaries for runnable, selected cases.
3. Each runnable case gets its own GDB or LLDB process. Tests use the shared
   `Controller` to launch a process, connect to a debug server, or debug a guest.
   Kernel cases boot a fresh QEMU-system VM. A separate GDB advances the guest
   to `rest_init` before the selected debugger connects.
4. The debugger reports the outcome to the parent process, which enforces
   timeouts and reports failures, timings and skip reasons.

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
