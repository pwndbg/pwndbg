from __future__ import annotations

import os

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.harness.model import current_cell
from testsnew.harness.probes import gdb_command_names

BINARY = bins.heap_bins

# TODO: See if we can reduce the number of commands we need to skip
disallowed_commands = {
    # requires user input
    "ipi",
    # Already tested by other tests & takes too long
    "pc",
    "nextcall",
    "nextjump",
    "nextproginstr",
    "nextret",
    "nextsyscall",
    "stepret",
    "stepsyscall",
}

# TODO: Figure out why these are being thrown and then remove this
allowed_exceptions = [
    "Cannot access memory at address",
    "Cannot insert breakpoint",
    "Warning:",
    "The program is not being run",
]


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if metafunc.function is not test_commands:
        return
    # A matrix run collects several cells in one process, reusing this module.
    # Decide per collection so an earlier LLDB cell cannot suppress GDB cases.
    if not os.getenv("GITHUB_ACTIONS") and not os.getenv("RUN_FLAKY"):
        metafunc.parametrize(
            "name", [pytest.param("*", marks=pytest.mark.skip(reason="flaky test"))]
        )
    elif current_cell().debugger != "gdb":
        metafunc.parametrize("name", ["*"])
    else:
        metafunc.parametrize("name", sorted(set(gdb_command_names()) - disallowed_commands))


@pytest.mark.xfail(reason="flaky test")
@pytest.mark.requires("debugger:gdb")
async def test_commands(ctrl: Controller, name: str) -> None:
    import gdb

    print("Running command", name)
    await ctrl.launch(BINARY)
    try:
        gdb.execute(name)
    except gdb.error as e:
        ignore = False
        for ex in allowed_exceptions:
            if ex in str(e):
                ignore = True
                print("Ignoring exception in command", name)
                break

        if not ignore:
            raise e


@pytest.mark.requires("debugger:gdb")
async def test_only_when_running_checked_before_argparse(ctrl: Controller) -> None:
    """
    Regression test for #1462.

    @OnlyWhenRunning commands must short-circuit with the standard
    "The program is not being run." message before argparse evaluates
    arguments. Otherwise default args like "$sp"/"$rip" or symbol-style
    args leak cryptic resolution errors when there's no inferior.
    """

    import gdb

    expected = "The program is not being run."

    # `address` defaults to "$sp" - argparse runs string defaults through
    # type=int, which used to fail with "No registers." here.
    out = gdb.execute("telescope", to_string=True)
    assert f"telescope: {expected}" in out, out

    # Explicit register reference - same failure mode.
    out = gdb.execute("telescope $rip", to_string=True)
    assert f"telescope: {expected}" in out, out

    # Symbol-style args that fail to resolve without a symbol table.
    out = gdb.execute("xor a a a", to_string=True)
    assert f"xor: {expected}" in out, out

    # --help must still work without a running program.
    out = gdb.execute("telescope --help", to_string=True)
    assert expected not in out
    assert "Recursively dereferences pointers" in out


@pytest.mark.requires("debugger:gdb")
async def test_command_procinfo_before_binary_start(ctrl: Controller) -> None:
    import gdb

    result = gdb.execute("procinfo", to_string=True)
    assert "The program is not being run" in result
