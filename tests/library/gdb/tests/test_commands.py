from __future__ import annotations

import os
from pathlib import Path

import pytest

from ....buildsystem import bins
from ....host import Controller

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

# Only run on CI, unless the user requests this with the RUN_FLAKY environment variable
running_on_ci = os.getenv("GITHUB_ACTIONS")
run_flaky = os.getenv("RUN_FLAKY")

should_skip_test = not running_on_ci and not run_flaky
if should_skip_test:
    # The test name will look like "test_commands[*]" if the test is skipped
    filtered_commands = ["*"]
else:
    from pwndbg.commands import command_names

    filtered_commands = sorted(command_names - disallowed_commands)


@pytest.mark.parametrize("name", filtered_commands)
@pytest.mark.skipif(condition=should_skip_test, reason="flaky test")
@pytest.mark.xfail(reason="flaky test")
async def test_commands(ctrl: Controller, name: str) -> None:
    from pwndbg.dbg_mod import DebuggerError

    print("Running command", name)
    await ctrl.disable_debuginfod()
    await ctrl.launch(bins.heap_bins)
    try:
        await ctrl.execute(name)
    except DebuggerError as e:
        if not any(message in str(e) for message in allowed_exceptions):
            raise
        print("Ignoring exception in command", name)


async def test_only_when_running_checked_before_argparse(ctrl: Controller) -> None:
    """
    Regression test for #1462.

    @OnlyWhenRunning commands must short-circuit with the standard
    "The program is not being run." message before argparse evaluates
    arguments. Otherwise default args like "$sp"/"$rip" or symbol-style
    args leak cryptic resolution errors when there's no inferior.
    """
    expected = "The program is not being run."

    # `address` defaults to "$sp" - argparse runs string defaults through
    # type=int, which used to fail with "No registers." here.
    out = await ctrl.execute_and_capture("telescope")
    assert f"telescope: {expected}" in out, out

    # Explicit register reference - same failure mode.
    out = await ctrl.execute_and_capture("telescope $rip")
    assert f"telescope: {expected}" in out, out

    # Symbol-style args that fail to resolve without a symbol table.
    out = await ctrl.execute_and_capture("xor a a a")
    assert f"xor: {expected}" in out, out

    # --help must still work without a running program.
    out = await ctrl.execute_and_capture("telescope --help")
    assert expected not in out
    assert "Recursively dereferences pointers" in out


@pytest.mark.parametrize("command", ["start", "entry"])
async def test_quoted_output_redirection(ctrl: Controller, tmp_path: Path, command: str) -> None:
    await ctrl.load_binary(bins.reference_binary)
    output = tmp_path / "daily report.txt"
    await ctrl.execute(f'{command} report > "{output}"')
    await ctrl.cont()
    assert output.read_text() == "Hello World\n"
