"""
The test side of the harness: it runs in the debugger (GDB or LLDB) that runs
one test case.

The debugger's launcher replaces `start` with a function that runs the async
test with a `Controller` of that debugger, set up for the cell the test runs in.
"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Coroutine
from pathlib import Path
from typing import Any

from ..binaries import Binary
from ..binaries import Executable
from ..binaries import Resolved
from ..binaries import resolve
from ..harness import paths
from ..harness.model import Cell
from ..harness.model import current_cell
from .kernel import KernelGuest

Debuggee = Binary | Executable | Resolved | Path


def start(test: Callable[[Controller], Coroutine[Any, Any, None]]) -> None:
    raise RuntimeError("the tests run in a debugger, start them with `python -m testsnew`")


class Controller:
    """
    Drives the debugger, the same way for every debugger and cell.
    """

    def __init__(self, cell: Cell):
        self.cell = cell

    async def launch(
        self, debuggee: Debuggee, args: list[str] | None = None, env: dict[str, str] | None = None
    ) -> None:
        """
        Starts the debuggee, stopped at its first instruction.
        """
        raise NotImplementedError()

    async def execute_and_capture(self, command: str) -> str:
        raise NotImplementedError()

    async def connect_kernel(self, guest: KernelGuest) -> None:
        """Load the image's symbols and connect to the paused test guest."""
        raise NotImplementedError()

    async def execute(self, command: str) -> None:
        raise NotImplementedError()

    async def cont(self) -> None:
        raise NotImplementedError()

    async def step_instruction(self) -> None:
        raise NotImplementedError()

    async def finish(self) -> None:
        raise NotImplementedError()

    async def select_thread(self, tid: int) -> None:
        raise NotImplementedError()

    async def disable_debuginfod(self) -> None:
        raise NotImplementedError()

    def binary_path(self, debuggee: Debuggee) -> Path:
        """
        The path of the binary to launch, or skips/fails the test if it isn't there.
        """
        import pytest

        if isinstance(debuggee, Path):
            return debuggee
        resolved = resolve(debuggee, self.cell)
        reason = resolved.unavailable_reason()
        if reason is not None:
            pytest.skip(reason)
        path = resolved.path
        if path.exists():
            return path
        failure = paths.BUILD_DIR / f"{resolved.spec().path}.failed"
        if failure.exists():
            pytest.fail(
                f"{resolved.spec().path} failed to build:\n{failure.read_text()}", pytrace=False
            )
        pytest.fail(
            f"{resolved.spec().path} wasn't built before the test started: the test runner builds "
            "the binaries a test module refers to as `bins.<name>`",
            pytrace=False,
        )


async def launch_to(ctrl: Controller, debuggee: Debuggee, symbol: str) -> None:
    """
    Launches the debuggee and continues to `symbol`.
    """
    import pwndbg
    import pwndbg.aglib
    from pwndbg.dbg_mod import BreakpointLocation

    await ctrl.launch(debuggee)
    inferior = pwndbg.dbg.selected_inferior()
    address = inferior.lookup_symbol(symbol)
    assert address is not None, f"no symbol {symbol}"
    if pwndbg.aglib.regs.pc != int(address):
        inferior.break_at(BreakpointLocation(int(address)))
        await ctrl.cont()


__all__ = ["Controller", "current_cell", "launch_to", "start"]
