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
from typing import TYPE_CHECKING
from typing import Any

from ..binaries import Assembly
from ..binaries import Binary
from ..binaries import Executable
from ..binaries import Resolved
from ..binaries import resolve
from ..harness import paths
from ..harness.model import Cell
from ..harness.model import Target
from ..harness.model import current_cell
from .kernel import KernelGuest

if TYPE_CHECKING:
    from pwndbg.dbg_mod import Value

Debuggee = Assembly | Binary | Executable | Resolved | Path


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

    async def load_binary(self, debuggee: Debuggee) -> None:
        """Load symbols without starting a process."""
        raise NotImplementedError()

    async def break_at_source(self, path: str | Path, line: int) -> None:
        raise NotImplementedError()

    async def select_frame(self, level: int) -> None:
        raise NotImplementedError()

    async def set_launch_args(self, args: list[str]) -> None:
        raise NotImplementedError()

    async def get_launch_args(self) -> list[str]:
        raise NotImplementedError()

    async def set_disassembly_flavor(self, flavor: str) -> None:
        raise NotImplementedError()

    async def generate_core_file(self, path: Path) -> None:
        """Save the stopped process and open its core in the debugger."""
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

    async def step_over_instruction(self) -> None:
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
        if self.cell.profile.launcher == "host":
            from ..harness.profiles import host_runs

            if not host_runs(resolved.target):
                pytest.skip(f"the host cannot run {resolved.target} natively")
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
            "the Binary and Assembly declarations referenced by each test",
            pytrace=False,
        )

    def binary_target(self, debuggee: Debuggee) -> Target:
        """A fixture may explicitly request a target such as 32-bit x86."""
        return (
            self.cell.target if isinstance(debuggee, Path) else resolve(debuggee, self.cell).target
        )


def break_at_sym(symbol: str) -> None:
    import pwndbg
    from pwndbg.dbg_mod import BreakpointLocation

    inferior = pwndbg.dbg.selected_inferior()
    address = inferior.lookup_symbol(symbol)
    assert address is not None, f"no symbol {symbol}"
    inferior.break_at(BreakpointLocation(int(address)))


def get_expr(expression: str) -> Value:
    import pwndbg

    context = pwndbg.dbg.selected_frame() or pwndbg.dbg.selected_inferior()
    return context.evaluate_expression(expression)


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


__all__ = ["Controller", "break_at_sym", "current_cell", "get_expr", "launch_to", "start"]
