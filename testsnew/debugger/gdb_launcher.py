"""
Runs one test case in GDB: imported by `pwndbg -ex "py import testsnew.debugger.gdb_launcher"`.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import sys
import time
from collections.abc import Callable
from collections.abc import Coroutine
from pathlib import Path
from typing import Any

import gdb
import pytest

from .. import debugger
from ..harness import outcome
from ..harness import paths
from ..harness.coverage import case_coverage
from ..harness.ide import attach_in_gdb
from ..harness.model import current_cell
from . import Controller
from . import Debuggee
from . import servers
from .kernel import KernelGuest


class GDBController(Controller):
    def _execute(self, command: str) -> None:
        print(f"pwndbg> {command}")
        gdb.execute(command)

    def _show_context(self) -> None:
        # Not prompt_hook(): it also fires events, which would run event handlers twice.
        self._execute("context")

    async def launch(
        self, debuggee: Debuggee, args: list[str] | None = None, env: dict[str, str] | None = None
    ) -> None:
        args = await self.get_launch_args() if args is None else args
        env = env or {}
        binary = self.binary_path(debuggee)

        os.environ["PWNDBG_IN_TEST"] = "1"
        os.environ["COLUMNS"] = "80"
        await self.load_binary(debuggee)
        await self.set_launch_args(args)
        for setting in (
            "set exception-verbose on",
            "set width 80",
            "set context-reserve-lines never",
            "set heuristic-backwards-disasm off",
            "set context-disasm-back-linear-lines 0",
        ):
            self._execute(setting)
        # Breakpoints are set by address, which changes between launches with ASLR.
        self._execute("delete breakpoints")

        connection = self.cell.profile.connection
        if connection == "direct":
            for key, value in env.items():
                self._execute(f"set environment {key}={value}")
            self._execute("starti")
        else:
            server = servers.start_server(
                connection, self.binary_target(debuggee), binary, args, env
            )
            self._connect(server)
        self._show_context()

    async def load_binary(self, debuggee: Debuggee) -> None:
        self._execute(f"file {shlex.quote(str(self.binary_path(debuggee)))}")

    async def break_at_source(self, path: str | Path, line: int) -> None:
        self._execute(f"break {shlex.quote(str(path))}:{line}")

    async def select_frame(self, level: int) -> None:
        self._execute(f"frame {level}")

    async def set_launch_args(self, args: list[str]) -> None:
        self._execute("set args " + shlex.join(args))

    async def get_launch_args(self) -> list[str]:
        return shlex.split(str(gdb.parameter("args") or ""))

    async def set_disassembly_flavor(self, flavor: str) -> None:
        self._execute(f"set disassembly-flavor {flavor}")

    async def generate_core_file(self, path: Path) -> None:
        quoted = shlex.quote(str(path))
        self._execute(f"generate-core-file {quoted}")
        self._execute(f"core-file {quoted}")

    async def connect_kernel(self, guest: KernelGuest) -> None:
        await self.disable_debuginfod()
        await self.execute(f"file {shlex.quote(str(guest.image.symbols))}")
        await self.execute(f"target remote {guest.socket_path}")

    def _connect(self, server: servers.Server) -> None:
        deadline = time.monotonic() + 15
        while True:
            try:
                self._execute(f"target remote {server.endpoint}")
                return
            except gdb.error:
                if server.ready or time.monotonic() > deadline or server.process.poll() is not None:
                    raise
                time.sleep(0.05)

    async def cont(self) -> None:
        self._execute("continue")
        self._show_context()

    async def execute(self, command: str) -> None:
        from pwndbg.dbg_mod import DebuggerError

        try:
            self._execute(command)
        except gdb.error as e:
            raise DebuggerError(e)

    async def execute_and_capture(self, command: str) -> str:
        print(f"pwndbg> {command}")
        result = gdb.execute(command, to_string=True)
        print(result)
        return result

    async def step_instruction(self) -> None:
        self._execute("stepi")
        self._show_context()

    async def step_over_instruction(self) -> None:
        self._execute("nexti")
        self._show_context()

    async def finish(self) -> None:
        self._execute("finish")
        self._show_context()

    async def select_thread(self, tid: int) -> None:
        self._execute(f"thread {tid}")

    async def disable_debuginfod(self) -> None:
        self._execute("set debug-file-directory")
        self._execute("set debuginfod enabled off")


def _start(test: Callable[[Controller], Coroutine[Any, Any, None]]) -> None:
    # GDB's controller is synchronous: the coroutine never suspends.
    coroutine = test(GDBController(current_cell()))
    with contextlib.suppress(StopIteration):
        coroutine.send(None)


debugger.start = _start
sys._pwndbg_unittest_run = True  # type: ignore[attr-defined]

pytest_args = [
    os.environ["TESTSNEW_NODEID"],
    "--rootdir",
    str(paths.REPO_ROOT),
    "-p",
    "no:cacheprovider",
    "-vv",
    "-s",
    "-rs",
    "--color=no",
]
if os.environ.get("TESTSNEW_PDB") == "1":
    pytest_args.append("--pdb")

attach_in_gdb()
with case_coverage():
    status = pytest.main(pytest_args, plugins=[outcome])

# os._exit: sys.exit would make GDB detach, and gdbinit may have replaced it anyway.
sys.stdout.flush()
sys.stderr.flush()
os._exit(status)
