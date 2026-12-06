"""
Runs one test case in LLDB: `python -m testsnew.debugger.lldb_launcher`.
"""

from __future__ import annotations

import os
import shlex
import sys
import time
from collections.abc import Callable
from collections.abc import Coroutine
from typing import Any

import pytest

from .. import debugger
from ..harness import paths
from ..harness.model import current_cell
from . import Controller
from . import Debuggee
from . import servers
from .kernel import KernelGuest


async def _run(pc: Any, test: Callable[[Controller], Coroutine[Any, Any, None]]) -> None:
    import pwndbg
    from pwndbg.dbg_mod.lldb.repl import PwndbgController

    assert isinstance(pc, PwndbgController)

    class LLDBController(Controller):
        async def launch(
            self,
            debuggee: Debuggee,
            args: list[str] | None = None,
            env: dict[str, str] | None = None,
        ) -> None:
            args = args or []
            env = env or {}
            binary = self.binary_path(debuggee)

            for setting in (
                "set context-reserve-lines never",
                "set heuristic-backwards-disasm off",
                "set context-disasm-back-linear-lines 0",
                # A partial debuginfod download aborts LLDB with `LLVM ERROR: CachedFileStream
                # was not committed`: https://github.com/llvm/llvm-project/issues/184728
                "settings clear plugin.symbol-locator.debuginfod.server-urls",
            ):
                await pc.execute(setting)
            await pc.execute(f"target create {binary}")

            connection = self.cell.profile.connection
            if connection == "direct":
                env_args = " ".join(f"-E{k}={v}" for k, v in env.items())
                await pc.execute(
                    f"process launch -A true {env_args} -s -- "
                    + " ".join(shlex.quote(arg) for arg in args)
                )
                return

            server = servers.start_server(connection, self.cell.target, binary, args, env)
            deadline = time.monotonic() + 15
            while True:
                await pc.execute(f"gdb-remote 127.0.0.1:{server.port}")
                if pwndbg.dbg.selected_inferior() is not None:
                    return
                if server.ready or time.monotonic() > deadline or server.process.poll() is not None:
                    raise RuntimeError(
                        f"couldn't connect to the {connection} on port {server.port}"
                    )
                time.sleep(0.05)

        async def connect_kernel(self, guest: KernelGuest) -> None:
            await self.disable_debuginfod()
            await pc.execute(f"target create {shlex.quote(str(guest.image.symbols))}")
            url = shlex.quote(f"unix-connect://{guest.socket_path}")
            await pc.execute(f"process connect -p gdb-remote {url}")

        async def cont(self) -> None:
            await pc.execute("continue")

        async def execute(self, command: str) -> None:
            await pc.execute(command)

        async def execute_and_capture(self, command: str) -> str:
            output: bytes = await pc.execute_and_capture(command)
            return output.decode("utf-8", errors="surrogateescape")

        async def step_instruction(self) -> None:
            # Since LLDB 21, `step-inst` stops on breakpoints too, so it wouldn't move.
            # https://github.com/llvm/llvm-project/issues/160219
            await pc.execute("break disable")
            await pc.execute("thread step-inst")
            await pc.execute("break enable")

        async def finish(self) -> None:
            await pc.execute("thread step-out")

        async def select_thread(self, tid: int) -> None:
            await pc.execute(f"thread select {tid}")

        async def disable_debuginfod(self) -> None:
            await pc.execute("settings clear plugin.symbol-locator.debuginfod.server-urls")

    await test(LLDBController(current_cell()))


def main() -> int:
    os.environ.setdefault("NO_COLOR", "1")
    # argparse names the parsers of Pwndbg's commands after the program (with `-m`, since
    # Python 3.14, `python -m <module>`), and Pwndbg only strips the names it knows of.
    sys.argv[0] = "pwndbg-lldb"
    sys.modules["__main__"].__spec__ = None

    from pwndbginit import pwndbg_lldb

    def _start(test: Callable[[Controller], Coroutine[Any, Any, None]]) -> None:
        pwndbg_lldb.launch(_run, test, debug=False)

    debugger.start = _start
    sys._pwndbg_unittest_run = True  # type: ignore[attr-defined]

    pytest_args = [
        os.environ["TESTSNEW_NODEID"],
        "--rootdir",
        str(paths.REPO_ROOT),
        "-p",
        "no:cacheprovider",
        "-p",
        "testsnew.harness.outcome",
        "-vv",
        "-s",
        "-rs",
        "--color=no",
    ]
    if os.environ.get("TESTSNEW_PDB") == "1":
        pytest_args.append("--pdb")
    return pytest.main(pytest_args)


if __name__ == "__main__":
    sys.exit(main())
