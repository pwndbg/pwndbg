"""
Runs one test case in LLDB: `python -m testsnew.debugger.lldb_launcher`.
"""

from __future__ import annotations

import os
import re
import shlex
import sys
import time
from collections.abc import Callable
from collections.abc import Coroutine
from pathlib import Path
from typing import Any

import pytest

from .. import debugger
from ..harness import paths
from ..harness.coverage import case_coverage
from ..harness.model import current_cell
from . import Controller
from . import Debuggee
from . import servers
from .kernel import KernelGuest


async def _run(pc: Any, test: Callable[[Controller], Coroutine[Any, Any, None]]) -> None:
    import pwndbg
    from pwndbg.dbg_mod import NoInferior
    from pwndbg.dbg_mod.lldb import LLDB
    from pwndbg.dbg_mod.lldb.repl import PwndbgController

    assert isinstance(pc, PwndbgController)
    assert isinstance(pwndbg.dbg, LLDB)
    dbg: LLDB = pwndbg.dbg

    class LLDBController(Controller):
        async def launch(
            self,
            debuggee: Debuggee,
            args: list[str] | None = None,
            env: dict[str, str] | None = None,
        ) -> None:
            args = await self.get_launch_args() if args is None else args
            env = env or {}
            binary = self.binary_path(debuggee)

            for setting in (
                "set context-reserve-lines never",
                "set heuristic-backwards-disasm off",
                "set context-disasm-back-linear-lines 0",
            ):
                await pc.execute(setting)
            sysroot = env.get("QEMU_LD_PREFIX", os.environ.get("QEMU_LD_PREFIX"))
            if self.cell.profile.launcher == "qemu-user" and sysroot:
                # QEMU opens the target's loader and libc beneath this root.
                # LLDB needs the same root to discover and load their symbols.
                await pc.execute(f"platform select remote-linux --sysroot {shlex.quote(sysroot)}")
            await self.load_binary(debuggee)
            await self.set_launch_args(args)

            connection = self.cell.profile.connection
            if connection == "direct":
                env_args = " ".join(shlex.quote(f"-E{k}={v}") for k, v in env.items())
                await pc.execute(
                    f"process launch -A true {env_args} -s -- "
                    + " ".join(shlex.quote(arg) for arg in args)
                )
                return

            server = servers.start_server(
                connection, self.binary_target(debuggee), binary, args, env
            )
            if isinstance(server.endpoint, Path):
                url = shlex.quote(f"unix-connect://{server.endpoint}")
                connect = f"process connect -p gdb-remote {url}"
            else:
                connect = f"gdb-remote {server.endpoint}"
            deadline = time.monotonic() + 15
            while True:
                await pc.execute(connect)
                try:
                    inferior = dbg.selected_inferior()
                except NoInferior:
                    # QEMU and debugserver may not yet be listening. The
                    # debugger API raises here instead of returning None.
                    pass
                else:
                    if inferior.alive():
                        return
                if server.ready or time.monotonic() > deadline or server.process.poll() is not None:
                    raise RuntimeError(f"couldn't connect to the {connection} at {server.endpoint}")
                time.sleep(0.05)

        async def load_binary(self, debuggee: Debuggee) -> None:
            if dbg.debugger.GetNumTargets():
                try:
                    inferior = dbg.selected_inferior()
                except NoInferior:
                    pass
                else:
                    if inferior.alive() and not inferior.is_core_file():
                        # Let the REPL consume the exit event before replacing
                        # the target, so its process driver is reset as well.
                        await pc.execute("process kill")
                await pc.execute("target delete --all")
                if dbg.debugger.GetNumTargets():
                    raise RuntimeError("couldn't remove the previous LLDB target")
            await pc.execute(f"target create {shlex.quote(str(self.binary_path(debuggee)))}")
            if dbg.debugger.GetNumTargets() != 1:
                raise RuntimeError("couldn't create the LLDB target")

        async def break_at_source(self, path: str | Path, line: int) -> None:
            await pc.execute(f"breakpoint set --file {shlex.quote(str(path))} --line {line}")

        async def select_frame(self, level: int) -> None:
            await pc.execute(f"frame select {level}")

        async def set_launch_args(self, args: list[str]) -> None:
            if args:
                await pc.execute("settings set -- target.run-args " + shlex.join(args))
            else:
                await pc.execute("settings clear target.run-args")

        async def get_launch_args(self) -> list[str]:
            output = await self.execute_and_capture("settings show target.run-args")
            return [
                shlex.split(match[1])[0]
                for match in re.finditer(r"^\s*\[\d+\]: (.+)$", output, re.MULTILINE)
            ]

        async def set_disassembly_flavor(self, flavor: str) -> None:
            await pc.execute(f"settings set target.x86-disassembly-flavor {flavor}")

        async def generate_core_file(self, path: Path) -> None:
            quoted = shlex.quote(str(path))
            await pc.execute(f"process save-core {quoted}")
            await pc.execute("target delete")
            await pc.execute(f"target create --core {quoted}")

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

        async def step_over_instruction(self) -> None:
            await pc.execute("thread step-inst-over")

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
    with case_coverage():
        return pytest.main(pytest_args)


if __name__ == "__main__":
    sys.exit(main())
