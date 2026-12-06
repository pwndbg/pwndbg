from __future__ import annotations

import re
import traceback

import pytest

from testsnew.debugger import Controller


def expect_lldb_symbol_file_bug(ctrl: Controller, request: pytest.FixtureRequest) -> None:
    import pwndbg.aglib.kernel
    from pwndbg.dbg_mod import DebuggerError
    from pwndbg.dbg_mod import Process

    if ctrl.cell.debugger != "lldb" or pwndbg.aglib.kernel.has_debug_info():
        return

    def missing_symbol_loader(error: BaseException) -> bool:
        cause = error.args[0] if error.args else None
        return isinstance(cause, NotImplementedError) and any(
            frame.f_code is Process.add_symbol_file.__code__
            for frame, _ in traceback.walk_tb(cause.__traceback__)
        )

    request.applymarker(
        pytest.mark.xfail(
            reason="LLDB cannot load additional type information for kernels without DWARF",
            raises=pytest.RaisesExc(DebuggerError, check=missing_symbol_loader),
            strict=False,
        )
    )


def parse_buddy_entries(output: str) -> list[tuple[int, int]]:
    import pwndbg.color

    pattern = r"\[0x[0-9a-fA-F-]+\] (0x[0-9a-fA-F]+) \[(?:page: )?(0x[0-9a-fA-F]+)"
    return [
        (int(address, 16), int(page, 16))
        for address, page in re.findall(pattern, pwndbg.color.strip(output))
    ]
