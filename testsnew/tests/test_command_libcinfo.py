from __future__ import annotations

import pytest

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import break_at_sym

REFERENCE_BINARY = bins.reference_binary


@pytest.mark.libcs(kind="glibc", system_only=True)
async def test_command_libcinfo(ctrl: Controller, libc: Libc) -> None:
    """
    Tests the libcinfo command
    """
    await ctrl.launch(REFERENCE_BINARY.on(libc=libc))

    result = await ctrl.execute_and_capture("libcinfo")
    assert result.splitlines()[0] == "libc: unknown"

    # Continue until main, so the libc is actually loaded
    break_at_sym("main")
    await ctrl.cont()

    result = (await ctrl.execute_and_capture("libcinfo")).splitlines()
    assert len(result) == 17
    assert result[0] == "libc: glibc"
    assert "libc version: 2." in result[1] and result[1] != "libc version: no version information"
    assert result[2] == "linked: dynamically"
    assert result[-1] == "    has debug info:        yes"
    assert result[-2] == "    has internal symbols:  yes"
    assert result[-3] == "    has exported symbols:  yes"
    assert "libc.so.6" in result[10]
    assert "ld-linux" in result[12]
