"""
Metatests.

These tests are intended to check the functioning of the testing code itself,
rather than of Pwndbg more generally.

Some tests come in SUCCESS and XFAIL pairs, and they require that both succeed
in order for the overall test to succeed, as they contain no inner test logic
other than the minimum necessary to start the asynchronous controller function.

This module checks explicit debugger.start() calls and the pytest hook that
runs async controller tests.
"""

from __future__ import annotations

import pytest

from testsnew import debugger
from testsnew.binaries import bins
from testsnew.debugger import Controller


@pytest.mark.xfail
def test_starts_no_decorator_xfail() -> None:
    async def run(ctrl: Controller) -> None:
        raise RuntimeError("should fail!")

    debugger.start(run)


def test_starts_no_decorator() -> None:
    async def run(ctrl: Controller) -> None:
        pass

    debugger.start(run)


@pytest.mark.xfail
async def test_starts_xfail(ctrl: Controller) -> None:
    raise RuntimeError("should fail")


async def test_starts(ctrl: Controller) -> None:
    pass


async def test_launch(ctrl: Controller) -> None:
    """
    Launches a process and checks if a simple static CString can be read from it.
    """
    import pwndbg
    import pwndbg.aglib.typeinfo

    await ctrl.launch(bins.memory)

    inf = pwndbg.dbg.selected_inferior()
    addr = inf.lookup_symbol("short_str")
    string = addr.cast(pwndbg.aglib.typeinfo.char.pointer()).string()

    assert string == "some cstring here"
