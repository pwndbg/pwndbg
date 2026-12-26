"""Check that host.start() and the async pytest hook run tests and propagate failures."""

from __future__ import annotations

import pytest

from .... import host
from ....buildsystem import bins
from ....host import Controller


@pytest.mark.xfail(raises=RuntimeError, strict=True)
def test_starts_no_decorator_xfail() -> None:
    async def run(ctrl: Controller):
        raise RuntimeError("should fail!")

    host.start(run)


def test_starts_no_decorator() -> None:
    async def run(ctrl: Controller):
        pass

    host.start(run)


@pytest.mark.xfail(raises=RuntimeError, strict=True)
async def test_starts_xfail(ctrl: Controller) -> None:
    raise RuntimeError("should fail")


async def test_starts(ctrl: Controller) -> None:
    assert isinstance(ctrl, Controller)


async def test_launch(ctrl: Controller) -> None:
    """
    Launches a process and checks if a simple static CString can be read from it.
    """
    import pwndbg
    import pwndbg.aglib.typeinfo

    path = await ctrl.launch(bins.memory)
    assert path.is_file()
    assert path.name == bins.memory.filename

    inf = pwndbg.dbg.selected_inferior()
    addr = inf.lookup_symbol("short_str")
    string = addr.cast(pwndbg.aglib.typeinfo.char.pointer()).string()

    assert string == "some cstring here"
