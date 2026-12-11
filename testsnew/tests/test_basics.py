from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller


@pytest.mark.requires("direct")
async def test_launches_reference_binary(ctrl: Controller) -> None:
    import pwndbg

    await ctrl.launch(bins.reference_binary)
    inferior = pwndbg.dbg.selected_inferior()
    assert inferior.alive()
    assert inferior.lookup_symbol("break_here") is not None
