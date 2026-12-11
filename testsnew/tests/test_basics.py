from __future__ import annotations

from dataclasses import replace

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.harness.paths import REPO_ROOT

REFERENCE_BINARY = replace(
    bins.reference_binary,
    source=REPO_ROOT / "tests/binaries/host/reference-binary.native.c",
)


@pytest.mark.requires("direct")
async def test_launches_reference_binary(ctrl: Controller) -> None:
    import pwndbg

    await ctrl.launch(REFERENCE_BINARY)
    inferior = pwndbg.dbg.selected_inferior()
    assert inferior.alive()
    assert inferior.lookup_symbol("break_here") is not None
