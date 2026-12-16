from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

REFERENCE_BINARY = bins.reference_binary


@pytest.mark.requires("debugger:gdb")
async def test_function_base(ctrl: Controller) -> None:
    await ctrl.launch(REFERENCE_BINARY)

    result = (await ctrl.execute_and_capture('p/x $base("reference-binary")')).strip()

    assert result.startswith("$1 = 0x") and result.endswith("000")
