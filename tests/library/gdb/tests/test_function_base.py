from __future__ import annotations

from ....host import Controller
from . import get_binary

REFERENCE_BINARY = get_binary("reference-binary.native.out")


async def test_function_base(ctrl: Controller) -> None:
    await ctrl.disable_debuginfod()
    await ctrl.launch(REFERENCE_BINARY)

    result = (await ctrl.execute_and_capture('p/x $base("reference-binary")')).strip()

    assert result.startswith("$1 = 0x") and result.endswith("000")
