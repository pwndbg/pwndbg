from __future__ import annotations

from ....buildsystem import bins
from ....host import Controller


async def test_function_base(ctrl: Controller) -> None:
    await ctrl.disable_debuginfod()
    await ctrl.launch(bins.reference_binary)

    result = (await ctrl.execute_and_capture('p/x $base("reference-binary")')).strip()

    assert result.startswith("$1 = 0x") and result.endswith("000")
