from __future__ import annotations

from ....buildsystem import bins
from ....host import Controller
from . import launch_to

# Regression test for #3643


async def test_dynamic_detection(ctrl: Controller) -> None:
    import pwndbg

    await ctrl.disable_debuginfod()

    await launch_to(ctrl, bins.heap_musl_dyn, "main")

    assert pwndbg.dbg.selected_inferior().is_dynamically_linked()


async def test_static_detection(ctrl: Controller) -> None:
    import pwndbg

    await ctrl.disable_debuginfod()

    await launch_to(ctrl, bins.heap_musl_static, "main")

    assert not pwndbg.dbg.selected_inferior().is_dynamically_linked()
