from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

pytestmark = pytest.mark.requires(os="linux")

DYNAMIC = bins.heap_musl_dyn
STATIC = bins.heap_musl_static

# Regression test for #3643


async def test_dynamic_detection(ctrl: Controller) -> None:
    import pwndbg

    await ctrl.disable_debuginfod()

    await launch_to(ctrl, DYNAMIC, "main")

    assert pwndbg.dbg.selected_inferior().is_dynamically_linked()


async def test_static_detection(ctrl: Controller) -> None:
    import pwndbg

    await ctrl.disable_debuginfod()

    await launch_to(ctrl, STATIC, "main")

    assert not pwndbg.dbg.selected_inferior().is_dynamically_linked()
