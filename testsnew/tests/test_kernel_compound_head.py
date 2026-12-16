from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to


@pytest.mark.parametrize("page_index,head_index", [(0, 0), (1, 0), (2, 0), (4, 4)])
async def test_kernel_compound_head(ctrl: Controller, page_index: int, head_index: int) -> None:
    import pwndbg
    from pwndbg.aglib.kernel.macros import compound_head

    await launch_to(ctrl, bins.kernel_compound_head, "break_here")
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    page = frame.evaluate_expression(f"pages[{page_index}]")
    expected = frame.evaluate_expression(f"&pages[{head_index}]")
    head = compound_head(page)
    head_address = head.address
    assert head_address is not None
    assert int(head_address) == int(expected)
    assert head.type == page.type
