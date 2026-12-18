from __future__ import annotations

import cProfile

import pytest

from ....host import Controller
from . import get_binary
from . import launch_to
from . import pwndbg_test

KERNEL_LIST_BINARY = get_binary("kernel_list.native.out")


@pytest.mark.parametrize(
    "head_name,typename,entries_name",
    [
        ("zero_head", "struct entry_zero", "zero_entries"),
        ("offset_head", "struct entry_offset", "offset_entries"),
    ],
    ids=["link-first", "link-after-value"],
)
@pwndbg_test
async def test_kernel_list_traversal(
    ctrl: Controller, head_name: str, typename: str, entries_name: str
) -> None:
    import pwndbg
    import pwndbg.aglib.typeinfo
    from pwndbg.aglib.kernel.macros import for_each_entry

    await launch_to(ctrl, KERNEL_LIST_BINARY, "break_here")
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    head = frame.evaluate_expression(head_name)
    expected_addresses = [int(frame.evaluate_expression(f"&{entries_name}[{i}]")) for i in range(3)]

    for _ in range(2):
        # Profile actual debugger calls rather than replacing type resolution.
        # A new traversal must resolve the type again, but only once per list.
        profiler = cProfile.Profile()
        entries = profiler.runcall(list, for_each_entry(head, typename, "link"))
        assert [int(entry) for entry in entries] == expected_addresses
        assert [int(entry.dereference()["value"]) for entry in entries] == [11, 22, 33]
        load_calls = [
            call.callcount
            for call in profiler.getstats()
            if call.code == pwndbg.aglib.typeinfo.load.__code__
        ]
        assert load_calls == [1]


@pwndbg_test
async def test_kernel_list_empty_needs_no_metadata(ctrl: Controller) -> None:
    import pwndbg
    from pwndbg.aglib.kernel.macros import for_each_entry

    await launch_to(ctrl, KERNEL_LIST_BINARY, "break_here")
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    head = frame.evaluate_expression("empty_head")
    assert list(for_each_entry(head, "struct missing_entry", "link")) == []


@pytest.mark.parametrize(
    "typename,field,message",
    [
        ("struct missing_entry", "link", "Type 'struct missing_entry' not found"),
        ("struct entry_offset", "missing_link", "Cannot determine offset of 'missing_link'"),
    ],
    ids=["type", "field"],
)
@pwndbg_test
async def test_kernel_list_missing_metadata(
    ctrl: Controller, typename: str, field: str, message: str
) -> None:
    import pwndbg
    from pwndbg.aglib.kernel.macros import for_each_entry
    from pwndbg.dbg_mod import DebuggerError

    await launch_to(ctrl, KERNEL_LIST_BINARY, "break_here")
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    entries = for_each_entry(frame.evaluate_expression("offset_head"), typename, field)
    with pytest.raises(DebuggerError, match=message):
        list(entries)
