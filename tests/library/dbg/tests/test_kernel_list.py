from __future__ import annotations

from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

from ....host import Controller
from . import pwndbg_test


def _list_head(*addresses: int) -> MagicMock:
    head = MagicMock()
    head.address = 0x1000
    next_link = head.address
    for address in reversed(addresses):
        link = MagicMock()
        link.__int__.return_value = address
        link.dereference.return_value.__getitem__.return_value = next_link
        next_link = link
    head.__getitem__.return_value = next_link
    return head


@pwndbg_test
@pytest.mark.parametrize("offset", [0, 0x18])
async def test_kernel_list_resolves_metadata_once_per_traversal(
    ctrl: Controller, offset: int
) -> None:
    import pwndbg.aglib.kernel.macros

    head = _list_head(0x2018, 0x3018, 0x4018)
    entry_type = MagicMock()
    entry_type.offsetof.return_value = offset
    with (
        patch("pwndbg.aglib.typeinfo.load", return_value=entry_type) as load,
        patch("pwndbg.aglib.memory.get_typed_pointer", side_effect=lambda typ, addr: addr) as ptr,
    ):
        iterator = pwndbg.aglib.kernel.macros.for_each_entry(head, "struct entry", "link")
        load.assert_not_called()
        assert list(iterator) == [addr - offset for addr in (0x2018, 0x3018, 0x4018)]
        load.assert_called_once_with("struct entry")
        entry_type.offsetof.assert_called_once_with("link")
        assert all(call.args[0] is entry_type for call in ptr.call_args_list)

        # A later traversal must resolve fresh metadata after an inferior change.
        other_type = MagicMock()
        other_type.offsetof.return_value = offset + 8
        load.return_value = other_type
        assert list(pwndbg.aglib.kernel.macros.for_each_entry(head, "struct entry", "link")) == [
            addr - offset - 8 for addr in (0x2018, 0x3018, 0x4018)
        ]
        assert load.call_count == 2
        assert ptr.call_args.args[0] is other_type


@pwndbg_test
async def test_kernel_list_empty_needs_no_metadata(ctrl: Controller) -> None:
    import pwndbg.aglib.kernel.macros

    with patch("pwndbg.aglib.typeinfo.load") as load:
        assert (
            list(pwndbg.aglib.kernel.macros.for_each_entry(_list_head(), "missing", "link")) == []
        )
        load.assert_not_called()


@pwndbg_test
@pytest.mark.parametrize("missing_type", [True, False])
async def test_kernel_list_missing_metadata(ctrl: Controller, missing_type: bool) -> None:
    import pwndbg.aglib.kernel.macros
    from pwndbg.dbg_mod import DebuggerError

    entry_type = MagicMock()
    entry_type.offsetof.return_value = None
    message = "Type 'struct entry' not found" if missing_type else "Cannot determine offset"
    with (
        patch("pwndbg.aglib.typeinfo.load", return_value=None if missing_type else entry_type),
        pytest.raises(DebuggerError, match=message),
    ):
        list(pwndbg.aglib.kernel.macros.for_each_entry(_list_head(0x2018), "struct entry", "link"))
