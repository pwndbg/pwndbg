from __future__ import annotations

import pytest

from ....host import Controller
from . import get_binary
from . import pwndbg_test


@pwndbg_test
async def test_lldb_register_prefers_advertised_name(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() != DebuggerType.LLDB:
        pytest.skip("LLDB register aliases")

    import pwndbg.dbg_mod.lldb

    await ctrl.launch(get_binary("reference-binary.native.out"))
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    name = pwndbg.aglib.arch.reg_set.retval
    assert name is not None
    original = frame.regs().by_name(name)
    assert original is not None
    original_value = int(original)
    rename = pwndbg.dbg_mod.lldb.rename_register

    # Model a remote stub that advertises the original register spelling, while
    # the native LLDB alias does not exist in that target's register set.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            pwndbg.dbg_mod.lldb,
            "rename_register",
            lambda candidate, proc: (
                "__missing_alias__" if candidate == name else rename(candidate, proc)
            ),
        )
        register = frame.regs().by_name(name)
        assert register is not None
        assert int(register) == original_value
        try:
            assert frame.reg_write(name, 0x1234)
            written = frame.regs().by_name(name)
            assert written is not None
            assert int(written) == 0x1234
        finally:
            assert frame.reg_write(name, original_value)


@pwndbg_test
async def test_lldb_register_falls_back_to_native_alias(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() != DebuggerType.LLDB:
        pytest.skip("LLDB register aliases")

    import pwndbg.dbg_mod.lldb

    await ctrl.launch(get_binary("reference-binary.native.out"))
    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    name = pwndbg.aglib.arch.reg_set.retval
    assert name is not None
    register = frame.regs().by_name(name)
    assert register is not None
    rename = pwndbg.dbg_mod.lldb.rename_register

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            pwndbg.dbg_mod.lldb,
            "rename_register",
            lambda candidate, proc: (
                name if candidate == "__test_alias__" else rename(candidate, proc)
            ),
        )
        alias = frame.regs().by_name("__test_alias__")
        assert alias is not None
        assert int(alias) == int(register)
        assert frame.regs().by_name("__unknown_register__") is None
