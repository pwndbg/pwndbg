from __future__ import annotations

import cProfile

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller


@pytest.mark.requires("debugger:lldb", arch="x86_64")
async def test_lldb_eflags_read_write(ctrl: Controller) -> None:
    import pwndbg
    from pwndbg.dbg_mod.lldb import LLDBFrame
    from pwndbg.dbg_mod.lldb import LLDBValue
    from pwndbg.dbg_mod.lldb import rename_register

    await ctrl.launch(bins.reference_binary)
    frame = pwndbg.dbg.selected_frame()
    assert isinstance(frame, LLDBFrame)

    def raw_flags() -> dict[str, int]:
        # Enumerate LLDB's actual register names independently of pwndbg's
        # aliases: native LLDB exposes rflags, while QEMU exposes eflags.
        values = {}
        groups = frame.inner.GetRegisters()
        for group_index in range(groups.GetSize()):
            group = groups.GetValueAtIndex(group_index)
            for register_index in range(group.GetNumChildren()):
                register = group.GetChildAtIndex(register_index)
                name = register.GetName()
                if name in ("eflags", "rflags"):
                    assert register.GetError().Success()
                    values[name] = int(register.GetValueAsUnsigned())
        return values

    advertised = raw_flags()
    assert advertised, "LLDB must expose the x86-64 flags register"
    name = "eflags" if "eflags" in advertised else "rflags"
    original = advertised[name]
    register = frame.regs().by_name("eflags")
    assert isinstance(register, LLDBValue)
    assert register.inner.GetName() == name
    assert int(register) == original

    # Fresh frame wrappers reuse this process's resolved name, not its value.
    with cProfile.Profile() as profile:
        for _ in range(3):
            current = pwndbg.dbg.selected_frame()
            assert current is not None
            register = current.regs().by_name("eflags")
            assert register is not None
            assert int(register) == original
    assert not any(entry.code is rename_register.__code__ for entry in profile.getstats())

    try:
        # Change only the carry flag and restore it before the process resumes.
        changed = original ^ 1
        assert frame.reg_write("eflags", changed)
        register = frame.regs().by_name("eflags")
        assert register is not None
        assert int(register) == changed
        assert raw_flags()[name] == changed
    finally:
        assert frame.reg_write("eflags", original)

    assert raw_flags()[name] == original
    register = frame.regs().by_name("eflags")
    assert register is not None
    assert int(register) == original
