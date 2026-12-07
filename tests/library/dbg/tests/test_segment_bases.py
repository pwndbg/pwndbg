from __future__ import annotations

import ctypes
from types import SimpleNamespace
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

from ....host import Controller
from . import pwndbg_test


@pwndbg_test
@pytest.mark.parametrize("arch", ["i386", "x86-64"])
@pytest.mark.parametrize("regname", ["fs_base", "gs_base"])
@pytest.mark.parametrize("remote", [True, False])
async def test_segment_base_prefers_debugger_register(
    ctrl: Controller, arch: str, regname: str, remote: bool
) -> None:
    import pwndbg.aglib.regs_mod

    manager = pwndbg.aglib.regs_mod.RegisterManager()
    frame = MagicMock()
    # Keep this inside the 32-bit address space, as on i386 QEMU-user.
    expected = 0xF1234000
    with (
        patch("pwndbg.aglib.arch", SimpleNamespace(name=arch, ptrmask=0xFFFFFFFF)),
        patch("pwndbg.dbg.selected_frame", return_value=frame),
        patch.object(manager, "get_register", return_value=expected) as get_register,
        patch("pwndbg.aglib.remote.is_remote", return_value=remote),
        patch("ctypes.CDLL") as libc,
    ):
        assert manager._fs_gs_helper(regname, 0) == expected
        get_register.assert_called_once_with(regname, frame)
        libc.assert_not_called()


@pwndbg_test
@pytest.mark.parametrize("arch", ["i386", "x86-64"])
async def test_segment_base_missing_remote_register_never_uses_ptrace(
    ctrl: Controller, arch: str
) -> None:
    import pwndbg.aglib.regs_mod

    manager = pwndbg.aglib.regs_mod.RegisterManager()
    with (
        patch("pwndbg.aglib.arch", SimpleNamespace(name=arch, ptrmask=0xFFFFFFFF)),
        patch("pwndbg.dbg.selected_frame", return_value=MagicMock()),
        patch.object(manager, "get_register", return_value=None),
        patch("pwndbg.aglib.remote.is_remote", return_value=True),
        patch("ctypes.CDLL") as libc,
    ):
        assert manager._fs_gs_helper("gs_base", 0) == 0
        libc.assert_not_called()


@pwndbg_test
async def test_segment_base_local_i386_retains_ptrace_fallback(ctrl: Controller) -> None:
    import pwndbg.aglib.regs_mod

    manager = pwndbg.aglib.regs_mod.RegisterManager()
    thread = MagicMock()
    thread.ptid.return_value = 123

    def ptrace(request: int, tid: int, value: ctypes._Pointer[ctypes.c_void_p], which: int) -> int:
        value.contents.value = 0xF1234000
        return 0

    with (
        patch("pwndbg.aglib.arch", SimpleNamespace(name="i386", ptrmask=0xFFFFFFFF)),
        patch("pwndbg.dbg.selected_frame", return_value=MagicMock()),
        patch("pwndbg.dbg.selected_thread", return_value=thread),
        patch.object(manager, "get_register", return_value=None),
        patch("pwndbg.aglib.remote.is_remote", return_value=False),
        patch("ctypes.CDLL") as libc,
    ):
        libc.return_value.ptrace.side_effect = ptrace
        assert manager._fs_gs_helper("gs_base", pwndbg.aglib.regs_mod.ARCH_GET_GS) == 0xF1234000
        libc.return_value.ptrace.assert_called_once()
        args = libc.return_value.ptrace.call_args.args
        assert args[0] == pwndbg.aglib.regs_mod.PTRACE_ARCH_PRCTL
        assert args[1] == 123
        assert args[3] == pwndbg.aglib.regs_mod.ARCH_GET_GS
