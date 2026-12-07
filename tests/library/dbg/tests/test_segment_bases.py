from __future__ import annotations

import sys

import pytest

from ....host import Controller
from . import get_binary
from . import launch_to
from . import pwndbg_test

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Uses Linux x86 TLS fixtures")


@pwndbg_test
async def test_segment_bases_i386(ctrl: Controller) -> None:
    import pwndbg.aglib

    await launch_to(ctrl, get_binary("segment_bases.i386.out"), "break_here")

    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    assert int(frame.evaluate_expression("setup_result")) == 0
    register_names = ("fs_base", "gs_base", "i386_tls_gdt_0", "i386_tls_gdt_1", "i386_tls_gdt_2")
    if not any(frame.regs().by_name(name) is not None for name in register_names):
        pytest.skip("Debugger exposes neither segment bases nor i386 TLS GDT registers")

    expected_fs_base = int(frame.evaluate_expression("(void *)&fs_data"))
    expected_gs_base = int(frame.evaluate_expression("(void *)gs_base"))
    assert expected_fs_base != 0
    assert expected_gs_base != 0
    assert pwndbg.aglib.regs.fsbase == expected_fs_base
    assert pwndbg.aglib.regs.gsbase == expected_gs_base

    await ctrl.cont()

    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    fs = frame.regs().by_name("fs")
    assert fs is not None
    assert int(fs) == 0
    assert pwndbg.aglib.regs.fsbase == 0
    assert pwndbg.aglib.regs.gsbase == expected_gs_base


@pwndbg_test
async def test_segment_bases_x86_64(ctrl: Controller) -> None:
    import pwndbg.aglib

    await launch_to(ctrl, get_binary("tls.x86-64.out"), "break_here")

    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    fs_base = frame.regs().by_name("fs_base")
    gs_base = frame.regs().by_name("gs_base")
    assert fs_base is not None
    assert gs_base is not None
    assert pwndbg.aglib.regs.fsbase == int(fs_base)
    assert pwndbg.aglib.regs.gsbase == int(gs_base)
    assert pwndbg.aglib.regs.fsbase == int(frame.evaluate_expression("(void *)tls_address"))
