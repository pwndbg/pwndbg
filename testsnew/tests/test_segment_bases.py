from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

pytestmark = pytest.mark.requires("libc", os="linux")

SEGMENT_BASES_I386_BINARY = bins.segment_bases_i386.on("x86-linux-gnu")
TLS_X86_64_BINARY = bins.tls_x86_64.on("x86_64-linux-gnu")


@pytest.mark.requires(arch=("x86", "x86_64"))
async def test_segment_bases_i386(ctrl: Controller) -> None:
    import pwndbg.aglib

    await launch_to(ctrl, SEGMENT_BASES_I386_BINARY, "break_here")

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


@pytest.mark.requires(arch="x86_64")
async def test_segment_bases_x86_64(ctrl: Controller) -> None:
    import pwndbg.aglib

    await launch_to(ctrl, TLS_X86_64_BINARY, "break_here")

    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    fs_base = frame.regs().by_name("fs_base")
    gs_base = frame.regs().by_name("gs_base")
    assert fs_base is not None
    assert gs_base is not None
    assert pwndbg.aglib.regs.fsbase == int(fs_base)
    assert pwndbg.aglib.regs.gsbase == int(gs_base)
    assert pwndbg.aglib.regs.fsbase == int(frame.evaluate_expression("(void *)tls_address"))
