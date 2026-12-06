"""Kernel task and syscall commands ported from the QEMU-system suite."""

from __future__ import annotations

import re

import pytest

from testsnew.debugger import Controller
from testsnew.debugger.kernel import KernelGuest
from testsnew.tests import kernel_diagnostics as diagnostics
from testsnew.tests.kernel_helpers import expect_lldb_symbol_file_bug

pytestmark = pytest.mark.kernels(variants=True)


async def test_ksyscalls(
    ctrl: Controller, kernel_guest: KernelGuest, caplog: pytest.LogCaptureFixture
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib.kernel

    output = await ctrl.execute_and_capture("ksyscalls")
    if not pwndbg.aglib.kernel.has_debug_symbols():
        diagnostics.check_missing_kernel_symbols("ksyscalls", caplog.messages)
        return
    assert "entries found at" in output or "sys_call_table symbol was not found" in output


async def test_ktask(
    ctrl: Controller, kernel_guest: KernelGuest, request: pytest.FixtureRequest
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib
    import pwndbg.color
    from pwndbg.dbg_mod import BreakpointLocation

    expect_lldb_symbol_file_bug(ctrl, request)
    # PID 1 has a user address space and console descriptors at finalize_exec.
    # Earlier usermode helpers may also exec, so wait specifically for init.
    inferior = pwndbg.dbg.selected_inferior()
    address = inferior.lookup_symbol("finalize_exec")
    assert address is not None, "no symbol finalize_exec"
    breakpoint = inferior.break_at(BreakpointLocation(int(address)))
    try:
        for _ in range(32):
            await ctrl.cont()
            assert pwndbg.aglib.regs.pc == int(address)
            output = pwndbg.color.strip(await ctrl.execute_and_capture("kcurrent"))
            match = re.search(r"\[pid (\d+)\]", output)
            assert match is not None, output
            if int(match.group(1)) == 1:
                assert "user task" in output
                break
        else:
            pytest.fail("PID 1 did not reach finalize_exec within 32 execs")
    finally:
        breakpoint.remove()

    output = pwndbg.color.strip(await ctrl.execute_and_capture("ktask"))
    assert "task @" in output
    assert any("[pid 1]" in line and "user task" in line for line in output.splitlines())

    output = pwndbg.color.strip(await ctrl.execute_and_capture("kcurrent"))
    assert "task @" in output
    output = pwndbg.color.strip(await ctrl.execute_and_capture("kstack"))
    assert "canary =" in output
    output = pwndbg.color.strip(await ctrl.execute_and_capture("knamespace"))
    assert "_ns" in output
    output = pwndbg.color.strip(await ctrl.execute_and_capture("kcurrent --set 1"))
    assert "not found" not in output
    assert "user task" in output
    output = pwndbg.color.strip(await ctrl.execute_and_capture("kfile"))
    assert "[fileno 001]" in output
