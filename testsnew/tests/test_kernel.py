from __future__ import annotations

import pytest

from testsnew.debugger import Controller
from testsnew.debugger.kernel import KernelGuest
from testsnew.tests import kernel_diagnostics as diagnostics
from testsnew.tests.kernel_helpers import expect_lldb_symbol_file_bug

pytestmark = pytest.mark.kernels(variants=True)


async def test_kversion(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    banner = await ctrl.execute_and_capture("kversion")
    assert banner.split()[:3] == ["Linux", "version", kernel_guest.image.release], banner


async def test_kcmdline(
    ctrl: Controller, kernel_guest: KernelGuest, caplog: pytest.LogCaptureFixture
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    cmdline = await ctrl.execute_and_capture("kcmdline")
    diagnostics.check_kcmdline(cmdline, caplog.messages)


async def test_kconfig(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    config = await ctrl.execute_and_capture("kconfig")
    diagnostics.check_kconfig(config)


async def test_kchecksec(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    report = await ctrl.execute_and_capture("kchecksec")
    diagnostics.check_kchecksec(report)


async def test_kdmesg(
    ctrl: Controller, kernel_guest: KernelGuest, caplog: pytest.LogCaptureFixture
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib.kernel

    log = await ctrl.execute_and_capture("kdmesg")
    timed_log = None
    if pwndbg.aglib.kernel.has_debug_info():
        timed_log = await ctrl.execute_and_capture("kdmesg -T")
    diagnostics.check_kdmesg(log, timed_log, caplog.messages)


async def test_krelease(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    release = diagnostics.check_krelease()
    numeric_release = kernel_guest.image.release.partition("-")[0]
    assert release == tuple(int(part) for part in numeric_release.split("."))


async def test_nproc(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    diagnostics.check_nproc()


async def test_callstack_readable(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    diagnostics.check_callstack_readable()


async def test_slab_list(
    ctrl: Controller,
    kernel_guest: KernelGuest,
    caplog: pytest.LogCaptureFixture,
    request: pytest.FixtureRequest,
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    expect_lldb_symbol_file_bug(ctrl, request)
    listing = await ctrl.execute_and_capture("slab list")
    diagnostics.check_slab_list(listing, caplog.messages)


@pytest.mark.requires(arch="x86_64")
async def test_x64_extra_registers_under_kernel_mode(
    ctrl: Controller, kernel_guest: KernelGuest
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    output = await ctrl.execute_and_capture("context")
    diagnostics.check_x86_context_labels(output)


async def test_kmod(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    diagnostics.check_kmod(await ctrl.execute_and_capture("kmod"))


@pytest.mark.known_bug("msr can deadlock in exec_shellcode", hangs=True)
@pytest.mark.requires(arch=("x86", "x86_64"))
async def test_msr_read(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    named = await ctrl.execute_and_capture("msr MSR_LSTAR")
    numeric = await ctrl.execute_and_capture("msr 0xc0000082")
    assert int(named.split(":\t", 1)[1], 16) == int(numeric.split(":\t", 1)[1], 16)


@pytest.mark.known_bug("msr can deadlock in exec_shellcode", hangs=True)
@pytest.mark.requires(arch=("x86", "x86_64"))
async def test_msr_write(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    previous = await ctrl.execute_and_capture("msr MSR_LSTAR")
    previous_value = int(previous.split(":\t", 1)[1], 16)
    new_value = 0x4141414142424242
    try:
        await ctrl.execute(f"msr MSR_LSTAR -w {new_value}")
        output = await ctrl.execute_and_capture("msr 0xc0000082")
        assert int(output.split(":\t", 1)[1], 16) == new_value
    finally:
        await ctrl.execute(f"msr MSR_LSTAR -w {previous_value}")
