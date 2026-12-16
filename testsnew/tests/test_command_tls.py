from __future__ import annotations

import re

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import Debuggee
from testsnew.debugger import launch_to

pytestmark = pytest.mark.requires("procfs", "libc", arch=("x86", "x86_64"), os="linux")

TLS_X86_64_BINARY = bins.tls_x86_64.on("x86_64-linux-gnu")
TLS_I386_BINARY = bins.tls_i386.on("x86-linux-gnu")


# TODO: Support other architectures
@pytest.mark.parametrize(
    "binary",
    [
        pytest.param(
            TLS_X86_64_BINARY,
            marks=pytest.mark.known_bug(
                "tls validates the TLS address through vmmap, unavailable in LLDB QEMU-user "
                "(https://github.com/pwndbg/pwndbg/issues/2631)",
                debugger="lldb",
                profile="process/qemu-user",
            ),
        ),
        TLS_I386_BINARY,
    ],
    ids=["x86-64", "i386"],
)
async def test_tls_address_and_command(ctrl: Controller, binary: Debuggee) -> None:
    import pwndbg.aglib.tls
    import pwndbg.aglib.typeinfo
    import pwndbg.aglib.vmmap
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() == DebuggerType.LLDB and binary == TLS_I386_BINARY:
        pytest.skip("TLS commands are flaky in LLDB on i386")
        return

    await launch_to(ctrl, binary, "break_here")

    frame = pwndbg.dbg.selected_frame()
    assert frame is not None
    expected_tls_address = int(frame.evaluate_expression("(void *)tls_address"))

    assert pwndbg.aglib.tls.find_address_with_register() == expected_tls_address

    assert pwndbg.aglib.tls.find_address_with_pthread_self() == expected_tls_address

    output = await ctrl.execute_and_capture("tls")

    assert f"Thread Local Storage (TLS) base: {expected_tls_address:#x}" in output
    assert "TLS is located at:\n" in output
    assert f"{pwndbg.aglib.vmmap.find(expected_tls_address)}\n" in output

    output_pthread = await ctrl.execute_and_capture("tls --pthread-self")

    assert f"Thread Local Storage (TLS) base: {expected_tls_address:#x}" in output_pthread
    assert "TLS is located at:\n" in output_pthread
    assert f"{pwndbg.aglib.vmmap.find(expected_tls_address)}\n" in output_pthread

    # Argument `-a`
    output_all = await ctrl.execute_and_capture("tls --all")

    assert f"Thread Local Storage (TLS) base: {expected_tls_address:#x}" in output_all
    assert "TLS is located at:\n" in output_all
    assert f"{pwndbg.aglib.vmmap.find(expected_tls_address)}\n" in output_all
    truncated = "Output truncated. Rerun with option -a to display the full output."
    assert truncated not in output_all

    if pwndbg.aglib.typeinfo.load("tcbhead_t") is not None:
        assert truncated in output
        assert truncated in output_pthread
    else:
        # Without libc debug information, tls deliberately falls back to
        # telescope. The first x86 TLS word points back to its own address.
        for dump in (output, output_pthread, output_all):
            assert truncated not in dump
            assert "Dumping the address:\n" in dump
            assert re.search(
                rf"^00:0000│[^\n]*\b{expected_tls_address:#x} ◂— {expected_tls_address:#x}$",
                dump,
                re.MULTILINE,
            )
