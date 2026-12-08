from __future__ import annotations

import cProfile
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import pytest

from ....host import Controller
from . import get_binary
from . import pwndbg_test


def check_eflags_read_write(raw_name: str) -> None:
    import pwndbg
    from pwndbg.dbg_mod.lldb import LLDBFrame
    from pwndbg.dbg_mod.lldb import LLDBValue
    from pwndbg.dbg_mod.lldb import rename_register

    frame = pwndbg.dbg.selected_frame()
    assert isinstance(frame, LLDBFrame)

    # Read LLDB's actual register independently of Pwndbg's name translation.
    raw = frame.inner.FindRegister(raw_name)
    assert raw.IsValid()
    assert raw.GetName() == raw_name
    assert raw.GetError().Success()
    original = raw.GetValueAsUnsigned()
    register = frame.regs().by_name("eflags")
    assert isinstance(register, LLDBValue)
    assert register.inner.GetName() == raw_name
    assert int(register) == original

    # New frame wrappers must reuse the name resolved for this process.
    with cProfile.Profile() as profile:
        for _ in range(3):
            current = pwndbg.dbg.selected_frame()
            assert current is not None
            register = current.regs().by_name("eflags")
            assert register is not None
            assert int(register) == original
    assert not any(entry.code is rename_register.__code__ for entry in profile.getstats())

    try:
        # Flip only CF while stopped; preserve reserved and control bits.
        changed = original ^ 1
        assert frame.reg_write("eflags", changed)
        assert frame.inner.FindRegister(raw_name).GetValueAsUnsigned() == changed
        written = frame.regs().by_name("eflags")
        assert written is not None
        assert int(written) == changed
    finally:
        assert frame.reg_write("eflags", original)
        assert frame.inner.FindRegister(raw_name).GetValueAsUnsigned() == original
        restored = frame.regs().by_name("eflags")
        assert restored is not None
        assert int(restored) == original


@pwndbg_test
async def test_lldb_eflags_native(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() != DebuggerType.LLDB:
        pytest.skip("LLDB register aliases")

    await ctrl.launch(get_binary("reference-binary.native.out"))
    if pwndbg.aglib.arch.name != "x86-64":
        pytest.skip("The eflags/rflags alias is specific to x86-64")

    check_eflags_read_write("rflags")


@pytest.mark.skipif(sys.platform != "linux", reason="QEMU user mode requires Linux")
@pwndbg_test
async def test_lldb_eflags_qemu(ctrl: Controller) -> None:
    import pwndbg
    from pwndbg.dbg_mod import DebuggerType
    from pwndbg.dbg_mod import NoInferior

    if pwndbg.dbg.name() != DebuggerType.LLDB:
        pytest.skip("LLDB register aliases")
    qemu = shutil.which("qemu-x86_64")
    if qemu is None:
        pytest.skip("qemu-x86_64 is not installed")
    binary = get_binary("reference-binary.qemu-x86-64.out")
    assert binary.is_file(), f"Build {binary.name} with tests/binaries/host/Makefile"

    await ctrl.disable_debuginfod()
    await ctrl.execute(f"target create {shlex.quote(str(binary))}")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    with tempfile.TemporaryFile(mode="w+") as log:
        with subprocess.Popen(
            [qemu, "-g", str(port), str(binary)],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
        ) as process:
            try:
                deadline = time.monotonic() + 15
                while True:
                    await ctrl.execute(f"gdb-remote 127.0.0.1:{port}")
                    try:
                        if pwndbg.dbg.selected_inferior().alive():
                            break
                    except NoInferior:
                        pass
                    if process.poll() is not None or time.monotonic() >= deadline:
                        log.seek(0)
                        pytest.fail(f"Could not connect to QEMU: {log.read()}")
                    time.sleep(0.05)

                check_eflags_read_write("eflags")
            finally:
                process.kill()
