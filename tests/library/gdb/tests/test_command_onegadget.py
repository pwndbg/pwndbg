from __future__ import annotations

from unittest.mock import patch

from ....host import Controller
from . import get_binary
from . import require_loader

X86_64_BINARY = get_binary("onegadget.x86-64.out")
I386_BINARY = get_binary("onegadget.i386.out")

X86_64_ONEGADGET_OUTPUT = """\
0x80bd0 posix_spawn(rbx+0xe0, "/bin/sh", rdx, rbp, rsp+0x60, environ)
constraints:
  address rsp+0x78 is writable
  rsp & 0xf == 0
  rcx == NULL || {rcx, (u64)(xmm0 >> 64), [rsp+0x70], NULL} is a valid argv
  rbx+0xe0 == NULL || writable: rbx+0xe0
  rdx == NULL || (s32)[rdx+0x4] <= 0
  rbp == NULL || (u16)[rbp] == NULL

0xebc88 execve("/bin/sh", rsi, rdx)
constraints:
  address rbp-0x78 is writable
  [rsi] == NULL || rsi == NULL || rsi is a valid argv
  [rdx] == NULL || rdx == NULL || rdx is a valid envp
"""

I386_ONEGADGET_OUTPUT = """\
0xdeee3 execve("/bin/sh", [ebp-0x30], [ebp-0x2c])
constraints:
  address ebp-0x20 is writable
  ebx is the GOT address of libc
  [[ebp-0x30]] == NULL || [ebp-0x30] == NULL || [ebp-0x30] is a valid argv
  [[ebp-0x2c]] == NULL || [ebp-0x2c] == NULL || [ebp-0x2c] is a valid envp

0x172951 execl("/bin/sh", eax)
constraints:
  esi is the GOT address of libc
  eax == NULL
"""


async def test_find_x86_64_onegadget(ctrl: Controller) -> None:
    await ctrl.launch(X86_64_BINARY)
    await ctrl.execute("break break_here")
    await ctrl.cont()

    with (
        patch("shutil.which", return_value="one_gadget"),
        patch("subprocess.check_output", return_value=X86_64_ONEGADGET_OUTPUT),
    ):
        await _check_x86_64_onegadget(ctrl)


async def _check_x86_64_onegadget(ctrl: Controller) -> None:
    # TODO: Find a proper way to test every possible constraint
    # TODO: Check correctness of the verbose output

    # Make all gadgets unsatisfiable
    await ctrl.execute("set $saved_rbp=$rbp")
    await ctrl.execute("set $xmm0.uint128=0xdeadbeafdeadbeaf")
    await ctrl.execute("set $rcx=$rbx=$rdx=$rbp=$rsi=0xdeadbeef")

    output = await ctrl.execute_and_capture("onegadget --verbose")

    # No gadgets should be found
    assert "Found 0 SAT gadgets" in output
    assert "Found 2 UNSAT gadgets" in output
    assert "Found 0 UNKNOWN gadgets" in output
    assert "0x80bd0" not in output
    assert "0xebc88" not in output

    # Should show unsatisfiable gadgets
    output = await ctrl.execute_and_capture("onegadget --show-unsat --verbose")
    assert "0x80bd0" in output
    assert "0xebc88" in output

    # Make 0xebc88 satisfiable
    await ctrl.execute("set $rbp=$saved_rbp")
    await ctrl.execute("set $rsi=$rdx=0")

    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 1 SAT gadgets" in output
    assert "0xebc88" in output

    # Check if rsi is a valid argv
    await ctrl.execute("set $rsi=argv")
    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 1 SAT gadgets" in output
    assert "0xebc88" in output

    # Check if rdx is a valid envp
    await ctrl.execute("set $rdx=envp")
    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 1 SAT gadgets" in output
    assert "0xebc88" in output

    # Make 0x80bd0 satisfiable and 0xebc88 unsatisfiable
    await ctrl.execute("set $rcx=0")
    await ctrl.execute("set *(unsigned long*)($rsp+0x70)=0")
    await ctrl.execute("set $rbx=buf+0x500")
    await ctrl.execute("set $rdx=buf+0x500")
    await ctrl.execute("set $rbp=0")

    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 1 SAT gadgets" in output
    assert "0x80bd0" in output

    # Check if rcx is readable, (u64)(xmm0 >> 64) is NULL
    await ctrl.execute("set $rcx=buf+0x500")
    await ctrl.execute("set $xmm0.uint128=0x0")
    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 1 SAT gadgets" in output
    assert "0x80bd0" in output

    # Check if rcx is readable, (u64)(xmm0 >> 64) is readable, [rsp+0x70] is readable
    await ctrl.execute("set $xmm0.v2_int64[1]=buf+0x500")
    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 0 SAT gadgets" in output
    assert "Found 1 UNKNOWN gadgets" in output
    assert "0x80bd0" in output

    # Should exclude unknown gadgets
    output = await ctrl.execute_and_capture("onegadget --no-unknown --verbose")
    assert "0x80bd0" not in output

    # Make 0x80bd0 satisfiable again
    await ctrl.execute("set $rcx=0")

    # Check if (s32)[rdx+0x4] <= 0
    await ctrl.execute("set *(int*)($rdx+0x4)=-1")
    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 1 SAT gadgets" in output
    assert "0x80bd0" in output


async def test_find_i386_onegadget(ctrl: Controller) -> None:
    require_loader(I386_BINARY)
    await ctrl.launch(I386_BINARY)
    await ctrl.execute("break break_here")
    await ctrl.cont()

    with (
        patch("shutil.which", return_value="one_gadget"),
        patch("subprocess.check_output", return_value=I386_ONEGADGET_OUTPUT),
    ):
        await _check_i386_onegadget(ctrl)


async def _check_i386_onegadget(ctrl: Controller) -> None:
    import pwndbg.libc

    # TODO: Find a proper way to test every possible constraint
    # TODO: Check correctness of the verbose output

    # Make all gadgets unsatisfiable
    await ctrl.execute("set $ebx=$esi=$eax=0xdeadbeaf")
    await ctrl.execute("set $saved_ebp=$ebp")
    await ctrl.execute("set $ebp=0xdeadbeaf")

    # Run onegadget
    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 0 SAT gadgets" in output
    assert "Found 2 UNSAT gadgets" in output
    assert "Found 0 UNKNOWN gadgets" in output
    assert "0xdeee3" not in output
    assert "0x172951" not in output

    # Should show unsatisfiable gadgets
    output = await ctrl.execute_and_capture("onegadget --show-unsat --verbose")
    assert "0xdeee3" in output
    assert "0x172951" in output

    # Make 0x172951 satisfiable
    glibc_got_plt = pwndbg.libc.section_address_by_name(".got.plt")
    await ctrl.execute(f"set $esi={glibc_got_plt}")
    await ctrl.execute("set $eax=0")

    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 1 SAT gadgets" in output
    assert "0x172951" in output

    # Make 0x172951 unsatisfiable again
    await ctrl.execute("set $esi=$eax=0xdeadbeaf")

    # Make 0xdeee3 satisfiable
    await ctrl.execute(f"set $ebx={glibc_got_plt}")
    await ctrl.execute("set $ebp=$saved_ebp")
    await ctrl.execute("set *(void**)($ebp-0x30)=0")
    await ctrl.execute("set *(void**)($ebp-0x2c)=envp")

    output = await ctrl.execute_and_capture("onegadget --verbose")
    assert "Found 1 SAT gadgets" in output
    assert "0xdeee3" in output


async def test_onegadget_cache(ctrl: Controller) -> None:
    await ctrl.launch(X86_64_BINARY)
    await ctrl.execute("break break_here")
    await ctrl.cont()

    with patch("shutil.which", return_value="one_gadget"):
        # Run onegadget with mock output
        with patch("subprocess.check_output", return_value=X86_64_ONEGADGET_OUTPUT):
            output = await ctrl.execute_and_capture("onegadget --show-unsat --verbose")

        # Run onegadget again to ensure we're using the cache
        with patch("subprocess.check_output", side_effect=AssertionError("Cache miss")):
            assert output == await ctrl.execute_and_capture("onegadget --show-unsat --verbose")


async def test_no_onegadget_installed(ctrl: Controller) -> None:
    await ctrl.launch(X86_64_BINARY)
    await ctrl.execute("break break_here")
    await ctrl.cont()
    with patch("shutil.which", return_value=None):
        # pwndbg should not be able to find onegadget
        output = await ctrl.execute_and_capture("onegadget")

        assert output == "Could not find one_gadget. Please ensure it's installed and in $PATH.\n"


async def test_no_libc_loaded_for_onegadget(ctrl: Controller) -> None:
    await ctrl.launch(X86_64_BINARY)
    with patch("shutil.which", return_value="one_gadget"):
        # Since we don't have a libc loaded, we should get an error message
        output = await ctrl.execute_and_capture("onegadget")

        assert output == "Could not find libc. Please ensure it's loaded.\n"
