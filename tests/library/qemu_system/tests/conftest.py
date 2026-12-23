from __future__ import annotations

import gdb
import pytest

import pwndbg
import pwndbg.aglib.kernel
import pwndbg.aglib.memory
import pwndbg.lib.cache


@pytest.fixture(autouse=True)  # run for every test
def kernel_context() -> None:
    # Because of a qemu bug, on aarch64 we cannot read/write kernel memory if
    # the CPU is in userspace. Go into kernel space before proceeding with
    # the test.
    # https://gitlab.com/qemu-project/qemu/-/work_items/5242

    if not pwndbg.aglib.kernel.paging.enabled:
        # for some reasons i don't understand, we sometimes attach to the kernel
        # at the exact moment the CPU (re)sets (addr 0x40000000)
        # this needs to be investigated, but for now, just let the test proceed & fail
        # (maybe fixed by `set tcp connect-timeout 70` in system-tests.sh ?)
        return
    if pwndbg.aglib.memory.is_kernel(pwndbg.aglib.regs.pc):
        # if we are in kernel, let the test proceed normally
        return

    # if we are in userspace, break into the kernel
    gdb.execute("tbreak update_process_times", to_string=True)
    gdb.execute("continue", to_string=True)
    # FIXME: really, this shouldn't be necessary, our code should not
    # kill itself permenantly if we attach into userspace
    pwndbg.lib.cache.clear_caches()
