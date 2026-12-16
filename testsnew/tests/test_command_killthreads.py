from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

REFERENCE_BINARY_THREADS = bins.multiple_threads


def wait_until(predicate: Callable[[], bool], timeout: int = 10) -> None:
    """
    Waits until the predicate returns True or timeout is reached.
    """
    counter = 0.0
    while True:
        if predicate():
            return
        time.sleep(0.1)
        counter += 0.1
        if counter > timeout:
            assert False, "Timeout reached"


@pytest.mark.requires("debugger:gdb", "threads", "libc", os="linux")
async def test_command_killthreads_kills_all_threads_except_current(ctrl: Controller) -> None:
    import pwndbg

    await launch_to(ctrl, REFERENCE_BINARY_THREADS, "break_here")
    wait_until(lambda: len(pwndbg.dbg.selected_inferior().threads()) == 3)

    await ctrl.execute("killthreads --all")

    # check if only one thread is left
    wait_until(lambda: len(pwndbg.dbg.selected_inferior().threads()) == 1)


@pytest.mark.requires("debugger:gdb", "threads", "libc", os="linux")
async def test_command_killthreads_kills_specific_thread(ctrl: Controller) -> None:
    import pwndbg

    await launch_to(ctrl, REFERENCE_BINARY_THREADS, "break_here")
    initial_thread_count = len(pwndbg.dbg.selected_inferior().threads())
    # check if thread with id 3 exists
    wait_until(
        lambda: (
            len(
                [
                    thread
                    for thread in pwndbg.dbg.selected_inferior().threads()
                    if thread.index() == 3
                ]
            )
            == 1
        )
    )
    await ctrl.execute("killthreads 3")
    # check if the thread was killed, and no other thread was killed
    wait_until(
        lambda: (
            len(
                [
                    thread
                    for thread in pwndbg.dbg.selected_inferior().threads()
                    if thread.index() == 3
                ]
            )
            == 0
        )
    )
    assert len(pwndbg.dbg.selected_inferior().threads()) == initial_thread_count - 1

    await ctrl.execute("kill")


@pytest.mark.requires("debugger:gdb", "threads", "libc", os="linux")
async def test_command_killthreads_produces_error_when_unknown_thread_passed(
    ctrl: Controller,
) -> None:
    import pwndbg

    await launch_to(ctrl, REFERENCE_BINARY_THREADS, "break_here")
    # check if thread with id 3 exists
    assert (
        len([thread for thread in pwndbg.dbg.selected_inferior().threads() if thread.index() == 3])
        == 1
    )

    out = await ctrl.execute_and_capture("killthreads 999")
    assert "Thread ID 999 does not exist" in out

    await ctrl.execute("kill")


@pytest.mark.requires("debugger:gdb")
async def test_command_killthreads_before_binary_start(ctrl: Controller) -> None:
    result = await ctrl.execute_and_capture("killthreads")
    assert "The program is not being run" in result
