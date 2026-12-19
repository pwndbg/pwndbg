from __future__ import annotations

import time
from collections.abc import Callable

from ....host import Controller
from . import get_binary

REFERENCE_BINARY_THREADS = get_binary("multiple_threads.native.out")


def wait_until(predicate: Callable[[], bool], timeout: int = 10) -> None:
    """
    Waits until the predicate returns True or timeout is reached.
    """
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("Timeout reached")
        time.sleep(0.1)


async def test_command_killthreads_kills_all_threads_except_current(ctrl: Controller) -> None:
    import pwndbg

    await ctrl.disable_debuginfod()
    await ctrl.launch(REFERENCE_BINARY_THREADS)

    await ctrl.execute("break break_here")
    await ctrl.cont()
    wait_until(lambda: len(pwndbg.dbg.selected_inferior().threads()) == 3)

    await ctrl.execute("killthreads --all")

    # check if only one thread is left
    wait_until(lambda: len(pwndbg.dbg.selected_inferior().threads()) == 1)


async def test_command_killthreads_kills_specific_thread(ctrl: Controller) -> None:
    import pwndbg

    await ctrl.disable_debuginfod()
    await ctrl.launch(REFERENCE_BINARY_THREADS)

    await ctrl.execute("break break_here")
    await ctrl.cont()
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


async def test_command_killthreads_produces_error_when_unknown_thread_passed(
    ctrl: Controller,
) -> None:
    import pwndbg

    await ctrl.disable_debuginfod()
    await ctrl.launch(REFERENCE_BINARY_THREADS)

    await ctrl.execute("break break_here")
    await ctrl.cont()
    # check if thread with id 3 exists
    assert (
        len([thread for thread in pwndbg.dbg.selected_inferior().threads() if thread.index() == 3])
        == 1
    )

    out = await ctrl.execute_and_capture("killthreads 999")
    assert "Thread ID 999 does not exist" in out

    await ctrl.execute("kill")


async def test_command_killthreads_before_binary_start(ctrl: Controller) -> None:
    result = await ctrl.execute_and_capture("killthreads")
    assert "The program is not being run" in result
