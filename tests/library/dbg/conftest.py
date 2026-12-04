from __future__ import annotations

import inspect

import pytest

from ... import host
from ...host import Controller


@pytest.fixture
def ctrl() -> None:
    """
    The `Controller` of the debugger the test runs in.

    This fixture is only a placeholder: `pytest_pyfunc_call` passes the real
    controller to the test.
    """


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> bool | None:
    """
    Runs the `async def` tests in the debugger, with its controller as `ctrl`.

    pytest can't run coroutines on its own: the test host (see
    tests/host/gdb/pytests_launcher.py and tests/host/lldb/launch_guest.py)
    replaces `host.start` with a function that runs one in its debugger.
    """
    test = pyfuncitem.obj
    if not inspect.iscoroutinefunction(test):
        return None

    # The same arguments pytest would pass (see _pytest.python.pytest_pyfunc_call).
    args = {name: pyfuncitem.funcargs[name] for name in pyfuncitem._fixtureinfo.argnames}

    async def run(controller: Controller) -> None:
        await test(**{**args, "ctrl": controller})

    print(f"[+] Launching test {test.__name__} asynchronously")
    host.start(run)
    return True
