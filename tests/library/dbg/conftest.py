from __future__ import annotations

import inspect

import pytest

from ... import host


@pytest.fixture
def ctrl() -> None:
    """Reserve the ctrl argument for the controller created by host.start()."""


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> bool | None:
    """Run async tests in the debugger and leave synchronous tests to pytest."""
    test = pyfuncitem.obj
    if not inspect.iscoroutinefunction(test):
        return None

    async def run(ctrl: host.Controller) -> None:
        # funcargs also contains autouse fixtures and dependencies of other fixtures.
        params = inspect.signature(test).parameters
        kwargs = {name: value for name, value in pyfuncitem.funcargs.items() if name in params}
        if "ctrl" in kwargs:
            kwargs["ctrl"] = ctrl
        await test(**kwargs)

    print(f"[+] Launching test {test.__name__} asynchronously")
    host.start(run)
    return True
