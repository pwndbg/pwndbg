"""
How the tests meet the matrix.

- `async def` tests run in the debugger, with its `Controller` as `ctrl`.
- `@pytest.mark.subject("kernel")`: what the test debugs (default: a process).
- `@pytest.mark.requires("procfs", arch="x86_64", os="linux")`: what the cell must have.
- `@pytest.mark.known_bug("why", debugger=..., profile=..., os=..., arch=..., hangs=False)`:
  xfail in the matching cells (skip if the bug makes the test hang).
- `@pytest.mark.libcs(kind="glibc", features={"tcache"}, variants=("debug", "nodebug"))`:
  one test case per libc, passed as the `libc` argument.

The cell comes from the test runner (see testsnew/harness/model.py). This file
runs both when the runner collects the tests and in the debugger that runs one,
so both decide the same about skips and xfails.
"""

from __future__ import annotations

import inspect
from collections.abc import Iterable

import pytest

from testsnew import debugger
from testsnew.binaries import libcs
from testsnew.binaries.libcs import Libc
from testsnew.debugger import Controller
from testsnew.harness.model import Cell
from testsnew.harness.model import Subject
from testsnew.harness.model import current_cell


def pytest_configure(config: pytest.Config) -> None:
    for line in (
        "subject(name): what the test debugs: process (the default), kernel or firmware",
        "requires(*capabilities, arch=None, os=None): what the cell the test runs in must have",
        (
            "known_bug(reason, *, debugger=None, profile=None, os=None, arch=None, hangs=False): "
            "a bug in the matching cells, xfail there (skip if it hangs)"
        ),
        "libcs(kind='glibc', features=(), variants=('debug',)): one test case per libc",
    ):
        config.addinivalue_line("markers", line)


@pytest.fixture
def ctrl() -> None:
    """
    The `Controller` of the debugger the test runs in; a placeholder for
    pytest, `pytest_pyfunc_call` passes the real one.
    """


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> bool | None:
    test = pyfuncitem.obj
    if not inspect.iscoroutinefunction(test):
        return None
    args = {name: pyfuncitem.funcargs[name] for name in pyfuncitem._fixtureinfo.argnames}

    async def run(controller: Controller) -> None:
        await test(**{**args, "ctrl": controller})

    print(f"[+] Launching test {test.__name__}")
    debugger.start(run)
    return True


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    mark = metafunc.definition.get_closest_marker("libcs")
    if mark is None:
        return
    kind = mark.kwargs.get("kind", "glibc")
    features = frozenset(mark.kwargs.get("features", ()))
    variants = tuple(mark.kwargs.get("variants", ("debug",)))
    params = []
    for libc, why in libcs.select(kind, features, variants, current_cell().target):
        params.append(
            pytest.param(libc, id=libc.id, marks=[pytest.mark.skip(reason=why)] if why else [])
        )
    metafunc.parametrize("libc", params)


def _as_set(value: str | Iterable[str] | None) -> set[str] | None:
    if value is None:
        return None
    return {value} if isinstance(value, str) else set(value)


def _skip_reason(item: pytest.Item, cell: Cell) -> str | None:
    mark = item.get_closest_marker("subject")
    subject = Subject(mark.args[0]) if mark else Subject.PROCESS
    if subject != cell.profile.subject:
        return f"a {subject.value} test, the cell debugs a {cell.profile.subject.value}"

    capabilities = cell.capabilities()
    for mark in item.iter_markers("requires"):
        missing = set(mark.args) - capabilities
        if missing:
            return f"needs {', '.join(sorted(missing))}, which {cell.name} doesn't have"
        for key, actual in (("arch", cell.target.arch), ("os", cell.target.os)):
            wanted = _as_set(mark.kwargs.get(key))
            if wanted is not None and actual not in wanted:
                return f"needs {key} {'/'.join(sorted(wanted))}, the target is {cell.target}"

    callspec = getattr(item, "callspec", None)
    libc = callspec.params.get("libc") if callspec is not None else None
    if isinstance(libc, Libc):
        why = libc.unavailable_reason(cell.target)
        if why is not None:
            return why
    return None


def _matches(mark: pytest.Mark, cell: Cell) -> bool:
    for key, actual in (
        ("debugger", cell.debugger),
        ("profile", cell.profile.name),
        ("os", cell.target.os),
        ("arch", cell.target.arch),
    ):
        wanted = _as_set(mark.kwargs.get(key))
        if wanted is not None and actual not in wanted:
            return False
    return True


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    cell = current_cell()
    for item in items:
        reason = _skip_reason(item, cell)
        if reason is not None:
            item.add_marker(pytest.mark.skip(reason=reason))
            continue
        for mark in item.iter_markers("known_bug"):
            if not _matches(mark, cell):
                continue
            why = mark.args[0] if mark.args else "known bug"
            if mark.kwargs.get("hangs"):
                item.add_marker(pytest.mark.skip(reason=f"known bug, hangs: {why}"))
            else:
                item.add_marker(pytest.mark.xfail(reason=f"known bug: {why}", strict=False))
            break
