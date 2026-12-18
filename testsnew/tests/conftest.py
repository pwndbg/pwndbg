"""
How the tests meet the matrix.

- `async def` tests run in the debugger, with its `Controller` as `ctrl`.
- `@pytest.mark.subject("kernel")`: select kernel cells for tests without a kernel image parameter.
- `@pytest.mark.requires("procfs", arch="x86_64", os="linux")`: what the cell must have.
- `@pytest.mark.known_bug("why", debugger=..., profile=..., os=..., arch=..., hangs=False)`:
  xfail in the matching cells (skip if the bug makes the test hang).
- `@pytest.mark.libcs(kind="glibc", features={"tcache"}, variants=("debug", "nodebug"))`:
  one test case per libc, passed as the `libc` argument.
- `@pytest.mark.kernels`: select kernel cells and pass each matching image as `kernel`.

The cell comes from the test runner (see testsnew/harness/model.py). This file
runs both when the runner collects the tests and in the debugger that runs one,
so both decide the same about skips and xfails.
"""

from __future__ import annotations

import inspect
import os
from collections.abc import Iterable
from collections.abc import Iterator

import pytest

from testsnew import debugger
from testsnew.binaries import kernel as kernels
from testsnew.binaries import libcs
from testsnew.binaries.kernel import KernelImage
from testsnew.binaries.libcs import Libc
from testsnew.debugger import Controller
from testsnew.debugger.kernel import kernel_guest as kernel_guest
from testsnew.harness.model import Cell
from testsnew.harness.model import Subject
from testsnew.harness.outcome import RESULT_ENV
from testsnew.harness.paths import TESTS_DIR
from testsnew.harness.pytest_plugin import CELLS
from testsnew.harness.pytest_plugin import DebuggerItem
from testsnew.harness.pytest_plugin import pytest_addoption as pytest_addoption
from testsnew.harness.pytest_plugin import pytest_collection_finish as pytest_collection_finish
from testsnew.harness.pytest_plugin import select_cells


def pytest_configure(config: pytest.Config) -> None:
    config.stash[CELLS] = select_cells(config)
    for line in (
        "subject(name): what the test debugs: process (the default), kernel or firmware",
        "requires(*capabilities, arch=None, os=None): what the cell the test runs in must have",
        (
            "known_bug(reason, *, debugger=None, profile=None, os=None, arch=None, hangs=False): "
            "a bug in the matching cells, xfail there (skip if it hangs)"
        ),
        "libcs(kind='glibc', features=(), variants=('debug',)): one test case per libc",
        "kernels: run on all catalog images and CPU variants matching the target",
    ):
        config.addinivalue_line("markers", line)


@pytest.fixture
def ctrl() -> None:
    """
    The `Controller` of the debugger the test runs in; a placeholder for
    pytest, `pytest_pyfunc_call` passes the real one.
    """


@pytest.fixture
def manual_context() -> Iterator[None]:
    """Let snapshot tests render context explicitly, without warming disassembly history."""
    import pwndbg.commands.context

    sections = pwndbg.commands.context.config_context_sections
    previous = sections.value
    sections.value = ""
    try:
        yield
    finally:
        sections.value = previous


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
    if "ctrl" not in metafunc.fixturenames:
        return

    # Pair catalog entries with their target instead of taking a Cartesian
    # product. The debugger must generate the same node ID for its one cell.
    cells = metafunc.config.stash[CELLS]
    if metafunc.definition.get_closest_marker("kernels"):
        metafunc.parametrize(
            ("ctrl", "kernel"),
            [
                pytest.param(cell, image, id=f"{cell.name}-{image.case_id}")
                for cell in cells
                for image in kernels.select(cell.target)
            ],
            indirect=["ctrl"],
        )
    elif mark := metafunc.definition.get_closest_marker("libcs"):
        params = []
        for cell in cells:
            for libc, why in libcs.select(
                mark.kwargs.get("kind", "glibc"),
                frozenset(mark.kwargs.get("features", ())),
                tuple(mark.kwargs.get("variants", ("debug",))),
                cell.target,
                include_system=mark.kwargs.get("include_system", True),
                system_only=mark.kwargs.get("system_only", False),
                versions=mark.kwargs.get("versions"),
                linkages=tuple(mark.kwargs.get("linkages", ("dynamic",))),
            ):
                marks = [pytest.mark.skip(reason=why)] if why else []
                params.append(pytest.param(cell, libc, id=f"{cell.name}-{libc.id}", marks=marks))
        metafunc.parametrize(("ctrl", "libc"), params, indirect=["ctrl"])
    else:
        metafunc.parametrize("ctrl", cells, ids=[cell.name for cell in cells], indirect=True)


def _as_set(value: str | Iterable[str] | None) -> set[str] | None:
    if value is None:
        return None
    return {value} if isinstance(value, str) else set(value)


def _skip_reason(item: pytest.Item, cell: Cell) -> str | None:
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
    if callspec is None:
        return None
    kernel = callspec.params.get("kernel")
    if isinstance(kernel, KernelImage):
        return kernel.unavailable_reason()
    libc = callspec.params.get("libc")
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


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    dispatch = not config.option.collectonly and RESULT_ENV not in os.environ
    selected = []
    deselected = []
    for item in items:
        if (
            not item.path.is_relative_to(TESTS_DIR)
            or not isinstance(item, pytest.Function)
            or "ctrl" not in item.fixturenames
        ):
            selected.append(item)
            continue
        cell = item.callspec.params["ctrl"]
        if not isinstance(cell, Cell):  # Empty parameter set.
            deselected.append(item)
            continue
        if mark := item.get_closest_marker("subject"):
            subject = Subject(mark.args[0])
        elif item.get_closest_marker("kernels") is not None:
            subject = Subject.KERNEL
        else:
            subject = Subject.PROCESS
        if subject != cell.profile.subject:
            deselected.append(item)
            continue
        reason = _skip_reason(item, cell)
        if reason is not None:
            item.add_marker(pytest.mark.skip(reason=reason))
        for mark in item.iter_markers("known_bug"):
            if not _matches(mark, cell):
                continue
            why = mark.args[0] if mark.args else "known bug"
            if mark.kwargs.get("hangs"):
                item.add_marker(pytest.mark.skip(reason=f"known bug, hangs: {why}"))
            else:
                item.add_marker(pytest.mark.xfail(reason=f"known bug: {why}", strict=False))
            break
        selected.append(DebuggerItem.for_function(item, cell) if dispatch else item)
    items[:] = selected
    if deselected:
        config.hook.pytest_deselected(items=deselected)
