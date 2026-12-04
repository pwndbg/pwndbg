"""
Collects the tests for a cell in the test runner, without starting a debugger:
which test cases there are, which are skipped (and why), and which binaries
each one needs, so that they are built before the debuggers start.
"""

from __future__ import annotations

import ast
import contextlib
import dataclasses
import functools
import io
import os
from collections.abc import Iterable
from pathlib import Path

import pytest
from _pytest.skipping import Skip

from ..binaries import Binary
from ..binaries import Executable
from ..binaries import bins
from ..binaries.builder import BuildSpec
from ..binaries.libcs import Libc
from ..harness import paths
from .model import CELL_ENV
from .model import Cell
from .model import Target


@dataclasses.dataclass(frozen=True)
class Case:
    nodeid: str
    skip_reason: str | None
    builds: tuple[BuildSpec, ...]


def collect(cell: Cell, tests_dir: Path = paths.TESTS_DIR) -> list[Case]:
    os.environ[CELL_ENV] = cell.to_json()
    collector = _Collector(cell)
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        status = pytest.main(
            [
                "--collect-only",
                "-q",
                "-p",
                "no:cacheprovider",
                "--rootdir",
                str(paths.REPO_ROOT),
                str(tests_dir),
            ],
            plugins=[collector],
        )
    if status not in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED):
        print(output.getvalue())
        raise RuntimeError(f"collecting the tests for {cell.name} failed ({status!r})")
    return collector.cases


class _Collector:
    def __init__(self, cell: Cell):
        self.cell = cell
        self.cases: list[Case] = []

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        for item in session.items:
            reason = _skip_reason(item)
            builds: tuple[BuildSpec, ...] = ()
            if reason is None:
                builds = tuple(self._builds(item))
            self.cases.append(Case(item.nodeid, reason, builds))

    def _builds(self, item: pytest.Item) -> Iterable[BuildSpec]:
        callspec = getattr(item, "callspec", None)
        libc = callspec.params.get("libc") if callspec is not None else None
        libcs = [None] if not isinstance(libc, Libc) else [None, libc]
        module = getattr(item, "module", None)
        if module is None or module.__file__ is None:
            return
        for name, targets in _binaries_in_module(module.__file__).items():
            binary = getattr(bins, name)
            for target in targets:
                for one_libc in libcs:
                    resolved = Executable(binary, target, one_libc).resolve(self.cell)
                    if resolved.unavailable_reason() is None:
                        yield resolved.spec()


@functools.cache
def _binaries_in_module(path: str) -> dict[str, set[Target | None]]:
    """
    The binaries a test module refers to, `bins.<name>`, and the targets of
    their `bins.<name>.on("<triple>")` calls (None for the cell's target).
    It may be more than a test needs, which is only a few more builds.
    """
    tree = ast.parse(Path(path).read_text(), path)
    found: dict[str, set[Target | None]] = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "bins"
            and isinstance(getattr(bins, node.attr, None), Binary)
        ):
            found.setdefault(node.attr, set()).add(None)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "on"
            and isinstance(node.func.value, ast.Attribute)
            and isinstance(node.func.value.value, ast.Name)
            and node.func.value.value.id == "bins"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            found.setdefault(node.func.value.attr, set()).add(Target.parse(node.args[0].value))
    return found


def _skip_reason(item: pytest.Item) -> str | None:
    """
    Why pytest will skip the test, when that is known without running it.
    """
    for mark in item.iter_markers(name="skipif"):
        conditions = (mark.kwargs["condition"],) if "condition" in mark.kwargs else mark.args
        if any(isinstance(condition, str) for condition in conditions):
            return None
        if not conditions or any(conditions):
            return str(mark.kwargs.get("reason", ""))
    mark = item.get_closest_marker("skip")
    if mark is None:
        return None
    try:
        return Skip(*mark.args, **mark.kwargs).reason
    except TypeError:
        return None
