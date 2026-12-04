"""
Collects the `dbg` tests in the test runner itself, without starting a debugger.

The `dbg` test modules don't import the debugger at module level, so the test
runner can collect them with plain pytest. This tells it, before any debugger
starts, which tests are skipped and which test binaries each test needs.
"""

from __future__ import annotations

import contextlib
import io
from collections.abc import Iterable
from pathlib import Path
from pathlib import PurePath
from types import ModuleType
from typing import Any

import pytest
from _pytest.skipping import Skip

from . import CollectedTest


def collect_on_host(pwndbg_root: Path, pytest_root: Path) -> list[CollectedTest]:
    collector = _Collector()
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        exit_code = pytest.main(
            [
                "--collect-only",
                "-q",
                "-p",
                "no:cacheprovider",
                "--rootdir",
                str(pwndbg_root),
                str(pytest_root),
            ],
            plugins=[collector],
        )
    if exit_code not in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED):
        print(output.getvalue())
        raise RuntimeError(f"collecting the tests in {pytest_root} failed ({exit_code!r})")
    return collector.tests


class _Collector:
    def __init__(self) -> None:
        self.tests: list[CollectedTest] = []
        self._module_binaries: dict[str, frozenset[str]] = {}

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        for item in session.items:
            binaries = set(self._binaries_of_module(getattr(item, "module", None)))
            callspec = getattr(item, "callspec", None)
            if callspec is not None:
                binaries.update(_binaries_in(callspec.params.values()))
            self.tests.append(CollectedTest(item.nodeid, _skip_reason(item), frozenset(binaries)))

    def _binaries_of_module(self, module: ModuleType | None) -> frozenset[str]:
        """
        The binaries a test module refers to at module level. It may need fewer,
        but building a few binaries that aren't needed is cheap.
        """
        if module is None:
            return frozenset()
        if module.__name__ not in self._module_binaries:
            self._module_binaries[module.__name__] = frozenset(_binaries_in(vars(module).values()))
        return self._module_binaries[module.__name__]


def _binaries_in(values: Iterable[Any], depth: int = 2) -> set[str]:
    from ..binaries import host as test_binaries

    found: set[str] = set()
    for value in values:
        if isinstance(value, PurePath):
            target = test_binaries.target_of(value)
            if target is not None:
                found.add(target.name)
        elif depth > 0 and isinstance(value, (list, tuple, set, frozenset)):
            found |= _binaries_in(value, depth - 1)
        elif depth > 0 and isinstance(value, dict):
            found |= _binaries_in(value.values(), depth - 1)
    return found


def _skip_reason(item: pytest.Item) -> str | None:
    """
    Why pytest will skip the test, if that can be decided here: by a `skip` mark,
    or by a `skipif` mark whose conditions aren't strings (which pytest evaluates
    when the test runs).
    """
    for mark in item.iter_markers(name="skipif"):
        # The same as pytest's evaluate_skip_marks()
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
        # A bad mark errors when the test runs.
        return None
