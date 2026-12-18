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
import inspect
import io
import os
import textwrap
from collections.abc import Iterable
from pathlib import Path
from types import FunctionType
from types import ModuleType

import pytest
from _pytest.skipping import Skip

from ..binaries import Assembly
from ..binaries import Binary
from ..binaries import Executable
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
            self.cases.append(case_for(item, self.cell))


def case_for(item: pytest.Item, cell: Cell) -> Case:
    """Resolve the selected item's build dependencies without running any fixtures."""
    reason = _skip_reason(item)
    return Case(item.nodeid, reason, tuple(_builds(item, cell)) if reason is None else ())


def _builds(item: pytest.Item, cell: Cell) -> Iterable[BuildSpec]:
    if not isinstance(item, pytest.Function):
        return
    callspec = getattr(item, "callspec", None)
    params = callspec.params if callspec is not None else {}
    function = inspect.unwrap(item.obj)
    if not isinstance(function, FunctionType):
        return
    dependencies = list(_references(function, params, set()))
    for value in params.values():
        dependencies.extend(_executables(value))
    seen: set[str] = set()
    for executable in dependencies:
        resolved = executable.resolve(cell)
        if resolved.unavailable_reason() is not None:
            continue
        spec = resolved.spec()
        if spec.path not in seen:
            seen.add(spec.path)
            yield spec


def _executables(value: object) -> Iterable[Executable]:
    if isinstance(value, (Binary, Assembly)):
        yield value.on()
    elif isinstance(value, Executable):
        yield value
    elif isinstance(value, (tuple, list)):
        for member in value:
            yield from _executables(member)
    elif isinstance(value, dict):
        for member in value.values():
            yield from _executables(member)


_UNKNOWN = object()


@functools.cache
def _body(function: FunctionType) -> list[ast.stmt]:
    """Cache source parsing, while keeping case-specific parameter values separate."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    node = tree.body[0]
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise TypeError(f"expected a test function, got {function!r}")
    return node.body


def _value(node: ast.AST, namespace: dict[str, object]) -> object:
    """Read declarations and literal .on() options without executing test expressions."""
    if isinstance(node, ast.Name):
        return namespace.get(node.id, _UNKNOWN)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Attribute):
        owner = _value(node.value, namespace)
        if isinstance(owner, ModuleType) and owner.__name__.startswith("testsnew."):
            return vars(owner).get(node.attr, _UNKNOWN)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        binary = _value(node.func.value, namespace)
        if node.func.attr == "on" and isinstance(binary, (Binary, Assembly)):
            options = {kw.arg: _value(kw.value, namespace) for kw in node.keywords}
            target = _value(node.args[0], namespace) if node.args else options.get("target")
            libc = options.get("libc")
            if isinstance(binary, Assembly) and libc is not None:
                raise ValueError(f"{binary.name} is freestanding and cannot use a libc")
            if isinstance(target, str):
                target = Target.parse(target)
            if (target is None or isinstance(target, Target)) and (
                libc is None or isinstance(libc, Libc)
            ):
                return Executable(binary, target, libc)
            raise ValueError(f"cannot statically resolve {binary.name}.on() in a test")
    return _UNKNOWN


def _test_helper(value: object) -> FunctionType | None:
    if isinstance(value, FunctionType) and value.__module__.startswith("testsnew.tests."):
        unwrapped = inspect.unwrap(value)
        if isinstance(unwrapped, FunctionType):
            return unwrapped
    return None


def _references(
    function: FunctionType, params: dict[str, object], active: set[FunctionType]
) -> Iterable[Executable]:
    """Follow this function's references, including helpers, but never its decorators."""
    if function in active:
        return
    active.add(function)
    signature = inspect.signature(function)
    namespace = dict(function.__globals__)
    namespace.update(
        (name, p.default if p.default is not inspect.Parameter.empty else _UNKNOWN)
        for name, p in signature.parameters.items()
    )
    namespace.update(params)

    def visit(node: ast.AST) -> Iterable[Executable]:
        value = _value(node, namespace)
        if isinstance(value, (Assembly, Binary, Executable, tuple, list, dict)):
            yield from _executables(value)
            return
        if isinstance(node, ast.Call) and (helper := _test_helper(_value(node.func, namespace))):
            args = [_value(arg, namespace) for arg in node.args]
            kwargs = {kw.arg: _value(kw.value, namespace) for kw in node.keywords if kw.arg}
            bound = inspect.signature(helper).bind_partial(*args, **kwargs)
            yield from _references(helper, dict(bound.arguments), active)
            # The arguments can themselves be declarations or helper calls.
            for argument in [*node.args, *(kw.value for kw in node.keywords)]:
                yield from visit(argument)
            return
        if helper := _test_helper(value):
            yield from _references(helper, {}, active)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            children: Iterable[ast.AST] = node.body
        else:
            children = ast.iter_child_nodes(node)
        for child in children:
            yield from visit(child)

    try:
        for statement in _body(function):
            yield from visit(statement)
    finally:
        active.remove(function)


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
