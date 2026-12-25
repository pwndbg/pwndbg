"""Run a selected pytest item in a fresh debugger, including its fixtures."""

from __future__ import annotations

import os

import pytest

from ..binaries.builder import Builder
from ..binaries.builder import BuildStatus
from . import paths
from . import probes
from .collect import Case
from .collect import case_for
from .model import CELL_ENV
from .model import Cell
from .model import Target
from .model import current_cell
from .model import host_target
from .profiles import cell_problem
from .profiles import load_profiles
from .profiles import tier_cells
from .profiles import tiers
from .runner import run_case

CELLS = pytest.StashKey[list[Cell]]()


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("pwndbg")
    group.addoption("--debugger", choices=("gdb", "lldb"), help="Select a single debugger")
    group.addoption("--profile", choices=load_profiles(), help="Launch profile from matrix.toml")
    group.addoption("--target", help="Target triple (default: native)")
    group.addoption("--tier", choices=tiers(), help="Run a named tier from matrix.toml")
    group.addoption("--case-timeout", type=float, default=120, help="Seconds per debugger test")
    group.addoption("--coverage", action="store_true", help="Collect coverage inside the debugger")


def select_cells(config: pytest.Config) -> list[Cell]:
    options = config.option
    if options.case_timeout <= 0:
        raise pytest.UsageError("--case-timeout must be positive")
    single = options.debugger or options.profile or options.target
    if options.tier and single:
        raise pytest.UsageError("--tier cannot be combined with --debugger, --profile or --target")
    if not single:
        # Both the standalone collector and debugger children receive one
        # selected cell. Only the outer pytest session expands the tier.
        if not options.tier and CELL_ENV in os.environ:
            return [current_cell()]
        tier = options.tier or "default"
        cells = [cell for cell in tier_cells(tier) if not cell_problem(cell)]
        if not cells:
            raise pytest.UsageError(
                f"no supported configurations for tier {tier} on {host_target()}"
            )
        return cells

    try:
        target = Target.parse(options.target) if options.target else host_target()
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc
    profile = load_profiles()[options.profile or "process/direct"]
    cell = Cell(options.debugger or "gdb", target, profile)
    if problem := cell_problem(cell):
        raise pytest.UsageError(problem)
    return [cell]


class DebuggerItem(pytest.Item):
    """Only the child pytest session may set up the original function's fixtures."""

    cell: Cell
    case: Case
    function: pytest.Function
    build_error: str | None = None

    @classmethod
    def for_function(cls, item: pytest.Function, cell: Cell) -> DebuggerItem:
        proxy = cls.from_parent(item.parent, name=item.name, nodeid=item.nodeid)
        proxy.function = item
        proxy.cell = cell
        proxy.case = case_for(item, cell)
        if proxy.case.skip_reason is not None:
            proxy.add_marker(pytest.mark.skip(reason=proxy.case.skip_reason))
        return proxy

    def reportinfo(self) -> tuple[os.PathLike[str] | str, int | None, str]:
        return self.function.reportinfo()

    def runtest(self) -> None:
        if self.build_error:
            pytest.fail(self.build_error, pytrace=False)
        options = self.config.option
        result = run_case(
            self.cell,
            self.case,
            options.case_timeout * self.cell.profile.timeout_factor,
            pdb=False,
            coverage=options.coverage,
            runxfail=options.runxfail,
        )
        match result.outcome:
            case "skipped":
                pytest.skip(result.reason)
            case "xfailed":
                pytest.xfail(result.reason)
            case "xpassed":
                self.add_marker(pytest.mark.xfail(reason=result.reason, strict=False))
            case "passed":
                return
            case _:
                pytest.fail(f"{result.reason}\n{result.details}", pytrace=False)


def pytest_collection_finish(session: pytest.Session) -> None:
    items = [item for item in session.items if isinstance(item, DebuggerItem)]
    if not any(item.case.skip_reason is None for item in items):
        return
    probes.share()
    specs = {spec.path: spec for item in items for spec in item.case.builds}
    results = Builder(paths.BUILD_DIR).build(specs.values())
    failures = {
        r.spec.path: f"Could not build {r.spec.path}\n{r.log}"
        for r in results
        if r.status == BuildStatus.FAILED
    }
    for item in items:
        for spec in item.case.builds:
            if spec.path in failures:
                item.build_error = failures[spec.path]
                break
