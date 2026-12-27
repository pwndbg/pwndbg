"""
The test runner: `python -m testsnew [options] [filter]`.

For each cell: collect the tests (in this process), build the binaries they
need, run every test case in its own debugger (in its own process group, with
a timeout), and report.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import contextlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from ..binaries.builder import Builder
from ..binaries.builder import BuildStatus
from . import paths
from . import probes
from .collect import Case
from .collect import collect
from .coverage import COVERAGE_ENV
from .ide import prepare_debugging
from .model import CELL_ENV
from .model import Cell
from .model import Target
from .model import host_target
from .outcome import RESULT_ENV
from .outcome import Result
from .profiles import cell_problem
from .profiles import load_profiles
from .profiles import tier_cells
from .profiles import tiers

FAILING = ("failed", "timeout")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m testsnew", description="Run the testsnew tests."
    )
    parser.add_argument(
        "filter", nargs="?", default="", help="run the tests whose ID matches this regex"
    )
    parser.add_argument(
        "-d", "--debugger", choices=("gdb", "lldb"), help="required when selecting a single cell"
    )
    parser.add_argument("--profile", default="process/direct", help="see testsnew/matrix.toml")
    parser.add_argument("--target", help="the target triple of the debuggee (default: the host's)")
    parser.add_argument(
        "--tier", choices=tiers(), help="run every cell of a CI tier this host can run"
    )
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--timeout", type=float, default=120, help="seconds per test case")
    parser.add_argument("-s", "--serial", action="store_true", help="one test case at a time")
    parser.add_argument(
        "-p", "--pdb", action="store_true", help="post-mortem debugging (implies --serial)"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="show the output of every test"
    )
    parser.add_argument("--collect-only", action="store_true")
    parser.add_argument(
        "-c", "--cov", "--coverage", action="store_true", help="collect Python coverage"
    )
    parser.add_argument("--list", action="store_true", help="list the profiles and tiers")
    args = parser.parse_args(argv)
    if args.debugger is None and not (args.tier or args.list):
        parser.error("select a debugger with -d/--debugger or select a matrix with --tier")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.list:
        return list_matrix()
    if args.pdb:
        args.serial = True

    if args.tier:
        cells = tier_cells(args.tier)
    else:
        profile = load_profiles()[args.profile]
        target = Target.parse(args.target) if args.target else host_target()
        cells = [Cell(args.debugger, target, profile)]

    probes.share()
    failed = False
    for cell in cells:
        problem = cell_problem(cell)
        if problem is not None:
            print(f"[-] Skipping {cell.name}: {problem}")
            failed |= not args.tier
            continue
        failed |= run_cell(cell, args)
    return 1 if failed else 0


def list_matrix() -> int:
    host = host_target()
    print(f"Host target: {host}\n\nProfiles:")
    for profile in load_profiles().values():
        for debugger in sorted(profile.debuggers):
            problem = cell_problem(Cell(debugger, host, profile))
            print(f"  {debugger:<5} {profile.name:<22} {'ok' if problem is None else problem}")
    for tier in tiers():
        print(f"\nTier {tier}:")
        for cell in tier_cells(tier):
            problem = cell_problem(cell)
            print(f"  {cell.name:<50} {'ok' if problem is None else problem}")
    return 0


def run_cell(cell: Cell, args: argparse.Namespace) -> bool:
    """
    Runs the tests of a cell. Returns whether anything failed.
    """
    print(f"\n========== {cell.name} ==========")
    cases = [case for case in collect(cell) if re.search(args.filter, case.nodeid)]
    if args.collect_only:
        for case in cases:
            print(
                case.nodeid
                if case.skip_reason is None
                else f"{case.nodeid}  (skip: {case.skip_reason})"
            )
        return False

    builder = Builder(paths.BUILD_DIR, jobs=args.jobs)
    specs = {spec.path: spec for case in cases for spec in case.builds}
    build_results = builder.build(specs.values())
    build_failures = [r for r in build_results if r.status == BuildStatus.FAILED]
    built = sum(r.status == BuildStatus.BUILT for r in build_results)
    print(f"[*] Binaries: {len(build_results)} needed, {built} built, {len(build_failures)} failed")

    timeout = args.timeout * cell.profile.timeout_factor
    results: dict[str, Result] = {}
    lock = threading.Lock()

    def run_one(case: Case) -> None:
        result = run_case(cell, case, timeout, args.pdb, coverage=args.cov)
        with lock:
            results[case.nodeid] = result
            print_result(case.nodeid, result, args.verbose)

    started = time.monotonic()
    if args.serial:
        for case in cases:
            run_one(case)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
            for future in [executor.submit(run_one, case) for case in cases]:
                future.result()

    return report(cell, results, build_failures, time.monotonic() - started)


def run_case(
    cell: Cell,
    case: Case,
    timeout: float,
    pdb: bool,
    *,
    coverage: bool = False,
    runxfail: bool = False,
) -> Result:
    if case.skip_reason is not None:
        return Result("skipped", case.skip_reason)

    with tempfile.TemporaryDirectory(prefix="testsnew-") as tmp:
        result_file = Path(tmp) / "result.json"
        env = {
            **os.environ,
            CELL_ENV: cell.to_json(),
            RESULT_ENV: str(result_file),
            "TESTSNEW_NODEID": case.nodeid,
            "NO_COLOR": "1",
            "PWNDBG_IN_TEST": "1",
            "COLUMNS": "80",
        }
        # Selection, reporting and xdist options belong to the parent session.
        env["PYTEST_ADDOPTS"] = "--runxfail" if runxfail else ""
        if cell.profile.name == "kernel/qemu":
            # Concurrent kernel versions may generate different structures with the same name.
            env["XDG_CACHE_HOME"] = str(Path(tmp) / "cache")
        if pdb:
            env["TESTSNEW_PDB"] = "1"
        if coverage:
            env[COVERAGE_ENV] = "1"
        argv = debugger_argv(cell.debugger)
        debugging = prepare_debugging(cell.debugger, result_file)
        started = time.monotonic()
        process = subprocess.Popen(
            argv,
            cwd=paths.REPO_ROOT,
            env=env,
            stdin=None if pdb else subprocess.DEVNULL,
            stdout=None if pdb else subprocess.PIPE,
            stderr=None if pdb else subprocess.STDOUT,
            text=True,
            start_new_session=not pdb,
        )
        try:
            output, _ = process.communicate(timeout=None if pdb or debugging else timeout)
        except subprocess.TimeoutExpired:
            _kill_group(process)
            output, _ = process.communicate()
            return Result(
                "timeout",
                f"no result after {timeout:g}s",
                _tail(output),
                time.monotonic() - started,
            )
        finally:
            # The debug servers and emulators the test started, if any are left.
            _kill_group(process)

        result = Result.read(result_file)
        if result is None:
            return Result(
                "failed",
                f"the debugger exited ({process.returncode}) without a result",
                _tail(output),
                time.monotonic() - started,
            )
        if result.outcome == "failed":
            result.details = f"{result.details}\n\n---- output ----\n{_tail(output)}"
        return result


def debugger_argv(debugger: str) -> list[str]:
    if debugger == "gdb":
        gdb = shutil.which("pwndbg")
        if gdb is None:
            raise RuntimeError("no `pwndbg` (GDB) in PATH")
        return [
            gdb,
            "--silent",
            "--nx",
            "-ex",
            "py import sys,os; sys.path.insert(0, os.getcwd()); import testsnew.debugger.gdb_launcher",
            "--eval-command",
            "quit",
        ]
    return [sys.executable, "-m", "testsnew.debugger.lldb_launcher"]


def _kill_group(process: subprocess.Popen[str]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)


def _tail(output: str | None, lines: int = 200) -> str:
    return "\n".join((output or "").splitlines()[-lines:])


def print_result(nodeid: str, result: Result, verbose: bool) -> None:
    reason = f" {result.reason}" if result.reason else ""
    print(f"{nodeid:<90} {result.outcome.upper():<8} {result.duration:6.2f}s{reason}", flush=True)
    if result.outcome in FAILING or verbose:
        if result.details:
            print(result.details, flush=True)


def report(cell: Cell, results: dict[str, Result], build_failures: list, duration: float) -> bool:  # type: ignore[type-arg]
    counts = collections.Counter(result.outcome for result in results.values())
    print(f"\n---------- {cell.name}: {duration:.1f}s ----------")
    print(
        "  "
        + ", ".join(
            f"{counts[o]} {o}"
            for o in ("passed", "failed", "timeout", "skipped", "xfailed", "xpassed")
        )
    )
    reasons = collections.Counter(r.reason for r in results.values() if r.outcome == "skipped")
    for reason, count in reasons.most_common(10):
        print(f"  skipped {count:>3}: {reason}")
    for nodeid, result in sorted(results.items()):
        if result.outcome == "xpassed":
            print(f"  XPASS (the known bug looks fixed): {nodeid}")
    failing = sorted(nodeid for nodeid, result in results.items() if result.outcome in FAILING)
    for nodeid in failing:
        print(f"  {results[nodeid].outcome.upper()}: {nodeid}")
    for failure in build_failures:
        print(f"  BUILD FAILED: {failure.spec.path}\n{failure.log}")
    return bool(failing or build_failures)
