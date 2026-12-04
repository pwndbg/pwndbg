#!/usr/bin/env python3
from __future__ import annotations

import argparse
import concurrent.futures
import functools
import multiprocessing
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from enum import Enum
from pathlib import Path

from pwndbg.lib.compiler.zig import _get_executable

from .host import CollectedTest
from .host import TestHost
from .host import TestResult
from .host import TestStatus


def main() -> None:
    args = parse_args()

    local_pwndbg_root = (Path(os.path.dirname(__file__)) / "../").resolve()
    print(f"[*] Local Pwndbg root: {local_pwndbg_root}")

    if args.clean:
        from .binaries import host as test_binaries

        print(f"[+] Removing the test binaries in {test_binaries.SOURCES_DIR}")
        test_binaries.clean()
        clean_binaries(local_pwndbg_root, local_pwndbg_root / "tests/binaries/qemu_user")
        sys.exit(0)

    coverage_out = None
    if args.cov:
        print("Will run codecov")
        coverage_out = Path(".cov/coverage")
    if args.pdb:
        print("Will run tests in serial and with Python debugger")
        args.serial = True

    if not args.driver.can_run(args.group):
        print(
            f"ERROR: Driver '{args.driver}' can't run test group '{args.group}'. Use another driver."
        )
        sys.exit(1)

    # As the nix store is read-only, we always use the local Pwndbg root for
    # building tests, even if the user has requested a nix-compatible test.
    if args.group.uses_host_binaries():
        from .binaries import builder
        from .binaries import host as test_binaries

        # So that the debuggers that run the tests don't detect the toolchains again.
        builder.share_probes()
        binaries_root = test_binaries.BUILD_DIR
        binaries_root.mkdir(parents=True, exist_ok=True)
    else:
        binaries_root = local_pwndbg_root / args.group.binary_dir()
        make_all(binaries_root)

    assert args.driver in (Driver.GDB, Driver.LLDB)
    match args.driver:
        case Driver.GDB:
            host = get_gdb_host(args, local_pwndbg_root, binaries_root)
        case Driver.LLDB:
            host = get_lldb_host(args, local_pwndbg_root, binaries_root)

    if args.group == Group.DBG:
        # The dbg tests are collected here, so that only the binaries the tests
        # need are built, and so that skipped tests don't start a debugger.
        from .host.collect import collect_on_host

        tests = collect_on_host(local_pwndbg_root, local_pwndbg_root / args.group.library())
    else:
        if args.group.uses_host_binaries() and not args.collect_only:
            # The tests are collected in the debugger, which needs all of the binaries.
            if build_host_binaries(None):
                sys.exit(1)
        tests = [CollectedTest(name) for name in host.collect()]

    # Handle the case in which the user only wants the collection to run.
    if args.collect_only:
        for test in tests:
            print(test.name)
        sys.exit(0)

    tests = [test for test in tests if re.search(args.test_name_filter, test.name)]

    build_failed = False
    if args.group == Group.DBG:
        needed = set().union(*(test.binaries for test in tests if test.skip_reason is None))
        build_failed = build_host_binaries(sorted(needed))

    # Actually run the tests.
    run_tests_and_print_stats(
        host,
        tests,
        args.pdb,
        args.serial,
        args.verbose,
        coverage_out,
        build_failed,
    )


def build_host_binaries(names: list[str] | None) -> bool:
    """
    Builds the given test binaries (all of them if `None`). Returns whether any failed to build.
    """
    from .binaries import host as test_binaries

    if names is None:
        targets = list(test_binaries.TARGETS.values())
    else:
        targets = [test_binaries.TARGETS[name] for name in names]
    return test_binaries.report(test_binaries.new_builder().build(targets))


def run_tests_and_print_stats(
    host: TestHost,
    tests_list: list[CollectedTest],
    pdb: bool,
    serial: bool,
    verbose: bool,
    coverage_out: Path | None,
    build_failed: bool = False,
) -> None:
    """
    Runs the given tests on a given test host.
    """
    stats = TestStats()
    start = time.monotonic_ns()

    # PDB tests always run in sequence.
    if pdb and not serial:
        print("WARNING: Python Debugger (PDB) requires serial execution, but the user has")
        print("         requested parallel execution. Tests will *not* run in parallel.")
        serial = True

    def run(test: CollectedTest) -> TestResult:
        if test.skip_reason is not None:
            return TestResult(TestStatus.SKIPPED, 0, "", "", test.skip_reason)
        return host.run(test.name, coverage_out, pdb)

    if serial:
        print("\nRunning tests in series")
        for test in tests_list:
            stats.handle_test_result(test.name, run(test), verbose)
    else:
        print("\nRunning tests in parallel")

        interrupted = False
        lock = threading.Lock()

        def on_done(test: CollectedTest, future: concurrent.futures.Future[TestResult]) -> None:
            with lock:
                if not interrupted:
                    stats.handle_test_result(test.name, future.result(), verbose)

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count())
        try:
            for test in tests_list:
                executor.submit(run, test).add_done_callback(functools.partial(on_done, test))
            executor.shutdown(wait=True)
        except KeyboardInterrupt:
            # the Ctrl-C already killed the running tests, just need to make sure
            # future ones are canceled
            interrupted = True
            executor.shutdown(wait=False, cancel_futures=True)
            raise

    end = time.monotonic_ns()
    duration = end - start
    print()
    print("*********************************")
    print("********* TESTS SUMMARY *********")
    print("*********************************")
    print(
        f"Time Spent   : {duration / 1000000000:.2f}s (cumulative: {stats.total_duration / 1000000000:.2f}s)"
    )
    print(f"Tests Passed : {stats.pass_tests}")
    print(f"Tests Skipped: {stats.skip_tests}")
    print(f"Tests Failed : {stats.fail_tests}")

    if stats.fail_tests != 0:
        print("\nFailing tests:")
        for test_case in stats.fail_tests_names:
            print(f"- {test_case}")
    if build_failed:
        print("\nSome test binaries failed to build, see the logs above the test results.")
    if stats.fail_tests != 0 or build_failed:
        sys.exit(1)


def get_gdb_host(
    args: argparse.Namespace, local_pwndbg_root: Path, binaries_root: Path
) -> TestHost:
    """
    Build a GDB-based test host.
    """
    if args.nix:
        # Use pwndbg, as build by nix.
        gdb_path = local_pwndbg_root / "result/bin/pwndbg"

        if not gdb_path.exists():
            print("ERROR: No nix-compatible pwndbg found. Run nix build .#pwndbg-dev")
            sys.exit(1)
    elif args.group == Group.CROSS_ARCH_USER:
        # Some systems don't ship 'gdb-multiarch', but support multiple
        # architectures in their regular binaries. Try the regular GDB.
        supports_arches = "py import os; archs = ['i386', 'aarch64', 'arm', 'mips', 'riscv', 'sparc']; os._exit(3) if len([arch for arch in archs if arch in gdb.architecture_names()]) == len(archs) else os._exit(2)"

        gdb_path_str = shutil.which("pwndbg")
        if gdb_path_str is None:
            print("ERROR: No 'pwndbg' executables in path")
            sys.exit(1)

        result = subprocess.run([gdb_path_str, "-nx", "-ex", supports_arches], capture_output=True)
        # GDB supports cross architecture targets
        if result.returncode == 3:
            gdb_path = Path(gdb_path_str)
        else:
            print("ERROR: 'pwndbg' does not support cross architecture targets")
            sys.exit(1)
    else:
        # Use the regular system GDB.
        gdb_path_str = shutil.which("pwndbg")
        if gdb_path_str is None:
            print("ERROR: No 'gdb' executable in path")
            sys.exit(1)
        gdb_path = Path(gdb_path_str)

    from .host.gdb import GDBTestHost

    return GDBTestHost(
        local_pwndbg_root,
        local_pwndbg_root / args.group.library(),
        binaries_root,
        gdb_path,
    )


def get_lldb_host(
    args: argparse.Namespace, local_pwndbg_root: Path, binaries_root: Path
) -> TestHost:
    """
    Build an LLDB-based test host.
    """
    if args.nix:
        print("ERROR: Nix is currently not supported with driver LLDB")
        sys.exit(1)

    from .host.lldb import LLDBTestHost

    return LLDBTestHost(
        local_pwndbg_root,
        local_pwndbg_root / args.group.library(),
        binaries_root,
    )


class Group(Enum):
    """
    Tests are divided into multiple groups.
    """

    GDB = "gdb"
    LLDB = "lldb"
    DBG = "dbg"
    CROSS_ARCH_USER = "cross-arch-user"

    def __str__(self) -> str:
        return self._value_

    def library(self) -> Path:
        """
        Subdirectory relative to the Pwndbg root containing the tests.
        """
        match self:
            case Group.GDB:
                return Path("tests/library/gdb/")
            case Group.LLDB:
                return Path("tests/library/lldb/")
            case Group.DBG:
                return Path("tests/library/dbg/")
            case Group.CROSS_ARCH_USER:
                return Path("tests/library/qemu_user/")
            case other:
                raise AssertionError(f"group {other} is unaccounted for")

    def uses_host_binaries(self) -> bool:
        """
        Whether the group tests the binaries in tests/binaries/host (built by
        tests/binaries/builder.py, not by a Makefile).
        """
        return self in (Group.GDB, Group.LLDB, Group.DBG)

    def binary_dir(self) -> Path:
        """
        Subdirectory relative to the Pwndbg root containing the required
        binaries for a given test group.
        """
        match self:
            case Group.GDB | Group.LLDB | Group.DBG:
                return Path("tests/binaries/host/")
            case Group.CROSS_ARCH_USER:
                return Path("tests/binaries/qemu_user/")
            case other:
                raise AssertionError(f"group {other} is unaccounted for")


class Driver(Enum):
    GDB = "gdb"
    LLDB = "lldb"

    def __str__(self) -> str:
        return self._value_

    def can_run(self, grp: Group) -> bool:
        """
        Whether a given driver can run a given test group.
        """
        match self:
            case Driver.GDB:
                match grp:
                    case Group.GDB:
                        return True
                    case Group.LLDB:
                        return False
                    case Group.DBG:
                        return True
                    case Group.CROSS_ARCH_USER:
                        return True
            case Driver.LLDB:
                match grp:
                    case Group.GDB:
                        return False
                    case Group.LLDB:
                        return True
                    case Group.DBG:
                        return True
                    case Group.CROSS_ARCH_USER:
                        return False
        raise AssertionError(f"unaccounted for combination of driver '{self}' and group '{grp}'")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run tests.")
    # https://stackoverflow.com/questions/25626109/python-argparse-conditionally-required-arguments
    has_clean = "--clean" in sys.argv
    parser.add_argument(
        "-g",
        "--group",
        choices=list(Group),
        type=Group,
        # We mustn't require it if --clean was passed.
        required=not has_clean,
    )
    parser.add_argument(
        "-d",
        "--driver",
        choices=list(Driver),
        type=Driver,
        required=not has_clean,
    )
    parser.add_argument(
        "-p",
        "--pdb",
        action="store_true",
        help="enable pdb (Python debugger) post mortem debugger on failed tests",
    )
    parser.add_argument("-c", "--cov", action="store_true", help="enable codecov")
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="display all test output instead of just failing test output",
    )
    parser.add_argument(
        "-s", "--serial", action="store_true", help="run tests one at a time instead of in parallel"
    )
    parser.add_argument(
        "--nix",
        action="store_true",
        help="run tests using built for nix environment",
    )
    parser.add_argument(
        "--collect-only",
        action="store_true",
        help="only show the output of test collection, don't run any tests",
    )
    parser.add_argument(
        "test_name_filter", nargs="?", help="run only tests that match the regex", default=".*"
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        default=False,
        help="clean (delete) all the test binaries",
    )
    return parser.parse_args()


def make_all(path: Path, jobs: int = multiprocessing.cpu_count()) -> None:
    """
    Build the binaries for a given test group.
    """
    if not path.exists():
        raise ValueError(f"given non-existent path {path}")

    print(f"[+] make -C {path} -j{jobs} all")
    try:
        zig_executable = _get_executable()
        subprocess.check_call(
            [
                "make",
                f"-j{jobs}",
                f"ZIGCC={zig_executable} cc",
                "all",
            ],
            cwd=str(path),
        )
    except subprocess.CalledProcessError:
        sys.exit(1)


def clean_binaries(pwndbg_root: Path, makefile_folder: Path) -> None:
    print(f"[+] make -C {makefile_folder} clean")
    try:
        subprocess.check_call(
            [
                "make",
                "-C",
                f"{makefile_folder}",
                "clean",
            ],
            cwd=str(pwndbg_root),
        )
    except subprocess.CalledProcessError:
        print("Clean failed.")
        sys.exit(1)


class TestStats:
    def __init__(self) -> None:
        self.total_duration: int = 0
        self.fail_tests: int = 0
        self.pass_tests: int = 0
        self.skip_tests: int = 0
        self.fail_tests_names: list[str] = []

    def handle_test_result(self, case: str, test_result: TestResult, verbose: bool) -> None:
        match test_result.status:
            case TestStatus.FAILED:
                self.fail_tests += 1
                self.fail_tests_names.append(case)
            case TestStatus.PASSED | TestStatus.XFAIL:
                self.pass_tests += 1
            case TestStatus.XPASS:
                # Technically this is a failure, but Pwndbg does not consider it so.
                self.pass_tests += 1
            case TestStatus.SKIPPED:
                self.skip_tests += 1

        self.total_duration += test_result.duration_ns

        print(
            f"{case:<100} {test_result.status} {test_result.duration_ns / 1000000000:.2f}s {test_result.context or ''}"
        )

        # Only show the output of failed tests unless the verbose flag was used
        if verbose or test_result.status == TestStatus.FAILED:
            print()
            print(test_result.stderr)
            print(test_result.stdout)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        # kill python if a second Ctrl-C is pressed while we are winding down
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        print("\nInterrupted")
        sys.exit(130)  # this waits for parallel tests to exit by default
