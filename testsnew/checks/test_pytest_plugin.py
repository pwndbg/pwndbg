"""Exercise the pytest entry point without requiring an installed debugger."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from testsnew.harness.model import host_target
from testsnew.harness.paths import REPO_ROOT


def run_pytest(*options: str, expected: int = 0) -> str:
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "testsnew/tests/test_basics.py", *options],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTEST_ADDOPTS": ""},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    assert result.returncode == expected, result.stdout
    return result.stdout


def collect_nodeids(*options: str) -> list[str]:
    output = run_pytest("--collect-only", *options)
    return [line for line in output.splitlines() if "::test_launches_reference_binary" in line]


def test_plain_pytest_selects_the_default_tier() -> None:
    assert collect_nodeids() == collect_nodeids("--tier=default")


def test_tier_selects_distinct_debugger_cases() -> None:
    nodeids = collect_nodeids("--tier=pr", "-k", "direct", "-m", "requires")
    assert nodeids == [
        f"testsnew/tests/test_basics.py::test_launches_reference_binary[{dbg}:process/direct:{host_target()}]"
        for dbg in ("gdb", "lldb")
    ]


def test_missing_capability_skips_before_launch() -> None:
    profile = {"linux": "process/lldb-server", "macos": "process/debugserver"}.get(host_target().os)
    if profile is None:
        pytest.skip("no remote process profile on this host")
    output = run_pytest("--debugger=lldb", f"--profile={profile}", "-rs")
    assert "needs direct" in output
    assert "1 skipped" in output


@pytest.mark.parametrize(
    ("options", "error"),
    [
        (("--debugger=gdb", "--tier=pr"), "--tier cannot be combined"),
        (("--debugger=gdb", "--case-timeout=0"), "--case-timeout must be positive"),
    ],
)
def test_invalid_options(options: tuple[str, ...], error: str) -> None:
    output = run_pytest(*options, expected=pytest.ExitCode.USAGE_ERROR)
    assert error in output
