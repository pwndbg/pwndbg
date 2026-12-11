from __future__ import annotations

import getpass
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from testsnew.tests.gdb_helpers import run_gdb_with_script

can_attach = False

if os.getuid() == 0:
    can_attach = True
else:
    # see `man ptrace`
    ptrace_scope = Path("/proc/sys/kernel/yama/ptrace_scope")
    if ptrace_scope.exists():
        with ptrace_scope.open() as f:
            result = f.read()
            if len(result) >= 1 and result[0] == "0":
                can_attach = True
    else:
        # If the file doesn't exist, assume we can attach
        # This is the case e.g. for running tests under WSL2
        can_attach = True

REASON_CANNOT_ATTACH = (
    "Test skipped due to inability to attach (needs sudo or sysctl -w kernel.yama.ptrace_scope=0"
)

FLAG = "1"
DEFAULT_SLEEP = "10"


def _match_groups(pattern: str, output: str) -> tuple[str, ...]:
    match = re.search(pattern, output)
    assert match is not None, output
    return match.groups()


@pytest.fixture
def launched_sleep_binary() -> Iterator[tuple[int, str]]:
    # Keep names short enough for the process table's truncation assertions.
    fd, path = tempfile.mkstemp()
    os.close(fd)
    sleep_path = shutil.which("sleep")
    if not sleep_path:
        raise RuntimeError("Could not find the 'sleep' binary in PATH.")

    shutil.copy(sleep_path, path)

    # Add a default sleep time so the process lives for at least the length of the test
    process = subprocess.Popen([path, DEFAULT_SLEEP], stdout=subprocess.PIPE, stdin=subprocess.PIPE)

    try:
        yield process.pid, path
    finally:
        process.kill()
        process.wait()
        if process.stdin is not None:
            process.stdin.close()
        if process.stdout is not None:
            process.stdout.close()
        os.unlink(path)


@pytest.mark.skipif(can_attach is False, reason=REASON_CANNOT_ATTACH)
@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_attaches_to_procname(launched_sleep_binary: tuple[int, str]) -> None:
    pid, binary_path = launched_sleep_binary

    binary_name = binary_path.split("/")[-1]
    result = run_gdb_with_script(pyafter=f"attachp {binary_name}")

    matches = _match_groups(r"Attaching to ([0-9]+)", result)
    assert matches == (str(pid),)

    assert re.search(rf"Detaching from program: {binary_path}, process {pid}", result)


@pytest.mark.skipif(can_attach is False, reason=REASON_CANNOT_ATTACH)
@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_attaches_to_pid(launched_sleep_binary: tuple[int, str]) -> None:
    pid, binary_path = launched_sleep_binary

    result = run_gdb_with_script(pyafter=f"attachp {pid}")

    matches = _match_groups(r"Attaching to ([0-9]+)", result)
    assert matches == (str(pid),)

    assert re.search(rf"Detaching from program: {binary_path}, process {pid}", result)


@pytest.mark.skipif(can_attach is False, reason=REASON_CANNOT_ATTACH)
@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_attaches_to_procname_resolve_none(
    launched_sleep_binary: tuple[int, str],
) -> None:
    pid, binary_path = launched_sleep_binary

    process = subprocess.Popen(
        [binary_path] + [FLAG] * 1000, stdout=subprocess.PIPE, stdin=subprocess.PIPE
    )

    binary_name = binary_path.split("/")[-1]
    result = run_gdb_with_script(
        pyafter=["set attachp-resolution-method none", f"attachp {binary_name}"]
    )

    process.kill()
    process.wait()

    regex = r"pid +user +elapsed +command\n"
    regex += r"-+  -+  -+  -+\n"
    regex += r" *([0-9]+) +(\S+) +[0-9:-]+ +(.*)\n"
    regex += r" *([0-9]+) +(\S+) +[0-9:-]+ +(.*)\n"
    regex += r"Use `attach \<pid\>` to attach\n"
    matches = _match_groups(regex, result)

    expected = (
        str(pid),
        getpass.getuser(),
        f"{binary_path} {DEFAULT_SLEEP}",
        str(process.pid),
        getpass.getuser(),
    )

    assert matches[:-1] == expected
    assert matches[-1].startswith(f"{binary_path} {FLAG} {FLAG}") and " ... " in matches[-1]


@pytest.mark.skipif(can_attach is False, reason=REASON_CANNOT_ATTACH)
@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_attaches_to_procname_resolve_none_no_truncate(
    launched_sleep_binary: tuple[int, str],
) -> None:
    pid, binary_path = launched_sleep_binary

    process = subprocess.Popen(
        [binary_path] + [FLAG] * 1000, stdout=subprocess.PIPE, stdin=subprocess.PIPE
    )

    binary_name = binary_path.split("/")[-1]
    result = run_gdb_with_script(
        pyafter=["set attachp-resolution-method none", f"attachp --no-truncate {binary_name}"]
    )

    process.kill()
    process.wait()

    regex = r"pid +user +elapsed +command\n"
    regex += r"-+  -+  -+  -+\n"
    regex += r" *([0-9]+) +(\S+) +[0-9:-]+ +(.*)\n"
    regex += r" *([0-9]+) +(\S+) +[0-9:-]+ +(.*)\n"
    regex += rf"(?: +-?(?: {FLAG})+(?: | -)?\n)+"
    regex += r"Use `attach \<pid\>` to attach\n"
    matches = _match_groups(regex, result)

    expected = (
        str(pid),
        getpass.getuser(),
        f"{binary_path} {DEFAULT_SLEEP}",
        str(process.pid),
        getpass.getuser(),
    )

    assert matches[:-1] == expected
    assert matches[-1].startswith(f"{binary_path} {FLAG} {FLAG}")


@pytest.mark.skipif(can_attach is False, reason=REASON_CANNOT_ATTACH)
@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_attaches_to_procname_resolve_ask(
    launched_sleep_binary: tuple[int, str],
) -> None:
    pid, binary_path = launched_sleep_binary

    process = subprocess.Popen(
        [binary_path] + [FLAG] * 1000, stdout=subprocess.PIPE, stdin=subprocess.PIPE
    )

    binary_name = binary_path.split("/")[-1]
    result = run_gdb_with_script(
        pyafter=["set attachp-resolution-method ask", f"attachp {binary_name}"],
        stdin_input=b"0\n1\n",
    )

    process.kill()
    process.wait()

    regex = r"pid +user +elapsed +command\n"
    regex += r"-+  -+  -+  -+  -+\n"
    regex += r" 1 +([0-9]+) +(\S+) +[0-9:-]+ +(.*)\n"
    regex += r" 2 +([0-9]+) +(\S+) +[0-9:-]+ +(.*)\n"
    regex += r"Which process to attach to\? \(1-2\) "
    regex += r"Which process to attach to\? \(1-2\) "
    matches = _match_groups(regex, result)

    expected = (
        str(pid),
        getpass.getuser(),
        f"{binary_path} {DEFAULT_SLEEP}",
        str(process.pid),
        getpass.getuser(),
    )

    assert matches[:-1] == expected
    assert matches[-1].startswith(f"{binary_path} {FLAG} {FLAG}") and " ... " in matches[-1]

    matches = _match_groups(r"Attaching to ([0-9]+)", result)
    assert matches == (str(pid),)

    assert re.search(rf"Detaching from program: {binary_path}, process {pid}", result)


@pytest.mark.skipif(can_attach is False, reason=REASON_CANNOT_ATTACH)
@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_attaches_to_procname_resolve_oldest(
    launched_sleep_binary: tuple[int, str],
) -> None:
    pid, binary_path = launched_sleep_binary

    process = subprocess.Popen(
        [binary_path] + [FLAG] * 1000, stdout=subprocess.PIPE, stdin=subprocess.PIPE
    )

    binary_name = binary_path.split("/")[-1]
    result = run_gdb_with_script(
        pyafter=["set attachp-resolution-method oldest", f"attachp {binary_name}"]
    )

    process.kill()
    process.wait()

    matches = _match_groups(r"Attaching to ([0-9]+)", result)
    assert matches == (str(pid),)

    assert re.search(rf"Detaching from program: {binary_path}, process {pid}", result)


@pytest.mark.skipif(can_attach is False, reason=REASON_CANNOT_ATTACH)
@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_attaches_to_procname_resolve_newest(
    launched_sleep_binary: tuple[int, str],
) -> None:
    pid, binary_path = launched_sleep_binary

    process = subprocess.Popen(
        [binary_path] + [FLAG] * 1000, stdout=subprocess.PIPE, stdin=subprocess.PIPE
    )

    binary_name = binary_path.split("/")[-1]
    result = run_gdb_with_script(
        pyafter=["set attachp-resolution-method newest", f"attachp {binary_name}"]
    )

    process.kill()
    process.wait()

    matches = _match_groups(r"Attaching to ([0-9]+)", result)
    assert matches == (str(process.pid),)

    assert re.search(rf"Detaching from program: {binary_path}, process {process.pid}", result)


@pytest.mark.skipif(can_attach is False, reason=REASON_CANNOT_ATTACH)
@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_nonexistent_procname() -> None:
    result = run_gdb_with_script(
        pyafter="attachp some-nonexistent-process-name"
    )  # No chance there is a process name like this
    assert "Process some-nonexistent-process-name not found" in result


@pytest.mark.requires("debugger:gdb", "direct", "attach", os="linux")
def test_attachp_command_no_pids() -> None:
    try:
        # On some machines/GDB versions this halts/waits forever, so we add a timeout here
        result = run_gdb_with_script(
            pyafter="attachp 99999999", timeout=5
        )  # No chance there is a PID like this
    except subprocess.TimeoutExpired:
        # Assume it works
        return

    assert "ptrace: No such process." in result
