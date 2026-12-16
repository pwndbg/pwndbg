"""Separate GDB sessions for startup, attachment and command-line regressions."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

from testsnew.harness import paths


def run_gdb_with_script(
    binary: str | Path = "",
    core: str | Path = "",
    stdin_input: bytes | None = None,
    pybefore: str | list[str] | None = None,
    pyafter: str | list[str] | None = None,
    timeout: float | None = None,
) -> str:
    """Run the selected GDB with commands before and after Pwndbg initialization."""
    gdb = os.environ.get("GDB_BIN_PATH") or shutil.which("pwndbg")
    if gdb is None:
        raise RuntimeError("no `pwndbg` (GDB) in PATH")
    before = ([pybefore] if isinstance(pybefore, str) else pybefore) or []
    after = ([pyafter] if isinstance(pyafter, str) else pyafter) or []
    command = [gdb, "--silent", "--nx"]
    for cmd in before:
        command += ["--init-eval-command", cmd]
    if binary:
        command.append(str(binary))
    if core:
        command += ["--core", str(core)]
    for cmd in after:
        command += ["--eval-command", cmd]
    command += ["--eval-command", "quit"]

    print(f"Launching command: {command}")
    output = subprocess.check_output(
        command,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        input=stdin_input,
        cwd=paths.REPO_ROOT,
    ).decode("utf-8")
    output = re.sub(r"loaded [0-9]+ pwndbg commands", "loaded ### pwndbg commands", output)
    return re.sub(r"created [0-9]+ GDB functions", "created xxx GDB functions", output)
