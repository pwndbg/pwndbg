"""Connect GDB's embedded Python to the debugger running pytest."""

from __future__ import annotations

import importlib
import json
import os
import sys
from pathlib import Path

from .outcome import RESULT_ENV


def prepare_debugging(debugger: str, result_file: Path) -> bool:
    """Return whether the IDE is debugging subprocesses of this test session."""
    # debugpy and PyCharm's legacy debugger both keep the active session here.
    pydevd = sys.modules.get("pydevd")
    if pydevd is None or not hasattr(pydevd, "SetupHolder"):
        return False
    setup = pydevd.SetupHolder.setup or {}
    if not (setup.get("multiprocess") or setup.get("multiproc")):
        return False
    debugpy = sys.modules.get("debugpy")
    if debugpy is not None and not debugpy.is_client_connected():
        return False

    # LLDB runs via python -m, so the IDE already attaches automatically.
    if debugger == "lldb":
        return True

    host, port = pydevd.dispatch()
    connection = {"host": host, "port": port}
    root = Path(pydevd.__file__).parent
    if debugpy is not None:
        root = Path(debugpy.__file__).parent.parent
        connection.update(
            access_token=setup.get("access-token"),
            client_access_token=setup.get("client-access-token"),
        )
    # Keep session credentials in the case's private temporary directory,
    # out of command lines and the inferior's environment.
    config = {"root": str(root), "debugpy": debugpy is not None, "connection": connection}
    result_file.with_name("ide.json").write_text(json.dumps(config))
    return True


def attach_in_gdb() -> None:
    path = Path(os.environ[RESULT_ENV]).with_name("ide.json")
    if not path.exists():
        return
    config = json.loads(path.read_text())
    path.unlink()
    sys.path.insert(0, config["root"])
    try:
        if config["debugpy"]:
            # Use the same vendored pydevd and DAP protocol as the parent.
            importlib.import_module("debugpy._vendored.force_pydevd")
        pydevd = importlib.import_module("pydevd")
    finally:
        sys.path.remove(config["root"])
    pydevd.settrace(suspend=False, **config["connection"])
