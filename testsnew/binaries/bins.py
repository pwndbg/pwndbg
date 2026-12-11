"""The binary catalog exposed to test modules as `bins.<name>`."""

from __future__ import annotations

from ..harness.paths import REPO_ROOT
from . import Binary

reference_binary = Binary(
    "reference-binary",
    REPO_ROOT / "tests/binaries/host/reference-binary.native.c",
    (
        "-Wall",
        "-DDEBUG=1",
        "-ggdb",
        "-O0",
        "-gdwarf-4",
        # LLDB cannot resolve PLT symbols with control-flow protection enabled.
        "-fcf-protection=none",
        "-fno-sanitize=all",
        "-w",
    ),
)
