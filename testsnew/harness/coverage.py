"""Collect coverage in the Python process that runs a debugger test."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager

from . import paths

COVERAGE_ENV = "TESTSNEW_COVERAGE"


@contextmanager
def case_coverage() -> Iterator[None]:
    if os.environ.get(COVERAGE_ENV) != "1":
        yield
        return

    import coverage

    cov = coverage.Coverage(config_file=str(paths.REPO_ROOT / "pyproject.toml"))
    try:
        with cov.collect():
            yield
    finally:
        # The GDB launcher uses os._exit(), which bypasses atexit handlers.
        cov.save()
