"""Collect coverage in the Python process that runs a debugger test."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager

from . import paths

COVERAGE_ENV = "TESTSNEW_COVERAGE"


@contextmanager
def case_coverage() -> Iterator[None]:
    # "coverage run" (including PyCharm) measures the outer pytest process.
    # Its COVERAGE_FILE is inherited, but GDB embeds a fresh Python interpreter.
    if os.environ.get(COVERAGE_ENV) != "1" and os.environ.get("COVERAGE_RUN") != "true":
        yield
        return

    import coverage

    if coverage.Coverage.current() is not None:
        yield
        return

    cov = coverage.Coverage(config_file=str(paths.REPO_ROOT / "pyproject.toml"))
    try:
        with cov.collect():
            yield
    finally:
        # The GDB launcher uses os._exit(), which bypasses atexit handlers.
        cov.save()
