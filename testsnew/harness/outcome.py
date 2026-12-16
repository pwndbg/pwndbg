"""
The result of one test case, written as JSON by the debugger that ran it
(loaded with `-p testsnew.harness.outcome`) and read by the test runner.
"""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path
from typing import Any

import pytest

RESULT_ENV = "TESTSNEW_RESULT"


@dataclasses.dataclass
class Result:
    outcome: str
    "`passed`, `failed`, `skipped`, `xfailed`, `xpassed`, `timeout`"
    reason: str = ""
    "Why it was skipped or xfailed, or the short failure message."
    details: str = ""
    "The failure's traceback, or the output of a test that never reported."
    duration: float = 0.0

    @staticmethod
    def read(path: Path) -> Result | None:
        try:
            data: dict[str, Any] = json.loads(path.read_text())
        except (OSError, ValueError):
            return None
        return Result(**data)


class _Recorder:
    def __init__(self, path: Path):
        self.path = path
        self.result = Result("failed", "the test didn't run")

    @pytest.hookimpl(trylast=True)
    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        wasxfail = getattr(report, "wasxfail", None)
        if report.when == "call" or (report.when == "setup" and not report.passed):
            self.result.duration += report.duration
            if report.failed:
                self.result = Result(
                    "failed", _message(report), report.longreprtext, report.duration
                )
            elif report.skipped:
                if wasxfail is not None:
                    self.result = Result("xfailed", str(wasxfail), duration=report.duration)
                else:
                    self.result = Result("skipped", _skip_reason(report), duration=report.duration)
            elif wasxfail is not None:
                self.result = Result("xpassed", str(wasxfail), duration=report.duration)
            else:
                self.result = Result("passed", duration=report.duration)
        elif report.when == "teardown" and report.failed and self.result.outcome == "passed":
            self.result = Result("failed", "teardown failed", report.longreprtext)

    def pytest_sessionfinish(self) -> None:
        self.path.write_text(json.dumps(dataclasses.asdict(self.result)))


def _skip_reason(report: pytest.TestReport) -> str:
    longrepr = report.longrepr
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        return str(longrepr[2]).removeprefix("Skipped: ")
    return str(longrepr)


def _message(report: pytest.TestReport) -> str:
    crash = getattr(report.longrepr, "reprcrash", None)
    if crash is not None:
        return str(crash.message).splitlines()[0]
    return report.longreprtext.strip().splitlines()[-1] if report.longreprtext.strip() else ""


def pytest_configure(config: pytest.Config) -> None:
    path = os.environ.get(RESULT_ENV)
    if path:
        config.pluginmanager.register(_Recorder(Path(path)), "testsnew-results")
