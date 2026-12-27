"""Exercise the outer coverage runner and a case that exits like GDB."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import coverage

from testsnew.harness.coverage import COVERAGE_ENV
from testsnew.harness.paths import REPO_ROOT


def test_coverage_run_includes_child_case(tmp_path: Path) -> None:
    parent = tmp_path / "parent.py"
    parent.write_text(
        "import subprocess, sys\nsubprocess.run([sys.executable, sys.argv[1]], check=True)\n"
    )
    child = tmp_path / "child.py"
    child.write_text(
        "import os\n"
        "from testsnew.harness.coverage import case_coverage\n"
        "def test_body():\n"
        "    return 42\n"
        "with case_coverage():\n"
        "    test_body()\n"
        "os._exit(0)\n"
    )
    data_file = tmp_path / "coverage"
    env = {
        **os.environ,
        "COVERAGE_FILE": str(data_file),
        "PYTHONPATH": str(REPO_ROOT),
        "SRC_DIR": str(tmp_path),
    }
    env.pop(COVERAGE_ENV, None)
    env.pop("COVERAGE_RUN", None)
    subprocess.run(
        [sys.executable, "-m", "coverage", "run", str(parent), str(child)],
        cwd=REPO_ROOT,
        env=env,
        check=True,
        timeout=30,
    )

    cov = coverage.Coverage(data_file=str(data_file), config_file=False)
    cov.combine()
    assert 4 in (cov.get_data().lines(str(child)) or [])
