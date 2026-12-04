from __future__ import annotations

from pathlib import Path

TESTSNEW = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTSNEW.parent
HOST_SOURCES = REPO_ROOT / "tests" / "binaries" / "host"
"The sources of the test binaries (shared with the old tests, for now)."
BUILD_DIR = TESTSNEW / "build"
TESTS_DIR = TESTSNEW / "tests"
