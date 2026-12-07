from __future__ import annotations

from pathlib import Path

TESTSNEW = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTSNEW.parent
FIXTURES = TESTSNEW / "fixtures"
PROGRAM_SOURCES = FIXTURES / "programs"
"Source programs and checked-in inputs used by debugger tests."
LIBCS_DIR = FIXTURES / "libcs"
KERNEL_IMAGES = FIXTURES / "kernel-images"
BUILD_DIR = TESTSNEW / "build"
TESTS_DIR = TESTSNEW / "tests"
