from __future__ import annotations

from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTS_DIR.parent
PROGRAM_SOURCES = TESTS_DIR / "fixtures" / "programs"
LIBCS_DIR = TESTS_DIR / "fixtures" / "libcs"
BUILD_DIR = TESTS_DIR / "build" / "host"
