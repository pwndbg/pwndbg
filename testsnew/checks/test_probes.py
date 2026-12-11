"""Host capability checks; run with plain pytest, without a debugger."""

from __future__ import annotations

import json
import platform
import subprocess
import sys
from pathlib import Path

import pytest

from testsnew.harness import paths
from testsnew.harness.probes import _libc_path_from_maps


@pytest.mark.parametrize(
    "path",
    (
        "/usr/lib/aarch64-linux-gnu/libc.so.6",
        "/lib/x86_64-linux-gnu/libc-2.33.so",
        "/lib/libc.so",
    ),
)
def test_loaded_libc_filename_conventions(path: str) -> None:
    maps = f"1000-2000 r-xp 00000000 00:01 123 {path}\n"
    assert _libc_path_from_maps(maps) == Path(path)


@pytest.mark.parametrize(
    "path",
    (
        "/usr/lib/libcap.so.2",
        "/usr/lib/libcrypt.so.1",
        "/usr/lib/libc.so.6/not-a-library",
    ),
)
def test_other_library_names_are_not_libc(path: str) -> None:
    maps = f"1000-2000 r-xp 00000000 00:01 123 {path}\n"
    assert _libc_path_from_maps(maps) is None


def test_loaded_libc_is_found_among_other_mappings() -> None:
    maps = """1000-2000 r-xp 00000000 00:01 123 /usr/lib/libcap.so.2
2000-3000 r-xp 00000000 00:01 124 /usr/lib/aarch64-linux-gnu/libc.so.6
3000-4000 r--p 00001000 00:01 124 /usr/lib/aarch64-linux-gnu/libc.so.6
4000-5000 rw-p 00000000 00:00 0 [stack]
"""
    assert _libc_path_from_maps(maps) == Path("/usr/lib/aarch64-linux-gnu/libc.so.6")


@pytest.mark.skipif(
    sys.platform != "linux" or platform.libc_ver()[0] != "glibc",
    reason="requires native GNU/Linux binaries",
)
def test_native_libc_version_does_not_come_from_runner_python(tmp_path: Path) -> None:
    # Isolate probe caches and emulate a Nix runner whose libc differs from the
    # native fixtures. The result must come from the compiled executable.
    script = """
import json, os, sys
from pathlib import Path
from testsnew.harness import paths, probes
paths.BUILD_DIR = Path(sys.argv[1])
os.environ.pop(probes.PROBES_ENV, None)
confstr = os.confstr
os.confstr = lambda name: "glibc 99.99" if name == "CS_GNU_LIBC_VERSION" else confstr(name)
print(json.dumps(probes.system_libc()))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path / "build")],
        cwd=paths.REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    detected = json.loads(result.stdout)
    assert detected["kind"] == "glibc"
    assert detected["version"] != "99.99"
    assert len(detected["version"].split(".")) >= 2
