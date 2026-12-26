from __future__ import annotations

import pytest

from ....buildsystem import Binary
from ....buildsystem import bins
from ....buildsystem import libc_skip_reason
from ....host import Controller
from . import launch_to
from . import musl_test_versions

MUSL_VERSIONS = musl_test_versions()
assert MUSL_VERSIONS, "no musl versions parsed from Dockerfile.musl-test-libs"


def version_tuple(ver: str) -> tuple[int, ...]:
    return tuple(int(p) for p in ver.split("."))


def _version_binaries() -> list[object]:
    params: list[object] = []
    for ver in MUSL_VERSIONS:
        for linkage in ("dynamic", "static"):
            binary = bins.musl(bins.heap_musl, ver, linkage)
            marks = []
            if reason := libc_skip_reason(binary):
                marks.append(pytest.mark.skip(reason=reason))
            params.append(pytest.param(ver, binary, id=f"{ver}-{linkage}", marks=marks))
    return params


@pytest.mark.parametrize("musl_version,binary", _version_binaries())
async def test_musl_version_detection(ctrl: Controller, musl_version: str, binary: Binary) -> None:
    import pwndbg.aglib
    import pwndbg.libc

    await ctrl.disable_debuginfod()
    await launch_to(ctrl, binary, "break_here")

    if pwndbg.aglib.arch.name not in ("x86-64", "aarch64"):
        pytest.skip("musl version tests are x86-64/aarch64 only")

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.MUSL
    detected = pwndbg.libc.version()
    expected = version_tuple(musl_version)
    assert detected == expected, f"Expected musl {expected}, detected {detected}"
