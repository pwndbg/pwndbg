from __future__ import annotations

import pytest

from ....buildsystem import bins
from ....buildsystem import libc_skip_reason
from ....host import Controller
from . import launch_to
from . import musl_test_versions

MUSL_VERSIONS = musl_test_versions()
assert MUSL_VERSIONS, "no musl versions parsed from Dockerfile.musl-test-libs"


def version_tuple(ver: str) -> tuple[int, ...]:
    return tuple(int(p) for p in ver.split("."))


def _version_linkages() -> list[object]:
    params: list[object] = []
    for ver in MUSL_VERSIONS:
        for linkage in ("dynamic", "static"):
            marks = []
            if reason := libc_skip_reason(bins.heap_musl(ver, linkage)):
                marks.append(pytest.mark.skip(reason=reason))
            params.append(pytest.param(ver, linkage, marks=marks))
    return params


_COMBOS = _version_linkages()


@pytest.mark.parametrize("musl_version,linkage", _COMBOS)
async def test_musl_version_detection(ctrl: Controller, musl_version: str, linkage: str) -> None:
    binary = bins.heap_musl(musl_version, linkage)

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
