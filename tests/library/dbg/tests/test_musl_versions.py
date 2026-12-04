from __future__ import annotations

import pytest

from ....host import Controller
from . import binary_unavailable_reason
from . import get_binary
from . import launch_to
from . import musl_test_versions
from . import pwndbg_test

MUSL_VERSIONS = musl_test_versions()
assert MUSL_VERSIONS, "no musl versions parsed from Dockerfile.musl-test-libs"


def version_tuple(ver: str) -> tuple[int, ...]:
    return tuple(int(p) for p in ver.split("."))


BINARIES = {
    (ver, linkage): get_binary(f"heap_musl.musl-{ver}-{linkage}.out")
    for ver in MUSL_VERSIONS
    for linkage in ("dynamic", "static")
}


def _version_linkages() -> list[object]:
    params: list[object] = []
    for (ver, linkage), binary in BINARIES.items():
        marks = []
        unavailable = binary_unavailable_reason(binary)
        if unavailable is not None:
            marks.append(
                pytest.mark.skip(
                    reason=f"musl {ver} ({linkage}) test binary not available: {unavailable}"
                )
            )
        params.append(pytest.param(ver, linkage, marks=marks))
    return params


_COMBOS = _version_linkages()


@pytest.mark.parametrize("musl_version,linkage", _COMBOS)
@pwndbg_test
async def test_musl_version_detection(ctrl: Controller, musl_version: str, linkage: str) -> None:
    binary = BINARIES[(musl_version, linkage)]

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
