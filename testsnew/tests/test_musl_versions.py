from __future__ import annotations

import pytest

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to


@pytest.mark.requires(os="linux", arch=("x86_64", "aarch64"))
@pytest.mark.libcs(kind="musl", include_system=False, linkages=("dynamic", "static"))
async def test_musl_version_detection(
    ctrl: Controller, libc: Libc, request: pytest.FixtureRequest
) -> None:
    binary = bins.heap_musl.on(libc=libc)
    musl_version = libc.version
    if libc.linkage == "static" and tuple(map(int, libc.version.split("."))) < (1, 2, 1):
        request.applymarker(
            pytest.mark.xfail(
                reason="Static musl detection requires mallocng size_classes when tmpnam is not linked; "
                "musl before 1.2.1 uses oldmalloc",
                strict=False,
            )
        )

    import pwndbg.aglib
    import pwndbg.libc

    await ctrl.disable_debuginfod()
    await launch_to(ctrl, binary, "break_here")

    if pwndbg.aglib.arch.name not in ("x86-64", "aarch64"):
        pytest.skip("musl version tests are x86-64/aarch64 only")

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.MUSL
    detected = pwndbg.libc.version()
    expected = tuple(int(part) for part in musl_version.split("."))
    assert detected == expected, f"Expected musl {expected}, detected {detected}"
