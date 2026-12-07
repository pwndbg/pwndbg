"""
glibc tests: one test case per glibc (the system's, and the downloaded ones of
testsnew/libcs.toml), skipped with the reason where one doesn't fit.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import break_at_sym
from testsnew.debugger import launch_to


@pytest.mark.libcs(kind="glibc", variants=("debug", "nodebug"))
async def test_glibc_version_detection(ctrl: Controller, libc: Libc) -> None:
    await ctrl.disable_debuginfod()
    await launch_to(ctrl, bins.heap_malloc_chunk.on(libc=libc), "break_here")

    import pwndbg.libc

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC
    expected = tuple(int(part) for part in libc.version.split("."))[:2]
    assert pwndbg.libc.version()[:2] == expected


@pytest.mark.libcs(kind="glibc", features={"tcache"})
async def test_tcache_bins(ctrl: Controller, libc: Libc) -> None:
    await ctrl.disable_debuginfod()
    await launch_to(ctrl, bins.heap_malloc_chunk.on(libc=libc), "break_here")
    out = await ctrl.execute_and_capture("bins")
    assert "tcachebins" in out


@pytest.mark.requires("debugger:gdb", "direct", "libc", os="linux")
@pytest.mark.libcs(kind="glibc", system_only=True, variants=("nodebug",))
@pytest.mark.parametrize(
    "have_debugging_information", [True, False], ids=["does-not-have-(*)", "have-(*)"]
)
async def test_finding_glibc_filepath(
    ctrl: Controller, libc: Libc, have_debugging_information: bool, tmp_path: Path
) -> None:
    import pwndbg.libc

    binary = bins.heap_malloc_chunk.on(libc=libc)
    # The fallback must be the executable's loader, also on non-x86 Linux hosts.
    with ctrl.binary_path(binary).open("rb") as executable:
        interpreters = [
            segment.data().rstrip(b"\0").decode()
            for segment in ELFFile(executable).iter_segments()
            if segment["p_type"] == "PT_INTERP"
        ]
    assert len(interpreters) == 1
    expected_loader = Path(interpreters[0]).name
    # Check if we can find the libc if nothing special happens
    if not have_debugging_information:
        # Make sure the (*) in the output of `info sharedlibrary` won't affect the result
        await ctrl.disable_debuginfod()

    await launch_to(ctrl, binary, "break_here")
    if not have_debugging_information:
        assert "(*)" in (await ctrl.execute_and_capture("info sharedlibrary"))

    libc_path = pwndbg.libc.filepath()
    assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC
    assert libc_path is not None

    # Create 3 copies of the libc with the filenames: libc-2.36.so, libc6_2.36-0ubuntu4_amd64.so, libc.so
    # Note: The version in the above filename doesn't matter, just some tests for the common libc names we might use with LD_PRELOAD
    test_libc_names = ["libc-2.36.so", "libc6_2.36-0ubuntu4_amd64.so", "libc.so"]
    for test_libc_name in test_libc_names:
        test_libc_path = tmp_path / test_libc_name
        shutil.copy(libc_path, test_libc_path)
        await ctrl.launch(binary, env={"LD_PRELOAD": str(test_libc_path)})
        break_at_sym("break_here")
        await ctrl.cont()
        # Check if we can find the libc loaded by LD_PRELOAD
        if not have_debugging_information:
            assert "(*)" in (await ctrl.execute_and_capture("info sharedlibrary"))
        assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC
        assert pwndbg.libc.filepath() == test_libc_path

    # Unfortunatly, if we used LD_PRELOAD to load libc, we might cannot find the libc's filename
    # In this case, the "unknown" libc implementation will be returned and the ld mapping will
    # be returned instead of the libc one.
    test_libc_path = tmp_path / "a_weird_name_that_does_not_look_like_a_1ibc.so"
    shutil.copy(libc_path, test_libc_path)
    await ctrl.launch(binary, env={"LD_PRELOAD": str(test_libc_path)})
    break_at_sym("break_here")
    await ctrl.cont()

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.UNKNOWN
    fallback = pwndbg.libc.filepath()
    assert fallback is not None
    assert fallback.name == expected_loader


@pytest.mark.requires("debugger:gdb", "libc", os="linux")
@pytest.mark.libcs(kind="glibc", system_only=True, variants=("nodebug",))
async def test_set_glibc_version(ctrl: Controller, libc: Libc) -> None:
    import pwndbg.libc

    # Needed for glibc.version() as it requires an alive process.
    await launch_to(ctrl, bins.heap_malloc_chunk.on(libc=libc), "main")

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC

    errmsg = "Invalid GLIBC version:"
    err = await ctrl.execute_and_capture("set glibc 2.31a")
    assert err.startswith(errmsg)

    err = await ctrl.execute_and_capture("set glibc 2.31")
    assert err == ""
    assert pwndbg.libc.version() == (2, 31)

    err = await ctrl.execute_and_capture("set glibc 2.34")
    assert err == ""
    assert pwndbg.libc.version() == (2, 34)
