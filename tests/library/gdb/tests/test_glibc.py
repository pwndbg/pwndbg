from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from ....host import Controller
from . import get_binary
from . import require_loader

# We used the same binary as heap tests since it will use libc, and many functions are mainly for debugging the heap
HEAP_MALLOC_CHUNK = get_binary("heap_malloc_chunk.native.out")


@pytest.mark.parametrize(
    "have_debugging_information", [True, False], ids=["does-not-have-(*)", "have-(*)"]
)
async def test_finding_glibc_filepath(
    ctrl: Controller, have_debugging_information: bool, tmp_path: Path
) -> None:
    import pwndbg.libc

    loader = require_loader(HEAP_MALLOC_CHUNK)
    if not have_debugging_information:
        # Make sure the (*) in the output of `info sharedlibrary` won't affect the result
        await ctrl.disable_debuginfod()

    await ctrl.launch(HEAP_MALLOC_CHUNK)
    await ctrl.execute("break break_here")
    await ctrl.cont()
    if not have_debugging_information:
        assert "(*)" in await ctrl.execute_and_capture("info sharedlibrary")

    libc_path = pwndbg.libc.filepath()
    assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC
    assert libc_path is not None

    # Create 3 copies of the libc with the filenames: libc-2.36.so, libc6_2.36-0ubuntu4_amd64.so, libc.so
    # Note: The version in the above filename doesn't matter, just some tests for the common libc names we might use with LD_PRELOAD
    test_libc_names = ["libc-2.36.so", "libc6_2.36-0ubuntu4_amd64.so", "libc.so"]

    for test_libc_name in test_libc_names:
        test_libc_path = tmp_path / test_libc_name
        shutil.copy(libc_path, test_libc_path)
        await ctrl.launch(HEAP_MALLOC_CHUNK, env={"LD_PRELOAD": str(test_libc_path)})
        await ctrl.execute("break break_here")
        await ctrl.cont()
        # Check if we can find the libc loaded by LD_PRELOAD
        if not have_debugging_information:
            assert "(*)" in await ctrl.execute_and_capture("info sharedlibrary")
        assert pwndbg.libc.which() == pwndbg.libc.LibcType.GLIBC
        assert pwndbg.libc.filepath() == test_libc_path

    # Unfortunatly, if we used LD_PRELOAD to load libc, we might cannot find the libc's filename
    # In this case, the "unknown" libc implementation will be returned and the ld mapping will
    # be returned instead of the libc one.
    test_libc_path = tmp_path / "a_weird_name_that_does_not_look_like_a_1ibc.so"
    shutil.copy(libc_path, test_libc_path)
    await ctrl.launch(HEAP_MALLOC_CHUNK, env={"LD_PRELOAD": str(test_libc_path)})
    await ctrl.execute("break break_here")
    await ctrl.cont()

    assert pwndbg.libc.which() == pwndbg.libc.LibcType.UNKNOWN
    fallback = pwndbg.libc.filepath()
    assert fallback is not None
    assert fallback.name == loader.name


async def test_set_glibc_version(ctrl: Controller) -> None:
    import pwndbg.libc

    # Needed for glibc.version() as it requires an alive process.
    await ctrl.disable_debuginfod()
    await ctrl.launch(HEAP_MALLOC_CHUNK)

    # Make sure glibc is loaded.
    await ctrl.execute("break main")
    await ctrl.cont()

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
