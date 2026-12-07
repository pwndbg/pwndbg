from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to

SMALL_BINARY = bins.crash_simple


def _starts(output: str) -> list[int]:
    return [
        int(m.group(1), 16)
        for m in re.finditer(r"^\W*(0x[0-9a-f]+)\s+0x[0-9a-f]+\s", output, re.MULTILINE)
    ]


@pytest.mark.known_bug(
    "LLDB cannot read the QEMU-user memory map (https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)
async def test_vmmap_lines_after_includes_last_mapping(ctrl: Controller) -> None:
    await ctrl.launch(SMALL_BINARY)

    starts = _starts(await ctrl.execute_and_capture("vmmap"))
    assert len(starts) >= 2

    out = await ctrl.execute_and_capture(f"vmmap -A 1 -B 0 {starts[-2]:#x}")
    assert _starts(out) == starts[-2:]


async def test_vmmap_address_zero_is_a_filter(ctrl: Controller) -> None:
    await ctrl.launch(SMALL_BINARY)

    out = await ctrl.execute_and_capture("vmmap 0")
    assert "There are no mappings for specified address or module." in out


def get_proc_maps() -> list[list[str]]:
    """
    Example info proc mappings:

    pwndbg> info proc mappings
    process 26781
    Mapped address spaces:

    Start Addr         End Addr           Size      Offset Perms  File
    0x0000000001000000 0x0000000001001000 0x1000    0x0    r--p   /pwndbg/tests/binaries/host/crash_simple.native.out
    0x0000000001001000 0x0000000001002000 0x1000    0x0    r-xp   /pwndbg/tests/binaries/host/crash_simple.native.out
    0x00007ffff7ff7000 0x00007ffff7ffb000 0x4000    0x0    r--p   [vvar]
    0x00007ffff7ffb000 0x00007ffff7ffd000 0x2000    0x0    r--p   [vvar_vclock]
    0x00007ffff7ffd000 0x00007ffff7fff000 0x2000    0x0    r-xp   [vdso]
    0x00007ffffffde000 0x00007ffffffff000 0x21000   0x0    rw-p   [stack]
    0xffffffffff600000 0xffffffffff601000 0x1000    0x0    --xp   [vsyscall]

    Example `cat /proc/<pid>/maps`:

    01000000-01001000 r--p 00000000 103:05 61869998          /pwndbg/tests/binaries/host/crash_simple.native.out
    01001000-01002000 r-xp 00000000 103:05 61869998          /pwndbg/tests/binaries/host/crash_simple.native.out
    7ffff7ff7000-7ffff7ffb000 r--p 00000000 00:00 0          [vvar]
    7ffff7ffb000-7ffff7ffd000 r--p 00000000 00:00 0          [vvar_vclock]
    7ffff7ffd000-7ffff7fff000 r-xp 00000000 00:00 0          [vdso]
    7ffffffde000-7ffffffff000 rw-p 00000000 00:00 0          [stack]
    ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0  [vsyscall]
    """
    import pwndbg.aglib.proc

    maps: list[list[str]] = []

    # Note: info proc mappings may not have permissions information,
    # so we get it here and fill from `perms`
    with open(f"/proc/{pwndbg.aglib.proc.pid()}/maps") as f:
        for line in f.read().splitlines():
            addrs, perms, offset, _device, _inode, objfile = line.split(maxsplit=5)
            start, end = (int(v, 16) for v in addrs.split("-"))
            offset = offset.lstrip("0") or "0"
            size = end - start
            maps.append([hex(start), hex(end), perms, f"{size:x}", offset, objfile])

    maps.sort()

    return maps


@pytest.mark.requires("debugger:gdb", "direct", "core", "procfs", os="linux")
@pytest.mark.parametrize("unload_file", (False, True))
async def test_command_vmmap_on_coredump_on_crash_simple_binary(
    ctrl: Controller, unload_file: bool, tmp_path: Path
) -> None:
    """
    Example vmmap when debugging binary:
        LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
                  0x400000           0x401000 r-xp     1000 0      /opt/pwndbg/tests/binaries/host/crash_simple.out
            0x7ffff7ff7000     0x7ffff7ffb000 r--p     4000 0      [vvar]
            0x7ffff7ffb000     0x7ffff7ffd000 r--p     2000 0      [vvar_vclock]
            0x7ffff7ffd000     0x7ffff7fff000 r-xp     2000 0      [vdso]
            0x7ffffffde000     0x7ffffffff000 rwxp    21000 0      [stack]
        0xffffffffff600000 0xffffffffff601000 r-xp     1000 0      [vsyscall]

    The same vmmap when debugging coredump:
        LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
                  0x400000           0x401000 r-xp     1000 0      /opt/pwndbg/tests/binaries/host/crash_simple.out
            0x7ffff7ffd000     0x7ffff7fff000 r-xp     2000 0      [vdso]
            0x7ffffffde000     0x7ffffffff000 rwxp    21000 3158   [stack]
        0xffffffffff600000 0xffffffffff601000 r-xp     1000 24158  [vsyscall]

    Note that a generated core-file does not contain a handful of mappings that exist at runtime, such as [vvar] or
    [vvar_vclock] page ([vvar_vclock] was introduced in a recent kernel version that distributions have picked up,
    funnily enough searching it online returns no results at the moment).
    "[vdso]" used to show up as "load2" for coredumps on older versions of GDB.

    This is... how it is. It just seems that core files (at least those I met) have no info about
    the vvar page and also GDB can't access the [vvar] memory with its x/ command during core debugging.
    """

    # Although these may exist at runtime, they won't show up in the coredump
    MAPPINGS_NOT_IN_CORE_DUMP = ["[vvar]", "[vvar_vclock]"]

    await ctrl.launch(bins.crash_simple)
    binary = ctrl.binary_path(bins.crash_simple)

    # Trigger binary crash
    await ctrl.cont()

    expected_maps = get_proc_maps()

    count_of_non_coredump_mappings = sum(
        1 for line in expected_maps if line[-1] in MAPPINGS_NOT_IN_CORE_DUMP
    )

    await ctrl.execute("set vmmap-prefer-relpaths off")
    raw_vmmaps = (await ctrl.execute_and_capture("vmmap")).splitlines()

    # Basic asserts
    assert len(raw_vmmaps) == len(expected_maps) + 2  # +2 for header and legend
    assert raw_vmmaps[0] == "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA"

    # Split vmmaps
    vmmaps = [i.split() for i in raw_vmmaps[2:]]

    # Assert that vmmap output matches expected one
    assert vmmaps == expected_maps

    # Now, generate core file, so we can then test coredump vmmap
    core = tmp_path / "crash.core"
    await ctrl.execute(f"generate-core-file {shlex.quote(str(core))}")

    # The test should work fine even if we unload the original binary
    if unload_file:
        await ctrl.execute("file")

    #### TEST COREDUMP VMMAP
    # Now, let's load the generated core file
    await ctrl.execute(f"core-file {shlex.quote(str(core))}")

    old_len_vmmaps = len(vmmaps)
    raw_vmmaps = (await ctrl.execute_and_capture("vmmap")).splitlines()

    # Note: we will now see one less vmmap page as [vvar] will be missing
    assert raw_vmmaps[0] == "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA"
    vmmaps = [i.split() for i in raw_vmmaps[2:]]

    has_proc_maps = "warning: unable to find mappings in core file" not in (
        await ctrl.execute_and_capture("info proc mappings")
    )

    if has_proc_maps:
        assert len(vmmaps) == old_len_vmmaps - count_of_non_coredump_mappings
    else:
        # E.g. on Debian 10 with GDB 8.2.1 the core dump does not contain mappings info
        # (note: we don't support Debian 10 anymore, so this code may be removed in the future)
        assert len(vmmaps) == old_len_vmmaps - (count_of_non_coredump_mappings + 1)
        binary_map = next(i for i in expected_maps if str(binary) in i[-1])
        expected_maps.remove(binary_map)

    # Remove mappings that aren't in the coredump
    expected_maps = [
        mapping for mapping in expected_maps if mapping[-1] not in MAPPINGS_NOT_IN_CORE_DUMP
    ]

    def assert_maps() -> None:
        assert len(vmmaps) == len(expected_maps)
        for vmmap, expected_map in zip(vmmaps, expected_maps):
            # On different Ubuntu versions, we end up with different results
            # Ubuntu 18.04*: vmmap.objfile for binary vmmap has binary file path
            # Ubuntu 22.04: the same vmmap is named as 'loadX'
            # The difference comes from the fact that the `info proc mappings`
            # command returns different results on the two.
            # It may be a result of different test binary compilation or
            # just a difference between GDB versions
            #
            # Another difference may occur for the vsyscall memory page:
            # on Ubuntu 22.04, while vsyscall is ---xp during debugging
            # it becomes r-xp and can be readable when we target the coredump
            # Likely, this is because on x86/x64 you can't set memory to be
            # eXecute only, and maybe generate-core-file was able to dump it?
            #
            # *NOTE: Ubuntu 18.04 is not supported anymore; leaving this code here
            # but feel free to remove it in the future if it is not needed anymore
            # for future versions
            if vmmap[-1] == expected_map[-1] == "[vsyscall]":
                assert vmmap[:2] == expected_map[:2]  # start, end
                assert vmmap[2] == expected_map[2] or vmmap[2] in ("r-xp", "--xp")
                assert vmmap[3:] == expected_map[3:]
                continue

            assert vmmap[:-1] == expected_map[:-1]

    assert_maps()

    # Now also make sure that everything works fine if we remove
    # file symbols information from GDB; during writing this test
    # a bug with this popped out, so I am double checking it here
    await ctrl.execute("file")

    raw_vmmaps = (await ctrl.execute_and_capture("vmmap")).splitlines()
    vmmaps = [i.split() for i in raw_vmmaps[2:]]

    assert_maps()


@pytest.mark.requires("debugger:gdb", "direct", "threads", os="linux")
async def test_vmmap_issue_1565(ctrl: Controller) -> None:
    """
    https://github.com/pwndbg/pwndbg/issues/1565

    In tests this bug is reported as:
    >       gdb.execute("context")
    E       gdb.error: Error occurred in Python: maximum recursion depth exceeded in comparison

    In a normal GDB session this is reported as:
        Exception occurred: context: maximum recursion depth exceeded while calling a Python object (<class 'RecursionError'>)
    """
    await launch_to(ctrl, bins.issue_1565, "thread_function")
    await ctrl.execute("next")
    await ctrl.execute("context")


@pytest.mark.requires("debugger:gdb", "procfs", os="linux")
async def test_vmmap_gaps_option(ctrl: Controller) -> None:
    await launch_to(ctrl, bins.mmap_gaps, "break_here")

    # Test vmmap with gap option
    vmmaps = (await ctrl.execute_and_capture("vmmap --gaps")).splitlines()
    seen_gap = False
    seen_adjacent = False
    seen_guard = False
    # Skip the first line since the legend has gard and
    for line in vmmaps[1:]:
        if "GAP" in line:
            seen_gap = True
        if "ADJACENT" in line:
            seen_adjacent = True
        if "GUARD" in line:
            seen_guard = True
    assert seen_gap
    assert seen_adjacent
    assert seen_guard
