from __future__ import annotations

import re

import pytest

from ....host import Controller
from . import get_binary
from . import launch_to
from . import pwndbg_test

SEARCH_BINARY = get_binary("search_memory.native.out")
SEARCH_PATTERN = 0xD00DBEEF
SEARCH_PATTERN2 = 0xABCDEF1234567890


@pwndbg_test
async def test_command_search_literal(ctrl: Controller) -> None:
    """
    Searches for a string literal in a few different ways
    """
    import pwndbg.aglib

    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    if pwndbg.aglib.arch.name != "x86-64":
        pytest.skip("TODO weird bug only on github-ci")

    # Perform three equivalent searches, and chop off the first line of verbosity.
    result0 = (await ctrl.execute_and_capture("search -t bytes Hello!")).splitlines()[1:]
    result1 = (await ctrl.execute_and_capture("search -t bytes -x 48656c6c6f21")).splitlines()[1:]
    result2 = (await ctrl.execute_and_capture("search -t string Hello!")).splitlines()[1:]

    assert result0 == result1
    assert result1 == result2

    for line in result0:
        assert re.match(".*? /\\* 'Hello!' \\*/", line) is not None


@pwndbg_test
async def test_command_search_limit_single_page(ctrl: Controller) -> None:
    """
    Tests simple search limit for single memory page
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    search_limit = 5
    result_str = await ctrl.execute_and_capture(
        f"search --dword {SEARCH_PATTERN} -l {search_limit} -w",
    )
    result_value = None
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_value = line.split(" ")[2]
            break

    assert result_value == hex(SEARCH_PATTERN)


@pwndbg_test
async def test_command_search_limit_multiple_pages(ctrl: Controller) -> None:
    """
    Tests simple search limit for multiple memory pages
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    def filter_results(line):
        return "search_memory.native.out" in line.lower()

    total_entries = 3
    result_str: str = await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2}")
    result_count = len(list(filter(filter_results, result_str.splitlines())))
    assert result_count == total_entries

    search_limit = 2
    result_str = await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2} -l {search_limit}")
    result_count = len(list(filter(filter_results, result_str.splitlines())))
    assert result_count == search_limit


@pwndbg_test
async def test_command_search_alignment(ctrl: Controller) -> None:
    """
    Tests aligned search
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    alignment = 8
    result_str = await ctrl.execute_and_capture(
        f"search --dword {SEARCH_PATTERN} -a {alignment} -w"
    )
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_address = line.split(" ")[1]
            assert int(result_address, 16) % alignment == 0


@pwndbg_test
async def test_command_search_step(ctrl: Controller) -> None:
    """
    Tests stepped search
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    step = 0x1000
    result_str = await ctrl.execute_and_capture(f"search --dword {SEARCH_PATTERN} -s {step} -w")
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_count += 1

    # We allocate 0x100000 bytes
    assert result_count == 0x100


@pwndbg_test
async def test_command_search_byte_width(ctrl: Controller) -> None:
    """
    Tests 1-byte search
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture("search --byte 0xef -w")
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_count += 1

    assert result_count > 0x100


@pwndbg_test
async def test_command_search_word_width(ctrl: Controller) -> None:
    """
    Tests 2-byte word search
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture("search --word 0xbeef -w")
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_count += 1

    assert result_count > 0x100


@pwndbg_test
async def test_command_search_dword_width(ctrl: Controller) -> None:
    """
    Tests 4-byte dword search
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture("search --dword 0xd00dbeef -w")
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_count += 1

    assert result_count > 0x100


@pwndbg_test
async def test_command_search_qword_width(ctrl: Controller) -> None:
    """
    Tests 8-byte qword search
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture("search --dword 0x00000000d00dbeef -w")
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_count += 1

    assert result_count > 0x100


@pwndbg_test
async def test_command_search_negative_value(ctrl: Controller) -> None:
    """
    Negative values should be searched as signed integers of the given width
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    # 0xef == -0x11 as a byte, 0xd00dbeef == -0x2ff24111 as a dword
    for width, positive, negative in (("-1", "0xef", "-0x11"), ("-4", "0xd00dbeef", "-0x2ff24111")):
        expected = await ctrl.execute_and_capture(f"search {width} -w {positive}")
        result = await ctrl.execute_and_capture(f"search {width} -w -- {negative}")
        assert "invalid input" not in result
        assert result.splitlines()[1:] == expected.splitlines()[1:]

    result = await ctrl.execute_and_capture("search -1 -w -- -0x81")
    assert "invalid input for type byte" in result


@pwndbg_test
async def test_command_search_rwx(ctrl: Controller) -> None:
    """
    Tests searching for rwx memory only
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture("search --dword 0x00000000d00dbeef -w -x")
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_count += 1

    assert result_count == 0


@pwndbg_test
async def test_command_search_asm(ctrl: Controller) -> None:
    """
    Tests searching for asm instructions
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture('search --asm "ret" search_memory')
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("search_memory"):
            result_count += 1
    assert result_count > 2


@pwndbg_test
async def test_command_set_breakpoint_search_asm(ctrl: Controller) -> None:
    """
    Tests setting breakpoints on found asm instructions
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture('search --asmbp "ret" search_memory')
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("Breakpoint"):
            result_count += 1
    assert result_count > 2


def _hit_addresses(output: str) -> list[int]:
    # Hit lines are "<region> <address> <value>". Skip anything else, e.g. GDB's
    # "warning: Unable to access 16000 bytes of target memory at ..., halting search."
    # (seen on aarch64 for a mapping that has unreadable pages inside it).
    hits = []
    for line in output.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 2 and fields[1].startswith("0x"):
            hits.append(int(fields[1], 16))
    return hits


@pwndbg_test
async def test_command_search_mapping(ctrl: Controller) -> None:
    """
    Tests restricting the search to a mapping name, an address range or "any"
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    hits = _hit_addresses(await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2}"))
    assert len(hits) > 1

    # "any" and "*" search every mapping
    # which is the same as not passing any mapping (do we want this at all then?)
    for name in ("any", "*"):
        result = await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2} {name}")
        assert _hit_addresses(result) == hits

    # correct range
    result = await ctrl.execute_and_capture(
        f"search -8 {SEARCH_PATTERN2} {hits[0]:#x}:{hits[0] + 8:#x}"
    )
    assert _hit_addresses(result) == [hits[0]]

    # unmapped range
    result = await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2} 0x10:0x20")
    assert "Could not find any mapped memory to search" in result

    # non-existant mapping
    result = await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2} nosuchmapping")
    assert "no page which contains" in result
    assert "Traceback" not in result

    # invalid range
    result = await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2} 0x1000:nope")
    assert "invalid address range" in result
    assert "Traceback" not in result
