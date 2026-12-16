from __future__ import annotations

import re

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import get_expr
from testsnew.debugger import launch_to

_requires_memory_map = pytest.mark.known_bug(
    "LLDB cannot read the QEMU-user memory map (https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)

SEARCH_BINARY = bins.search_memory
SEARCH_PATTERN = 0xD00DBEEF
SEARCH_PATTERN2 = 0xABCDEF1234567890


@pytest.mark.requires(arch="x86_64")
@_requires_memory_map
async def test_command_search_literal(ctrl: Controller) -> None:
    """
    Searches for a string literal in a few different ways
    """
    import pwndbg.aglib
    import pwndbg.aglib.memory

    await ctrl.execute("set vmmap-cache off")
    await launch_to(ctrl, SEARCH_BINARY, "break_here")
    # The source's unused static `literal` can be removed by the compiler.
    # Create a real, terminated string instead of accepting three empty searches.
    await ctrl.select_frame(1)
    address = int(get_expr("p"))
    assert address != 0
    literal = b"Hello!\x00"
    pwndbg.aglib.memory.write(address, literal)
    assert pwndbg.aglib.memory.read(address, len(literal)) == literal
    memory_range = f"{address:#x}:{address + len(literal):#x}"

    # Perform three equivalent searches, and chop off the first line of verbosity.
    result0 = (
        await ctrl.execute_and_capture(f"search -t bytes Hello! {memory_range}")
    ).splitlines()[1:]
    result1 = (
        await ctrl.execute_and_capture(f"search -t bytes -x 48656c6c6f21 {memory_range}")
    ).splitlines()[1:]
    result2 = (
        await ctrl.execute_and_capture(f"search -t string Hello! {memory_range}")
    ).splitlines()[1:]

    assert result0, "The literal must have at least one match"
    assert result0 == result1
    assert result1 == result2

    for line in result0:
        assert re.match(".*? /\\* 'Hello!' \\*/", line) is not None


@pytest.mark.requires(os="linux")
@_requires_memory_map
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


@pytest.mark.requires(arch=("x86_64", "aarch64", "riscv64"))
@pytest.mark.requires(os="linux")
@_requires_memory_map
async def test_command_search_limit_multiple_pages(ctrl: Controller) -> None:
    """
    Tests simple search limit for multiple memory pages
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    binary_name = ctrl.binary_path(SEARCH_BINARY).name

    def filter_results(line: str) -> bool:
        return line.split(maxsplit=1)[0] == binary_name if line.strip() else False

    # ELF maps the marker's file page into three segments. Mach-O has one copy,
    # so it cannot exercise this regression's three-hits-to-two limit.
    total_entries = 3
    result_str: str = await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2}")
    result_count = len(list(filter(filter_results, result_str.splitlines())))
    assert result_count == total_entries

    search_limit = 2
    result_str = await ctrl.execute_and_capture(f"search -8 {SEARCH_PATTERN2} -l {search_limit}")
    result_count = len(list(filter(filter_results, result_str.splitlines())))
    assert result_count == search_limit


@pytest.mark.requires(os="linux")
@_requires_memory_map
async def test_command_search_alignment(ctrl: Controller) -> None:
    """
    Tests aligned search
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    alignment = 8
    result_str = await ctrl.execute_and_capture(
        f"search --dword {SEARCH_PATTERN} -a {alignment} -w"
    )
    hits = [line for line in result_str.splitlines() if line.startswith("[anon_")]
    assert hits, "The fixture contains aligned matches"
    for line in hits:
        result_address = line.split()[1]
        assert int(result_address, 16) % alignment == 0


@pytest.mark.requires(os="linux")
@_requires_memory_map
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


@pytest.mark.requires(os="linux")
@_requires_memory_map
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


@pytest.mark.requires(os="linux")
@_requires_memory_map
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


@pytest.mark.requires(os="linux")
@_requires_memory_map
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


@pytest.mark.requires(os="linux")
@_requires_memory_map
async def test_command_search_qword_width(ctrl: Controller) -> None:
    """
    Tests 8-byte qword search
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture("search --qword 0x00000000d00dbeef -w")
    result_count = 0
    for line in result_str.split("\n"):
        if line.startswith("[anon_"):
            result_count += 1

    assert result_count > 0x100


@_requires_memory_map
@pytest.mark.known_bug(
    "GDB's Darwin memory map omits the readable malloc allocation",
    debugger="gdb",
    profile="process/direct",
    os="macos",
    arch="aarch64",
)
async def test_command_search_negative_value(ctrl: Controller) -> None:
    """
    Negative values should be searched as signed integers of the given width
    """
    import pwndbg.aglib
    import pwndbg.aglib.memory
    import pwndbg.aglib.vmmap

    # Inspect malloc mappings created after the initial loader stop. LLDB/macOS
    # otherwise reuses its initial map for the lifetime of the process.
    await ctrl.execute("set vmmap-cache off")
    await launch_to(ctrl, SEARCH_BINARY, "break_here")
    await ctrl.select_frame(1)
    buffer = int(get_expr("p"))
    assert buffer != 0
    assert pwndbg.aglib.memory.read(buffer, 4) == SEARCH_PATTERN.to_bytes(
        4, pwndbg.aglib.arch.endian
    )
    assert pwndbg.aglib.vmmap.find(buffer) is not None, await ctrl.execute_and_capture("vmmap")
    memory_range = f"{buffer:#x}:{buffer + 0x100000:#x}"

    # 0xef == -0x11 as a byte, 0xd00dbeef == -0x2ff24111 as a dword
    for width, positive, negative in (("-1", "0xef", "-0x11"), ("-4", "0xd00dbeef", "-0x2ff24111")):
        expected = await ctrl.execute_and_capture(f"search {width} -w {positive} {memory_range}")
        result = await ctrl.execute_and_capture(f"search {width} -w -- {negative} {memory_range}")
        assert _hit_addresses(expected), (
            f"No initialized-buffer matches in {memory_range}: {expected}"
        )
        assert "invalid input" not in result
        assert result.splitlines()[1:] == expected.splitlines()[1:]

    result = await ctrl.execute_and_capture("search -1 -w -- -0x81")
    assert "invalid input for type byte" in result


@pytest.mark.requires(os="linux")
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


@_requires_memory_map
async def test_command_search_asm(ctrl: Controller) -> None:
    """
    Tests searching for asm instructions
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    result_str = await ctrl.execute_and_capture('search --asm "ret" search_memory')
    hits = set(_hit_addresses(result_str))
    # ELF startup code adds more returns; Mach-O only has these two source functions.
    assert _fixture_return_addresses() <= hits


@pytest.mark.requires("debugger:gdb")
async def test_command_set_breakpoint_search_asm(ctrl: Controller) -> None:
    """
    Tests setting breakpoints on found asm instructions
    """
    import gdb

    await launch_to(ctrl, SEARCH_BINARY, "break_here")
    hits = set(_hit_addresses(await ctrl.execute_and_capture('search --asm "ret" search_memory')))
    assert _fixture_return_addresses() <= hits
    before = {bp.number for bp in gdb.breakpoints()}

    # The command currently only creates real breakpoints in GDB. LLDB's
    # "Breakpoints are not supported" message must not count as a successful breakpoint.
    await ctrl.execute('search --asmbp "ret" search_memory')
    created = {
        int(bp.location.removeprefix("*"), 16)
        for bp in gdb.breakpoints()
        if bp.number not in before
    }
    assert created == hits


def _fixture_return_addresses() -> set[int]:
    import pwndbg.aglib.symbol
    from pwndbg.aglib.disasm.disassembly import one_raw

    returns = set()
    for symbol in ("main", "break_here"):
        address = pwndbg.aglib.symbol.lookup_symbol_addr(symbol)
        assert address is not None
        bounds = pwndbg.aglib.symbol.resolve_function_boundaries(address)
        assert bounds is not None, f"No function boundaries for {symbol}"
        start, end = bounds
        function_returns = set()
        while start < end:
            instruction = one_raw(start)
            assert instruction is not None
            if instruction.mnemonic == "ret":
                function_returns.add(start)
            start += instruction.size
        assert function_returns, f"No return instruction in {symbol}"
        returns.update(function_returns)
    return returns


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


@pytest.mark.requires(arch=("x86_64", "aarch64", "riscv64"))
@_requires_memory_map
async def test_command_search_mapping(ctrl: Controller) -> None:
    """
    Tests restricting the search to a mapping name, an address range or "any"
    """
    await launch_to(ctrl, SEARCH_BINARY, "break_here")

    # Two distinct hits exercise mapping selection without scanning the multi-GB
    # dyld shared cache on macOS after all the fixture's matches were found.
    hits = _hit_addresses(await ctrl.execute_and_capture(f"search -8 -l 2 {SEARCH_PATTERN2}"))
    assert len(hits) > 1

    # "any" and "*" search every mapping
    # which is the same as not passing any mapping (do we want this at all then?)
    for name in ("any", "*"):
        result = await ctrl.execute_and_capture(f"search -8 -l 2 {SEARCH_PATTERN2} {name}")
        assert _hit_addresses(result) == hits, result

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
