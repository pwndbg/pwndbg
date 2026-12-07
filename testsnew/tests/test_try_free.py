from __future__ import annotations

import contextlib
import os
from pathlib import Path

import pytest

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.binaries.libcs import glibc_features
from testsnew.debugger import Controller
from testsnew.harness import paths

# These diagnostics intentionally exercise the glibc 2.33 validation paths.
GLIBC_2_33 = Libc(
    "glibc-2.33",
    "glibc",
    "2.33",
    glibc_features("2.33"),
    root=paths.HOST_SOURCES / "glibcs" / "2.33",
    arch="x86_64",
)
HEAP_BINARY = bins.heap_bugs.on("x86_64-linux-gnu", libc=GLIBC_2_33)
HEAP_CODE = paths.HOST_SOURCES / "heap_bugs.x86-64.c"
pytestmark = [
    pytest.mark.requires(os="linux", arch="x86_64"),
    pytest.mark.known_bug(
        "LLDB cannot read QEMU-user mappings, so the heap's readability checks reject "
        "main_arena and mp_ despite available symbols (https://github.com/pwndbg/pwndbg/issues/2631)",
        debugger="lldb",
        profile="process/qemu-user",
    ),
]


def binary_parse_breakpoints(binary_code: Path) -> dict[int, tuple[int, int]]:
    """
    Find comments with breakpoints in binary code
    and map them to function's cmd line ids
    """
    # map bug id to function name (f.e: 2 -> invalid_pointer_misaligned())
    with open(binary_code) as f:
        func_names: dict[int, str] = {}
        for line in f:
            if "case " in line:
                bug_id = int(line.split(":")[0].split()[-1])
                func_name = line.split(":")[1].split(";")[0].strip()
                func_names[bug_id] = func_name

    # map bug id to breakpoint line numbers
    with open(binary_code) as f:
        breakpoints: dict[int, tuple[int, int]] = {}
        lines = f.readlines()
        line_no = 0

        # find functions
        while line_no < len(lines) and len(breakpoints) < len(func_names):
            line = lines[line_no]
            line_no += 1
            for bug_id, func_name in func_names.items():
                if f"void {func_name}" in line:
                    # find break1 and break2 inside function
                    b1, b2 = None, None
                    while line_no < len(lines) and (b1 is None or b2 is None):
                        line = lines[line_no]
                        line_no += 1

                        if "break1" in line:
                            b1 = line_no
                        if "break2" in line:
                            b2 = line_no

                    assert b1 is not None and b2 is not None
                    breakpoints[bug_id] = (b1, b2)

    return breakpoints


# breakpoints: (line after setup_heap, line before the one triggering the bug)


async def setup_heap(ctrl: Controller, bug_no: int, output_file: Path) -> dict[str, int]:
    """
    Start binary
    Pause after (valid) heap is set-up
    Save valid chunks
    Continue up until buggy code line
    """
    breakpoints = binary_parse_breakpoints(HEAP_CODE)

    # for communication python<->HEAP_BINARY
    with contextlib.suppress(FileNotFoundError):
        os.remove(output_file)

    await ctrl.launch(HEAP_BINARY, args=[str(bug_no), f"{output_file}"])
    await ctrl.break_at_source(HEAP_CODE, breakpoints[bug_no][0])
    await ctrl.break_at_source(HEAP_CODE, breakpoints[bug_no][1])

    await ctrl.cont()
    await ctrl.cont()

    chunks = {}
    with open(output_file) as f:
        chunk_id = "a"
        for _ in range(7):
            chunk = int(f.readline().split("=")[1], 16)
            chunks[chunk_id] = chunk
            chunk_id = chr(ord(chunk_id) + 1)
    return chunks


async def test_try_free_invalid_overflow(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 1, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['a'])}")
    assert "free(): invalid pointer -> &chunk + chunk->size > max memory" in result
    os.remove(output_file)


async def test_try_free_invalid_misaligned(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 2, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['a'] + 2)}")
    assert "free(): invalid pointer -> misaligned chunk" in result
    os.remove(output_file)


async def test_try_free_invalid_size_minsize(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 3, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['a'])}")
    assert "free(): invalid size -> chunk's size smaller than MINSIZE" in result
    os.remove(output_file)


async def test_try_free_invalid_size_misaligned(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 4, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['a'])}")
    assert "free(): invalid size -> chunk's size is not aligned" in result
    os.remove(output_file)


async def test_try_free_double_free_tcache(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 5, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['a'])}")
    assert "Will do checks for tcache double-free" in result
    os.remove(output_file)


async def test_try_free_invalid_next_size_fast(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 6, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['a'])}")
    assert "free(): invalid next size (fast)" in result
    os.remove(output_file)


async def test_try_free_double_free(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 7, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['a'])}")
    assert "double free or corruption (fasttop)" in result
    os.remove(output_file)


async def test_try_free_invalid_fastbin_entry(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 8, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['c'])}")
    assert "invalid fastbin entry (free)" in result
    os.remove(output_file)


async def test_try_free_double_free_or_corruption_top(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    import pwndbg.aglib.heap.glibc

    await setup_heap(ctrl, 9, output_file)
    allocator = pwndbg.aglib.heap.glibc.get_allocator()

    ptr_size = pwndbg.aglib.arch.ptrsize
    arena = allocator.thread_arena or allocator.main_arena
    assert arena is not None
    top = arena.top
    assert top is not None
    top_chunk = top + (2 * ptr_size)

    result = await ctrl.execute_and_capture(f"try-free {hex(top_chunk)}")
    assert "double free or corruption (top)" in result
    os.remove(output_file)


async def test_try_free_double_free_or_corruption_out(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 10, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['d'])}")
    assert "double free or corruption (out)" in result
    os.remove(output_file)


async def test_try_free_double_free_or_corruption_prev(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 11, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['d'])}")
    assert "double free or corruption (!prev)" in result
    os.remove(output_file)


async def test_try_free_invalid_next_size_normal(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 12, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['d'])}")
    assert "free(): invalid next size (normal)" in result
    os.remove(output_file)


async def test_try_free_corrupted_consolidate_backward(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 13, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['e'])}")
    assert "corrupted size vs. prev_size while consolidating" in result
    os.remove(output_file)


async def test_try_free_corrupted_unsorted_chunks(ctrl: Controller, tmp_path: Path) -> None:
    output_file = tmp_path / "chunks.txt"
    chunks = await setup_heap(ctrl, 14, output_file)

    result = await ctrl.execute_and_capture(f"try-free {hex(chunks['f'])}")
    assert "free(): corrupted unsorted chunks" in result
    os.remove(output_file)
