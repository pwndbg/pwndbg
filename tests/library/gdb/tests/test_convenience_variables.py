from __future__ import annotations

from collections.abc import Callable

import gdb

import pwndbg.aglib.vmmap

from . import get_binary

HEAP_BINARY = get_binary("initialized_heap.native.out")


def mapping_start(objfile: str) -> int | None:
    for page in pwndbg.aglib.vmmap.get():
        if page.objfile == objfile:
            return page.start
    return None


def convenience_int(name: str) -> int | None:
    value = gdb.convenience_variable(name)
    return None if value is None else int(value)


def test_heap_and_stack_convenience_variables(start_binary: Callable[..., None]) -> None:
    start_binary(HEAP_BINARY)

    # At the first instruction malloc has not run yet, so there is no heap.
    assert mapping_start("[heap]") is None
    assert gdb.convenience_variable("heap") is None
    assert convenience_int("stack") == mapping_start("[stack]")

    gdb.execute("break break_here")
    gdb.execute("continue")

    heap_start = mapping_start("[heap]")
    assert heap_start is not None
    assert convenience_int("heap") == heap_start
    assert convenience_int("stack") == mapping_start("[stack]")

    # The variables work in expressions without the "()" a function needs.
    assert int(gdb.parse_and_eval("$heap + 0x10")) == heap_start + 0x10


def test_stale_convenience_variable_is_cleared(start_binary: Callable[..., None]) -> None:
    start_binary(HEAP_BINARY)

    # Pretend $heap was set at an earlier stop for a heap mapping that has
    # since gone away. The next stop must clear it rather than keep it.
    gdb.execute("set $heap = 0x1000")
    assert convenience_int("heap") == 0x1000

    gdb.execute("stepi")

    assert mapping_start("[heap]") is None
    assert gdb.convenience_variable("heap") is None
