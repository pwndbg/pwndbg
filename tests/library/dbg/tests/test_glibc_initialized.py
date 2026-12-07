from __future__ import annotations

from unittest.mock import patch

import pytest

from ....host import Controller
from . import pwndbg_test


@pytest.mark.parametrize("symbol", ["__libc_malloc_initialized", "__malloc_initialized"])
@pytest.mark.parametrize(
    ("version", "data", "expected"),
    [
        ((2, 33), b"\xff\xff\xff\xff", False),
        ((2, 33), b"\x00\x00\x00\x00", False),
        ((2, 33), b"\x01\x00\x00\x00", True),
        ((2, 34), b"\x00\x00\x00\x80", False),
        ((2, 34), b"\x01\x00\x00\x80", True),
        ((2, 34), b"\x00\x01\x00\x00", False),
        ((2, 34), b"\x01\x00\x00\x00", True),
        ((2, 41), b"\x01\xff\xff\xff", True),
    ],
)
@pwndbg_test
async def test_glibc_initialized_flag(
    ctrl: Controller, symbol: str, version: tuple[int, int], data: bytes, expected: bool
) -> None:
    import pwndbg.aglib.heap.glibc
    import pwndbg.aglib.memory
    import pwndbg.aglib.symbol
    import pwndbg.libc

    # Model the flag followed by unrelated bytes. On glibc >= 2.34, those
    # bytes must neither hide an initialized heap nor initialize an idle one.
    with (
        patch.object(
            pwndbg.aglib.symbol,
            "lookup_symbol_addr",
            side_effect=lambda name: 0x1000 if name == symbol else None,
        ),
        patch.object(pwndbg.libc, "version", return_value=version),
        patch.object(pwndbg.aglib.memory, "u8", return_value=data[0]),
        patch.object(
            pwndbg.aglib.memory, "s32", return_value=int.from_bytes(data, "little", signed=True)
        ),
    ):
        assert pwndbg.aglib.heap.glibc.GlibcHeap().is_initialized() is expected
