from __future__ import annotations

from pwndbg.lib.abi import linux_aarch64
from pwndbg.lib.abi import linux_amd64


def test_argument_locations_integer_and_float_registers_are_independent() -> None:
    assert linux_amd64.argument_locations([True, True]) == ["xmm0", "xmm1"]
    assert linux_amd64.argument_locations([False, True, False]) == [0, "xmm0", 1]


def test_argument_locations_share_the_stack() -> None:
    is_float = [False] * 7 + [True] * 9 + [False]
    expected = [*range(7), *(f"xmm{i}" for i in range(8)), 7, 8]
    assert linux_amd64.argument_locations(is_float) == expected


def test_argument_locations_without_float_registers() -> None:
    assert linux_aarch64.argument_locations([True, False]) == [0, 1]
