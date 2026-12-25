from __future__ import annotations

import re

import pytest

from ....buildsystem import bins
from ....host import Controller


def _starts(output: str) -> list[int]:
    return [
        int(m.group(1), 16)
        for m in re.finditer(r"^\W*(0x[0-9a-f]+)\s+0x[0-9a-f]+\s", output, re.MULTILINE)
    ]


async def test_vmmap_lines_after_includes_last_mapping(ctrl: Controller) -> None:
    await ctrl.launch(bins.crash_simple)

    starts = _starts(await ctrl.execute_and_capture("vmmap"))
    assert len(starts) >= 2

    out = await ctrl.execute_and_capture(f"vmmap -A 1 -B 0 {starts[-2]:#x}")
    assert _starts(out) == starts[-2:]


async def test_vmmap_address_zero_is_a_filter(ctrl: Controller) -> None:
    await ctrl.launch(bins.crash_simple)

    out = await ctrl.execute_and_capture("vmmap 0")
    assert "There are no mappings for specified address or module." in out


async def test_vmmap_tagged_address(ctrl: Controller) -> None:
    import pwndbg.aglib

    await ctrl.launch(bins.crash_simple)
    if pwndbg.aglib.arch.name != "aarch64" or not pwndbg.dbg.selected_inferior().is_linux():
        pytest.skip("AArch64 Linux tagged pointers")

    addr = pwndbg.aglib.regs.sp
    assert addr is not None
    expected = await ctrl.execute_and_capture(f"vmmap {addr:#x}")
    assert _starts(expected)
    assert await ctrl.execute_and_capture(f"vmmap {addr | (0xA << 56):#x}") == expected
