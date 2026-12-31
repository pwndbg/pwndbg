from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace
from unittest.mock import patch

import pwndbg
import pwndbg.lib.memory
from pwndbg import aglib
from pwndbg.aglib import memory


def test_truncation_does_not_collapse_tail_into_prefix() -> None:
    cell_size = 8
    start = 0x1000
    value = 0x4141414141414141
    image = b"".join([value.to_bytes(cell_size, "little")] * 56)

    def fake_read(address: int, count: int) -> bytearray:
        assert count == cell_size
        offset = address - start
        assert 0 <= offset < len(image)
        return bytearray(image[offset : offset + count])

    settings = SimpleNamespace(
        max_visualize_chunk_size=0x50,
        vis_skip_repeating_val=SimpleNamespace(value=True),
    )
    architecture = SimpleNamespace(unpack=lambda data: int.from_bytes(data, "little"))

    with (
        patch.object(pwndbg, "config", settings),
        patch.object(aglib, "arch", architecture),
        patch.object(memory, "read", fake_read),
    ):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            memory.pprint_blocks(
                start=start,
                block_delims=[start + len(image)],
                color_funcs=[str],
                labels_map={},
                cell_size=cell_size,
                no_truncate=False,
                no_skip=False,
            )

    output = stdout.getvalue()
    tail_start = start + len(image) - (pwndbg.lib.memory.round_up(0x50, cell_size << 2) >> 1)

    assert f"0x{start:x}" in output
    assert f"0x{tail_start:x}" in output
    assert "5 repeated lines skipped" not in output
    repetition_summaries = [
        line for line in output.splitlines() if "repeated lines skipped" in line
    ]
    assert len(repetition_summaries) == 2
    assert all("2 repeated lines skipped" in line for line in repetition_summaries)
