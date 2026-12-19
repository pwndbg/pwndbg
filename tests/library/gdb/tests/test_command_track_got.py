from __future__ import annotations

import re

from ....host import Controller
from . import get_binary

TRACK_GOT_BINARY = get_binary("track_got.native.out")


async def start_tracking(ctrl: Controller) -> None:
    """Enable tracking before the loop calls puts three times."""
    await ctrl.disable_debuginfod()
    await ctrl.launch(TRACK_GOT_BINARY)
    await ctrl.execute("break main")
    await ctrl.cont()
    # Step off the breakpoint without entering a call before enabling the tracker.
    await ctrl.execute("next")
    await ctrl.execute("track-got enable")
    await ctrl.execute("break break_here")


async def test_command_track_got_irelative(ctrl: Controller) -> None:
    """Calls through anonymous IRELATIVE slots in libc are tracked."""
    await start_tracking(ctrl)
    await ctrl.cont()

    # Each iteration calls strlen or memchr through an anonymous libc slot.
    out = await ctrl.execute_and_capture(r"track-got info -s .*libc -f \*ABS\*")
    assert re.search(r"\*ABS\*\+0x[0-9a-f]+ +[1-9][0-9]* hits?", out), out


async def got_hits(ctrl: Controller, fnname: str) -> list[tuple[int, int]]:
    """
    Returns the (GOT entry address, call count) of every tracked entry of the binary named fnname
    """
    out = await ctrl.execute_and_capture(rf"track-got info -s .*track_got -f {fnname}$")
    return [
        (int(addr, 16), int(hits))
        for addr, hits in re.findall(
            rf"^(0x[0-9a-f]+) +0x[0-9a-f]+ +{fnname} +(\d+) hits?", out, re.MULTILINE
        )
    ]


async def test_command_track_got_call_count(ctrl: Controller) -> None:
    """
    Tests that the tracker counts every call made through a GOT entry
    """
    await start_tracking(ctrl)
    assert [hits for _, hits in await got_hits(ctrl, "puts")] == [0]
    assert [hits for _, hits in await got_hits(ctrl, "srand")] == [0]

    await ctrl.cont()
    assert [hits for _, hits in await got_hits(ctrl, "puts")] == [3]
    assert [hits for _, hits in await got_hits(ctrl, "srand")] == [0]

    # Three iterations should give at least three hits on the same slot.
    out = await ctrl.execute_and_capture(r"track-got info -s .*libc -f \*ABS\*")
    assert max(int(n) for n in re.findall(r" (\d+) hits?", out)) >= 3, out

    await ctrl.cont()
    assert [hits for _, hits in await got_hits(ctrl, "puts")] == [3]
    assert [hits for _, hits in await got_hits(ctrl, "srand")] == [2]

    # All three puts() calls come from the same call site in the loop
    [(puts_entry, _)] = await got_hits(ctrl, "puts")
    out = await ctrl.execute_and_capture(f"track-got query {puts_entry:#x}")
    assert "Tracking details for puts" in out
    assert "Called 3 times from stack:" in out
