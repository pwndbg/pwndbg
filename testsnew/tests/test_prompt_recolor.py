from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

BINARY = bins.reference_binary


def prepare_prompt(is_proc_alive: bool) -> str:
    import pwndbg.color.message

    prompt = "pwndbg> "

    prompt = "\x02" + prompt + "\x01"  # STX + prompt + SOH
    if is_proc_alive:
        prompt = pwndbg.color.message.alive_prompt(prompt)
    else:
        prompt = pwndbg.color.message.prompt(prompt)
    prompt = "\x01" + prompt + "\x02"  # SOH + prompt + STX

    return prompt


# check if expected and actual prompts correspond
def run_prompt_check(is_proc_alive: bool) -> None:
    import gdb

    expected = prepare_prompt(is_proc_alive=is_proc_alive)
    result = gdb.execute("show prompt", to_string=True)
    result = result.replace("\\001", "\x01")
    result = result.replace("\\002", "\x02")
    result = result.replace(r"\e", "\x1b")
    result_bytes = result.split('"')[1].encode("latin1")
    expected_bytes = expected.encode("latin1")
    print(f"Expected ---> {expected_bytes!r}")
    print(f"Result   ---> {result_bytes!r}")

    assert result_bytes == expected_bytes


@pytest.mark.requires("debugger:gdb")
async def test_prompt_recolor(ctrl: Controller) -> None:
    import gdb

    gdb.execute("set disable-colors off")

    # Check normal prompt
    run_prompt_check(is_proc_alive=False)

    # Check prompt when process is alive
    await ctrl.launch(BINARY)
    gdb.prompt_hook(str(gdb.parameter("prompt")))  # run prompt hook to update prompt
    run_prompt_check(is_proc_alive=True)

    gdb.execute("continue")
    # Check prompt after process died
    gdb.prompt_hook(str(gdb.parameter("prompt")))  # run prompt hook to update prompt
    run_prompt_check(is_proc_alive=False)

    gdb.execute("set disable-colors off")
