from __future__ import annotations

from ....host import Controller
from . import get_binary

BINARY = get_binary("reference-binary.native.out")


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
async def run_prompt_check(ctrl: Controller, is_proc_alive: bool) -> None:
    expected = prepare_prompt(is_proc_alive=is_proc_alive)
    result = await ctrl.execute_and_capture("show prompt")
    result = result.replace("\\001", "\x01")
    result = result.replace("\\002", "\x02")
    result = result.replace(r"\e", "\x1b")
    result = result.split('"')[1].encode("latin1")
    expected = expected.encode("latin1")
    print(f"Expected ---> {expected!r}")
    print(f"Result   ---> {result!r}")

    assert result == expected


async def test_prompt_recolor(ctrl: Controller) -> None:
    import gdb

    await ctrl.execute("set disable-colors off")

    # Check normal prompt
    await run_prompt_check(ctrl, is_proc_alive=False)

    # Check prompt when process is alive
    await ctrl.disable_debuginfod()
    await ctrl.launch(BINARY)
    gdb.prompt_hook("")  # run prompt hook to update prompt
    await run_prompt_check(ctrl, is_proc_alive=True)

    await ctrl.execute("continue")
    # Check prompt after process died
    gdb.prompt_hook("")  # run prompt hook to update prompt
    await run_prompt_check(ctrl, is_proc_alive=False)

    await ctrl.execute("set disable-colors off")
