from __future__ import annotations

from pathlib import Path

import pytest

from ....buildsystem import bins
from ....host import Controller


def inferior_args() -> list[str]:
    import pwndbg.aglib.argv
    import pwndbg.aglib.memory

    args = []
    for i in range(1, pwndbg.aglib.argv.argc()):
        arg = pwndbg.aglib.argv.argv(i)
        assert arg is not None
        args.append(pwndbg.aglib.memory.string(int(arg)).decode())
    return args


async def test_launch_uses_configured_args(ctrl: Controller) -> None:
    """
    Launching without arguments uses the ones configured in the debugger
    (`set args` in GDB, `target.run-args` in LLDB)
    """
    import pwndbg
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() == DebuggerType.GDB:
        await ctrl.execute("set args foo bar")
    else:
        await ctrl.execute("settings set -- target.run-args foo bar")

    await ctrl.launch(bins.reference_binary)
    assert inferior_args() == ["foo", "bar"]


async def test_launch_saves_args(ctrl: Controller) -> None:
    """
    Launching with arguments saves them for subsequent runs
    """
    import pwndbg
    from pwndbg.dbg_mod import DebuggerType

    await ctrl.launch(bins.reference_binary, args=["foo", "bar"])
    assert inferior_args() == ["foo", "bar"]

    if pwndbg.dbg.name() == DebuggerType.GDB:
        result = await ctrl.execute_and_capture("show args")
        assert '"foo bar"' in result
    else:
        result = await ctrl.execute_and_capture("settings show target.run-args")
        assert '[0]: "foo"' in result
        assert '[1]: "bar"' in result


@pytest.mark.parametrize("command", ["start", "entry"])
async def test_quoted_output_redirection(ctrl: Controller, tmp_path: Path, command: str) -> None:
    """
    `start` and `entry` hand their arguments to the shell as typed
    """
    import pwndbg

    if not pwndbg.dbg.is_gdblib_available():
        pytest.skip("GDB-only")

    await ctrl.load_binary(bins.reference_binary)
    output = tmp_path / "daily report.txt"
    await ctrl.execute(f'{command} -v \'a b\' "c d" > "{output}"')
    assert inferior_args() == ["-v", "a b", "c d"]

    await ctrl.cont()
    assert [p.name for p in tmp_path.iterdir()] == [output.name]
    assert output.read_text() == "Hello World\n"
