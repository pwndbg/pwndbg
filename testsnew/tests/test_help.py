from __future__ import annotations

import pytest

from testsnew.debugger import Controller


@pytest.mark.requires("debugger:gdb")
async def test_command_help_strings(ctrl: Controller) -> None:
    """
    Tests whether the `help` command works for Pwndbg commands. We go through
    every command and check whether the value of `help <command>` matches the
    help string we pass to the Debugger-agnostic API when it's being registered.
    """

    import gdb

    from pwndbg import commands

    for command in commands.commands:
        help_str = gdb.execute(f"help {command.command_name}", from_tty=False, to_string=True)
        if command.help_str is None:
            assert help_str.strip() == "This command is not documented."
        else:
            truth = [
                line.strip() for line in command.help_str.splitlines() if len(line.strip()) > 0
            ]
            gdb_out = [line.strip() for line in help_str.splitlines() if len(line.strip()) > 0]

            assert "usage:" in help_str

            # We check both of these cases since for some commands GDB will
            # output the list of aliases as the first line.
            assert truth == gdb_out or truth == gdb_out[1:]


@pytest.mark.requires("debugger:gdb")
async def test_command_apropos(ctrl: Controller) -> None:
    """
    Tests whether the `apropos <pwndbgcmd>` command from GDB shows command descriptions.
    We had a bug previously that it showed usage instead of first command line (#3502).
    """

    import gdb

    out = gdb.execute("apropos elf", from_tty=False, to_string=True)

    assert "usage:" not in out
    assert "elfsections -- Prints the section mappings contained in the ELF header." in out
