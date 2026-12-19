from __future__ import annotations

from ....host import Controller


async def test_command_help_strings(ctrl: Controller) -> None:
    """
    Tests whether the `help` command works for Pwndbg commands. We go through
    every command and check whether the value of `help <command>` matches the
    help string we pass to the Debugger-agnostic API when it's being registered.
    """
    from pwndbg import commands

    for command in commands.commands:
        help_str = await ctrl.execute_and_capture(f"help {command.command_name}")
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


async def test_command_apropos(ctrl: Controller) -> None:
    """
    Tests whether the `apropos <pwndbgcmd>` command from GDB shows command descriptions.
    We had a bug previously that it showed usage instead of first command line (#3502).
    """
    out = await ctrl.execute_and_capture("apropos elf")

    assert "usage:" not in out
    assert "elfsections -- Prints the section mappings contained in the ELF header." in out
