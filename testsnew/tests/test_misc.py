from __future__ import annotations

from testsnew.debugger import Controller

STACK_COMMANDS: list[tuple[str, list[str], str, str]] = [
    ("canary", [], "Stack", "Print out the current stack canary."),
    # The aliases 'do' and 'dow' were added to support the help consistency test.
    ("retaddr", [], "Stack", "Print out the stack addresses that contain return addresses."),
    ("stack", [], "Stack", "Dereferences on stack data with specified count and offset."),
]


async def test_list_and_filter_commands_filter(ctrl: Controller) -> None:
    from pwndbg.commands.pwndbg_ import list_and_filter_commands

    for cmd in STACK_COMMANDS:
        assert cmd in list_and_filter_commands("stack")


async def test_list_and_filter_commands_full_list(ctrl: Controller) -> None:
    import pwndbg.commands
    from pwndbg.commands.pwndbg_ import list_and_filter_commands

    all_commands = list_and_filter_commands("")

    def get_doc(c: pwndbg.commands.CommandObj) -> str:
        return c.description.splitlines()[0]

    cmd_name_docs = [
        (c.command_name, c.aliases, c.category, get_doc(c)) for c in pwndbg.commands.commands
    ]
    cmd_name_docs.sort()

    assert all_commands == cmd_name_docs
