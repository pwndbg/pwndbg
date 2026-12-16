from __future__ import annotations

import argparse
import sys

import pytest

from ....host import Controller
from . import pwndbg_test


def _assert_subparser_progs(parser: argparse.ArgumentParser) -> None:
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        seen_parsers: set[int] = set()
        for name, subparser in action.choices.items():
            if id(subparser) in seen_parsers:
                continue
            seen_parsers.add(id(subparser))

            expected_prog = f"{parser.prog} {name}"
            assert subparser.prog == expected_prog
            usage = subparser.format_usage().strip()
            assert usage.startswith(f"usage: {expected_prog}")
            _assert_subparser_progs(subparser)


@pwndbg_test
async def test_subcommand_prog(_ctrl: Controller) -> None:
    import pwndbg.commands
    from pwndbg.commands import CommandObj

    subcommand_holders = [cmd for cmd in pwndbg.commands.commands if cmd.subcommand_names]
    assert subcommand_holders
    for cmd in subcommand_holders:
        assert cmd.parser.prog == cmd.command_name
        _assert_subparser_progs(cmd.parser)

    orig_argv0 = sys.argv[0]
    try:
        for argv0 in (
            "",
            "pwndbg-lldb",
            "/usr/local/bin/custom-runner",
            "\x1b[31mpwndbg-lldb\x1b[0m",
            "pytest",
            "mycmd",
        ):
            sys.argv[0] = argv0
            parser = argparse.ArgumentParser(description="Top command.")
            subs = parser.add_subparsers(dest="command")
            p_install = subs.add_parser(
                "install",
                aliases=["i"],
                help="Install helper",
                description="Install helper.",
            )
            install_subs = p_install.add_subparsers(dest="which", metavar="which")
            p_ida = install_subs.add_parser(
                "ida",
                aliases=["idapro"],
                help="Install IDA plugin",
                description="Install IDA plugin.",
            )
            p_status = subs.add_parser(
                "status",
                aliases=["st"],
                help="Show status",
                description="Show status.",
            )

            obj = CommandObj.__new__(CommandObj)
            obj.parser = parser
            obj.command_name = "mycmd"
            obj.examples = ""
            obj.notes = ""
            obj.aliases = []
            obj.initialize_parser()

            assert parser.prog == "mycmd"
            assert p_install.prog == "mycmd install"
            assert p_ida.prog == "mycmd install ida"
            assert p_status.prog == "mycmd status"
            assert obj.subcommand_names == ["install", "status"]
            assert p_install.format_usage().strip().startswith("usage: mycmd install ")
            assert p_ida.format_usage().strip().startswith("usage: mycmd install ida ")
    finally:
        sys.argv[0] = orig_argv0

    manual_parser = argparse.ArgumentParser(description="Top command.")
    manual_subs = manual_parser.add_subparsers(dest="command")
    manual_subs.add_parser(
        "install",
        prog="manual-override",
        help="Install helper",
        description="Install helper.",
    )
    manual_obj = CommandObj.__new__(CommandObj)
    manual_obj.parser = manual_parser
    manual_obj.command_name = "mycmd"
    manual_obj.examples = ""
    manual_obj.notes = ""
    manual_obj.aliases = []
    with pytest.raises(AssertionError, match="automatically sets the subparser's prog"):
        manual_obj.initialize_parser()
