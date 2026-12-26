from __future__ import annotations

import argparse

import pwndbg.aglib
import pwndbg.aglib.memory
import pwndbg.aglib.proc
import pwndbg.commands
from pwndbg.color import message
from pwndbg.commands import CommandCategory
from pwndbg.lib.comments import format_comment_line
from pwndbg.lib.comments import parse_comment_line

parser = argparse.ArgumentParser(description="Put comments in assembly code.")
parser.add_argument(
    "--addr", metavar="address", default=None, type=str, help="Address to write comments"
)
parser.add_argument("comment", type=str, default=None, help="The text you want to comment")

file_lists: dict[str, dict[str, str]] = {}  # This saves all comments.


@pwndbg.commands.Command(parser, category=CommandCategory.MISC)
@pwndbg.commands.OnlyWhenRunning
def comm(addr=None, comment=None) -> None:
    if addr is None:
        addr = hex(pwndbg.aglib.regs.pc)
    try:
        with open(".gdb_comments", "a+") as f:
            target = int(addr, 0)

            if not pwndbg.aglib.memory.peek(target):
                print(message.error(f"Invalid Address {target:#x}"))

            else:
                exe = pwndbg.aglib.proc.exe() or ""
                f.write(format_comment_line(exe, target, comment))
                if exe not in file_lists:
                    file_lists[exe] = {}
                file_lists[exe][hex(target)] = comment
    except Exception:
        print(message.error("Permission denied to create file"))


def init() -> None:
    try:
        with open(".gdb_comments") as f:
            for line in f:
                parsed = parse_comment_line(line)
                if parsed is None:
                    continue
                filename, addr, comment = parsed

                if filename not in file_lists:
                    file_lists[filename] = {}

                file_lists[filename][addr] = comment

    except Exception:
        pass
