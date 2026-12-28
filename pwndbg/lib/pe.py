"""
Memory mappings of PE images, e.g. for a process debugged through `winedbg --gdb`.
"""

from __future__ import annotations

import re

import pwndbg.lib.memory

# From 'Z:\hello.exe', file type pei-x86-64:
_FILE_RE = re.compile(r"From '(?P<objfile>.*)', file type (?P<type>[^:]+)")
#  [0]      0x140001000->0x140002000 at 0x00000400: .text ALLOC LOAD READONLY CODE HAS_CONTENTS
_SECTION_RE = re.compile(r"\[\d+\].* at (?P<offset>0x[0-9a-f]+): \S+(?P<flags>.*)")
#           Start: 0x140001000, End: 0x140002000, Owner token: 0x5581
_RANGE_RE = re.compile(r"Start: (?P<start>0x[0-9a-f]+), End: (?P<end>0x[0-9a-f]+)")


def parse_target_sections(output: str, ptrsize: int) -> tuple[pwndbg.lib.memory.Page, ...]:
    """
    Builds memory pages from the output of GDB's `maintenance info target-sections`.

    Only loaded sections of PE files are taken into account.
    """
    pages: dict[int, pwndbg.lib.memory.Page] = {}
    objfile = ""
    is_pe = False
    section: re.Match[str] | None = None

    for line in output.splitlines():
        line = line.strip()

        if match := _FILE_RE.match(line):
            objfile = match["objfile"]
            # BFD names PE targets "pe-<arch>" or "pei-<arch>"
            is_pe = match["type"].startswith(("pe-", "pei-"))
            section = None
        elif match := _SECTION_RE.match(line):
            section = match
        elif section and (match := _RANGE_RE.match(line)):
            flags = section["flags"].split()
            if is_pe and "ALLOC" in flags:
                start = int(match["start"], 16)
                # The loader maps whole pages
                end = pwndbg.lib.memory.page_size_align(int(match["end"], 16))

                perms = pwndbg.lib.memory.Page.R_OK
                if "READONLY" not in flags:
                    perms |= pwndbg.lib.memory.Page.W_OK
                if "CODE" in flags:
                    perms |= pwndbg.lib.memory.Page.X_OK

                pages[start] = pwndbg.lib.memory.Page(
                    start, end - start, perms, int(section["offset"], 16), ptrsize, objfile
                )
            section = None

    return tuple(sorted(pages.values(), key=lambda page: page.start))
