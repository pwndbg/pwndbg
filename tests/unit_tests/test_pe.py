from __future__ import annotations

from pwndbg.lib.pe import parse_target_sections

TARGET_SECTIONS = r"""From '/tmp/hello world.exe', file type pei-x86-64:
 [0]      0x140001000->0x140001a20 at 0x00000400: .text ALLOC LOAD READONLY CODE HAS_CONTENTS
          Start: 0x140001000, End: 0x140001a20, Owner token: 0x1
 [1]      0x140002000->0x140002100 at 0x00001000: .data ALLOC LOAD DATA HAS_CONTENTS
          Start: 0x140002000, End: 0x140002100, Owner token: 0x1
 [2]      0x140003000->0x140003100 at 0x00001200: .debug_info READONLY HAS_CONTENTS
          Start: 0x140003000, End: 0x140003100, Owner token: 0x1
From '/lib64/ld-linux-x86-64.so.2', file type elf64-x86-64:
 [0]      0x00000350->0x00000390 at 0x00000350: .note ALLOC LOAD READONLY DATA HAS_CONTENTS
          Start: 0x7ffff7fc3350, End: 0x7ffff7fc3390, Owner token: 0x2
"""


def test_parse_pe_target_sections() -> None:
    text, data = parse_target_sections(TARGET_SECTIONS, 8)

    assert (text.start, text.end, text.permstr, text.offset) == (
        0x140001000,
        0x140002000,
        "r-xp",
        0x400,
    )
    assert (data.start, data.end, data.permstr) == (0x140002000, 0x140003000, "rw-p")
    assert text.objfile == data.objfile == "/tmp/hello world.exe"


def test_parse_target_sections_without_pe() -> None:
    assert parse_target_sections("", 8) == ()
