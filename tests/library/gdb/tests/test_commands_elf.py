from __future__ import annotations

import re
from pathlib import Path

import pytest

from ....host import Controller
from . import get_binary
from . import require_loader

PIE_BINARY_WITH_PLT = "reference_bin_pie.native.out"
NOPIE_BINARY_WITH_PLT = "reference_bin_nopie.native.out"
NOPIE_I386_BINARY_WITH_PLT = "reference_bin_nopie.i386.out"


@pytest.mark.parametrize(
    "binary_name,is_pie", ((PIE_BINARY_WITH_PLT, True), (NOPIE_BINARY_WITH_PLT, False))
)
async def test_command_got_for_target_binary(
    ctrl: Controller, binary_name: str, is_pie: bool
) -> None:
    binary = get_binary(binary_name)
    await ctrl.load_binary(binary)

    out = (await ctrl.execute_and_capture("got")).splitlines()

    assert out == ["got: The program is not being run."]

    await ctrl.execute("break main")
    await ctrl.execute("starti")

    out = (await ctrl.execute_and_capture("got")).splitlines()

    # TODO/FIXME: We need to verify the addresses are correct or not

    # Before resolving symbols' addresses, .got and .got.plt are writable
    assert len(out) >= 7
    assert out[0] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[1] == ""
    assert out[2] == f"State of the GOT of {Path.cwd() / binary}:"
    assert re.match(
        r"GOT protection: Full RELRO \| Found \d+ GOT entries passing the filter", out[3]
    )

    line_libc_start_main = next((line for line in out if "libc_start_main" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] __libc_start_main@GLIBC_[0-9.]+ -> .*", line_libc_start_main)
    line_gmon_start = next((line for line in out if "__gmon_start__" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] __gmon_start__ -> .*", line_gmon_start)
    line_puts = next((line for line in out if "puts" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] puts@GLIBC_[0-9.]+ -> .*", line_puts)

    await ctrl.cont()

    # After resolving symbols' addresses, .got and .got.plt are read-only
    out = (await ctrl.execute_and_capture("got -r")).splitlines()
    assert len(out) >= 5
    assert out[0] == f"State of the GOT of {Path.cwd() / binary}:"
    assert re.match(
        r"GOT protection: Full RELRO \| Found \d+ GOT entries passing the filter", out[1]
    )
    line_libc_start_main = next((line for line in out if "libc_start_main" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] __libc_start_main@GLIBC_[0-9.]+ -> .*", line_libc_start_main)
    line_gmon_start = next((line for line in out if "__gmon_start__" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] __gmon_start__ -> .*", line_gmon_start)
    line_puts = next((line for line in out if "puts" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] puts@GLIBC_[0-9.]+ -> .*", line_puts)

    # Try filtering out entries with "puts"
    out = (await ctrl.execute_and_capture("got -r puts")).splitlines()
    assert len(out) == 5
    assert out[0] == "Filtering by symbol name: puts"
    assert out[1] == ""
    assert out[2] == f"State of the GOT of {Path.cwd() / binary}:"
    assert out[3] == "GOT protection: Full RELRO | Found 1 GOT entries passing the filter"
    line_puts = next((line for line in out if "puts@" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] puts@GLIBC_[0-9.]+ -> .*", line_puts)


@pytest.mark.parametrize(
    "binary_name", (NOPIE_BINARY_WITH_PLT, NOPIE_I386_BINARY_WITH_PLT), ids=["x86-64", "i386"]
)
async def test_command_got_for_target_binary_and_loaded_library(
    ctrl: Controller, binary_name: str
) -> None:
    binary = get_binary(binary_name)
    loader = require_loader(binary).name
    await ctrl.launch(binary)
    await ctrl.execute("break main")

    # Before loading libc, we can't find .got.plt of libc
    out = (await ctrl.execute_and_capture("got -p libc")).splitlines()
    assert len(out) == 6
    assert out[0] == "Filtering by lib/objfile path: libc"
    assert out[1] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[2] == ""
    assert out[3] == "No shared library matching the path filter found."
    assert out[4] == "Available shared libraries:"
    assert out[5].endswith(f"/{loader}")

    await ctrl.cont()

    # TODO/FIXME: We need to verify the addresses are correct or not

    # After loading libc, we can find .got.plt of libc
    out = (await ctrl.execute_and_capture("got -p libc")).splitlines()
    assert out[0] == "Filtering by lib/objfile path: libc"
    assert out[1] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[2] == ""
    assert re.match(r"State of the GOT of .*/libc.so.6:", out[3])
    m = re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found (\d+) GOT entries passing the filter",
        out[4],
    )
    assert m is not None
    got_entries_count = int(m.group(1))
    # The count may be 0 on Arch Linux: it has bind now in glibc
    assert got_entries_count >= 0
    assert len(out) == (5 + got_entries_count)
    for i in range(got_entries_count):
        assert re.match(r"\[0x[0-9a-f]+\] .* -> .*", out[5 + i])

    # Try showing read-only entries of libc also
    out = (await ctrl.execute_and_capture("got -p libc -r")).splitlines()
    assert out[0] == "Filtering by lib/objfile path: libc"
    assert out[1] == ""
    assert re.match(r"State of the GOT of .*/libc.so.6:", out[2])
    m = re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found (\d+) GOT entries passing the filter",
        out[3],
    )
    assert m is not None
    assert int(m.group(1)) > got_entries_count  # We should have more entries now
    got_entries_count = int(m.group(1))
    assert len(out) == (4 + got_entries_count)
    for i in range(got_entries_count):
        assert re.match(r"\[0x[0-9a-f]+\] .* -> .*", out[4 + i])

    # Try filtering out libc's entries with "ABS"
    out = (await ctrl.execute_and_capture("got -p libc ABS")).splitlines()
    assert out[0] == "Filtering by lib/objfile path: libc"
    assert out[1] == "Filtering by symbol name: ABS"
    assert out[2] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[3] == ""
    assert re.match(r"State of the GOT of .*/libc.so.6:", out[4])
    m = re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found (\d+) GOT entries passing the filter",
        out[5],
    )
    assert m is not None
    got_entries_count = int(m.group(1))
    assert len(out) == (6 + got_entries_count)
    for i in range(got_entries_count):
        assert re.match(r"\[0x[0-9a-f]+\] .*ABS.* -> .*", out[6 + i])

    # Try filtering out path with "l", which should match every library
    # The loader appears first.
    out = (await ctrl.execute_and_capture("got -p l")).splitlines()
    assert out[0] == "Filtering by lib/objfile path: l"
    assert out[1] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[2] == ""
    assert re.match(rf"State of the GOT of .*/{re.escape(loader)}:", out[3])
    m = re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found (\d+) GOT entries passing the filter",
        out[4],
    )
    assert m is not None
    got_entries_count = int(m.group(1))
    for i in range(got_entries_count):
        assert re.match(r"\[0x[0-9a-f]+\] .* -> .*", out[5 + i])
    assert out[5 + got_entries_count] == ""

    # Second should be libc.so.6
    out = out[5 + got_entries_count + 1 :]
    assert re.match(r"State of the GOT of .*/libc.so.6:", out[0])
    m = re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found (\d+) GOT entries passing the filter",
        out[1],
    )
    assert m is not None
    got_entries_count = int(m.group(1))
    assert len(out) == (2 + got_entries_count)
    for i in range(got_entries_count):
        assert re.match(r"\[0x[0-9a-f]+\] .* -> .*", out[2 + i])

    # Check -a option list target binary's GOT also all loaded libraries' GOT
    # First should be target binary
    out = (await ctrl.execute_and_capture("got -a")).splitlines()
    assert out[0] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[1] == ""
    assert out[2] == f"State of the GOT of {Path.cwd() / binary}:"
    assert out[3] == "GOT protection: Full RELRO | Found 0 GOT entries passing the filter"
    assert out[4] == ""
    out = out[5:]

    # The loader appears second.
    assert re.match(rf"State of the GOT of .*/{re.escape(loader)}:", out[0])
    m = re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found (\d+) GOT entries passing the filter",
        out[1],
    )
    assert m is not None
    got_entries_count = int(m.group(1))
    for i in range(got_entries_count):
        assert re.match(r"\[0x[0-9a-f]+\] .* -> .*", out[2 + i])
    assert out[2 + got_entries_count] == ""
    out = out[2 + got_entries_count + 1 :]

    # Third should be libc.so.6
    assert re.match(r"State of the GOT of .*/libc.so.6:", out[0])
    m = re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found (\d+) GOT entries passing the filter",
        out[1],
    )
    assert m is not None
    got_entries_count = int(m.group(1))
    assert len(out) == (2 + got_entries_count)
    for i in range(got_entries_count):
        assert re.match(r"\[0x[0-9a-f]+\] .* -> .*", out[2 + i])

    # Check got -a -r puts can show the puts entry in target binary's GOT
    out = (await ctrl.execute_and_capture("got -a -r puts")).splitlines()
    assert out[0] == "Filtering by symbol name: puts"
    assert out[1] == ""
    assert out[2] == f"State of the GOT of {Path.cwd() / binary}:"
    assert out[3] == "GOT protection: Full RELRO | Found 1 GOT entries passing the filter"
    assert re.match(r"\[0x[0-9a-f]+\] puts@GLIBC_[0-9.]+ -> .*", out[4])
    assert out[5] == ""
    assert re.match(rf"State of the GOT of .*/{re.escape(loader)}:", out[6])
    assert re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found 0 GOT entries passing the filter", out[7]
    )
    assert out[8] == ""
    assert re.match(r"State of the GOT of .*/libc.so.6:", out[9])
    assert re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found 0 GOT entries passing the filter", out[10]
    )
    assert len(out) == 11
