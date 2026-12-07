from __future__ import annotations

import re
from pathlib import Path

import pytest
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import Debuggee
from testsnew.debugger import break_at_sym

pytestmark = [
    pytest.mark.requires(os="linux"),
    pytest.mark.known_bug(
        "ELF commands derive the binary load address from vmmap, unavailable in LLDB QEMU-user "
        "(https://github.com/pwndbg/pwndbg/issues/2631)",
        debugger="lldb",
        profile="process/qemu-user",
    ),
]

NO_SECTS_BINARY = bins.gosample_i386.on("x86-linux-gnu")
PIE_BINARY_WITH_PLT = bins.reference_bin_pie
NOPIE_BINARY_WITH_PLT = bins.reference_bin_nopie
STATIC_BINARY_WITH_IFUNC = bins.static_ifunc


def _relocated_symbols(binary: Path) -> set[str]:
    with binary.open("rb") as executable:
        elf = ELFFile(executable)
        names = set()
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            symbols = elf.get_section(section["sh_link"])
            assert isinstance(symbols, SymbolTableSection)
            for relocation in section.iter_relocations():
                if relocation["r_info_sym"]:
                    names.add(str(symbols.get_symbol(relocation["r_info_sym"]).name))
        return names


def _got_symbol_names(lines: list[str]) -> set[str]:
    names = set()
    for line in lines:
        match = re.fullmatch(r"\[0x[0-9a-f]+\] ([^@\s]+)(?:@GLIBC_[0-9.]+)? -> .*", line)
        assert match is not None, line
        names.add(match.group(1))
    assert len(names) == len(lines)
    return names


@pytest.mark.requires(arch=("x86", "x86_64"))
async def test_commands_plt_gotplt_got_when_no_sections(ctrl: Controller) -> None:
    await ctrl.launch(NO_SECTS_BINARY)

    # elf.py commands
    assert (await ctrl.execute_and_capture("plt")) == "No .plt.* sections found\n"
    assert (await ctrl.execute_and_capture("gotplt")) == "Could not find section .got.plt\n"

    # got.py command
    out = (await ctrl.execute_and_capture("got")).splitlines()
    assert len(out) == 4
    assert out[0] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[1] == ""
    assert out[2] == f"State of the GOT of {ctrl.binary_path(NO_SECTS_BINARY)}:"
    assert out[3] == "GOT protection: No RELRO | Found 0 GOT entries passing the filter"


@pytest.mark.parametrize(
    "binary_name,is_pie",
    ((PIE_BINARY_WITH_PLT, True), (NOPIE_BINARY_WITH_PLT, False)),
    ids=("reference_bin_pie.native.out-True", "reference_bin_nopie.native.out-False"),
)
async def test_command_plt(ctrl: Controller, binary_name: Debuggee, is_pie: bool) -> None:
    import pwndbg

    binary = ctrl.binary_path(binary_name)

    if pwndbg.dbg.is_gdblib_available():
        # Currently only GDB has pre-launch inferiors that let us run commands
        # like `plt`.
        await ctrl.load_binary(binary)
        out = (await ctrl.execute_and_capture("plt -a")).splitlines()

        assert len(out) >= 2
        assert re.match(r"Section \.plt 0x[0-9a-f]+ - 0x[0-9a-f]+:", out[0])
        line_puts = next((line for line in out if "puts" in line), "")
        assert re.match(r"0x[0-9a-f]+: puts(@plt)?", line_puts)

    await ctrl.launch(binary)

    out2 = (await ctrl.execute_and_capture("plt -a")).splitlines()

    assert len(out2) >= 2
    assert re.match(r"Section \.plt 0x[0-9a-f]+ - 0x[0-9a-f]+:", out2[0])
    line_puts = next((line for line in out2 if "puts" in line), "")
    assert re.match(r"0x[0-9a-f]+: puts(@plt)?", line_puts)

    if pwndbg.dbg.is_gdblib_available():
        if is_pie:
            assert out != out2
        else:
            assert out == out2


@pytest.mark.parametrize(
    "binary_name,is_pie",
    ((NOPIE_BINARY_WITH_PLT, False), (PIE_BINARY_WITH_PLT, True)),
    ids=("reference_bin_nopie.native.out-False", "reference_bin_pie.native.out-True"),
)
@pytest.mark.requires(arch="x86_64")
async def test_command_elf(ctrl: Controller, binary_name: Debuggee, is_pie: bool) -> None:
    import pwndbg.aglib

    binary = ctrl.binary_path(binary_name)

    await ctrl.launch(binary)

    if pwndbg.aglib.arch.name != "x86-64":
        pytest.skip("TODO multiarch")

    out = (await ctrl.execute_and_capture("elf")).splitlines()
    # GCC and Zig emit different section sets. Check every allocated section
    # against the fixture's ELF metadata instead of assuming a compiler's count.
    with binary.open("rb") as stream:
        sections = {
            section.name: (int(section["sh_addr"]), int(section["sh_size"]))
            for section in ELFFile(stream).iter_sections()
            if section["sh_flags"] & SH_FLAGS.SHF_ALLOC
        }
    assert {".text", ".plt", ".got.plt", ".data"} <= sections.keys()
    assert len(out) == len(sections) + 2
    assert {line.split()[-1] for line in out[2:]} == sections.keys()
    biases = set()

    # test for default
    for section in out[2:]:
        assert re.match(
            r"^\s*0x[\da-fA-F]+\s+0x[\da-fA-F]+\s+(?:[RWX-]{3})\s+0x[\da-fA-F]+\s+\.([^\s]+)$",
            section,
        )
        start, end, _permissions, size, name = section.split()
        expected_start, expected_size = sections[name]
        assert int(size, 16) == expected_size
        assert int(end, 16) - int(start, 16) == expected_size
        biases.add(int(start, 16) - expected_start)
        if is_pie:
            address = section.split()
            addr = int(address[0], 16)
            assert 0x0000550000000000 <= addr <= 0x00007FFFFFFFFFFF
    assert len(biases) == 1
    assert (next(iter(biases)) != 0) == is_pie

    # if this is a pie binary, test for --no-rebase
    if is_pie:
        out = (await ctrl.execute_and_capture("elf -R")).splitlines()
        assert len(out) == len(sections) + 2
        assert {line.split()[-1] for line in out[2:]} == sections.keys()

        for section in out[2:]:
            assert re.match(
                r"^\s*0x[\da-fA-F]+\s+0x[\da-fA-F]+\s+(?:[RWX-]{3})\s+0x[\da-fA-F]+\s+\.([^\s]+)$",
                section,
            )
            start, end, _permissions, size, name = section.split()
            expected_start, expected_size = sections[name]
            assert int(start, 16) == expected_start
            assert int(end, 16) == expected_start + expected_size
            assert int(size, 16) == expected_size


@pytest.mark.requires(arch="x86_64")
async def test_command_got_for_static_binary(ctrl: Controller) -> None:
    import pwndbg.aglib
    import pwndbg.aglib.elf
    import pwndbg.aglib.symbol

    binary = ctrl.binary_path(STATIC_BINARY_WITH_IFUNC)
    await ctrl.launch(binary)

    if pwndbg.aglib.arch.name != "x86-64":
        # pyelftools does not name IRELATIVE relocations correctly on aarch64, arm and riscv
        pytest.skip("TODO multiarch")

    # The slot of the ifunc is the only one in .got.plt. Its IRELATIVE relocation has no
    # symbol, so the entry is named after its addend: the address of the resolver
    got_plt = pwndbg.aglib.elf.section_by_name(str(binary), ".got.plt")
    assert got_plt is not None
    resolver = pwndbg.aglib.symbol.lookup_symbol_addr("resolve_one")

    out = (await ctrl.execute_and_capture("got")).splitlines()
    assert out == [
        "Filtering out read-only entries (display them with -r or --show-readonly)",
        "",
        f"State of the GOT of {binary}:",
        "GOT protection: Partial RELRO | Found 1 GOT entries passing the filter",
        f"[{got_plt[0]:#x}] *ABS*+{resolver:#x} -> 0",
    ]


@pytest.mark.requires("debugger:gdb", "direct", "libc")
@pytest.mark.libcs(kind="glibc", system_only=True, variants=("nodebug",))
@pytest.mark.parametrize(
    "binary_name,is_pie", ((PIE_BINARY_WITH_PLT, True), (NOPIE_BINARY_WITH_PLT, False))
)
async def test_command_got_for_target_binary(
    ctrl: Controller, binary_name: Debuggee, is_pie: bool, libc: Libc
) -> None:
    binary = ctrl.binary_path(binary_name)
    # CRT symbols differ by architecture: x86 has __gmon_start__, while the
    # aarch64 fixture imports abort. Check every relocation in the actual ELF.
    expected_symbols = _relocated_symbols(binary)
    assert {"__libc_start_main", "puts"} <= expected_symbols
    await ctrl.load_binary(binary)

    out = (await ctrl.execute_and_capture("got")).splitlines()

    assert out == ["got: The program is not being run."]

    await ctrl.launch(binary)
    break_at_sym("main")

    out = (await ctrl.execute_and_capture("got")).splitlines()

    # TODO/FIXME: We need to verify the addresses are correct or not

    # Before resolving symbols' addresses, .got and .got.plt are writable
    assert len(out) >= 7
    assert out[0] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[1] == ""
    assert out[2] == f"State of the GOT of {binary}:"
    assert re.match(
        r"GOT protection: Full RELRO \| Found \d+ GOT entries passing the filter", out[3]
    )

    line_libc_start_main = next((line for line in out if "libc_start_main" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] __libc_start_main@GLIBC_[0-9.]+ -> .*", line_libc_start_main)
    assert _got_symbol_names(out[4:]) == expected_symbols
    line_puts = next((line for line in out if "puts" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] puts@GLIBC_[0-9.]+ -> .*", line_puts)

    await ctrl.cont()

    # After resolving symbols' addresses, .got and .got.plt are read-only
    out = (await ctrl.execute_and_capture("got -r")).splitlines()
    assert len(out) >= 5
    assert out[0] == f"State of the GOT of {binary}:"
    assert re.match(
        r"GOT protection: Full RELRO \| Found \d+ GOT entries passing the filter", out[1]
    )
    line_libc_start_main = next((line for line in out if "libc_start_main" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] __libc_start_main@GLIBC_[0-9.]+ -> .*", line_libc_start_main)
    assert _got_symbol_names(out[2:]) == expected_symbols
    line_puts = next((line for line in out if "puts" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] puts@GLIBC_[0-9.]+ -> .*", line_puts)

    # Try filtering out entries with "puts"
    out = (await ctrl.execute_and_capture("got -r puts")).splitlines()
    assert len(out) == 5
    assert out[0] == "Filtering by symbol name: puts"
    assert out[1] == ""
    assert out[2] == f"State of the GOT of {binary}:"
    assert out[3] == "GOT protection: Full RELRO | Found 1 GOT entries passing the filter"
    line_puts = next((line for line in out if "puts@" in line), "")
    assert re.match(r"\[0x[0-9a-f]+\] puts@GLIBC_[0-9.]+ -> .*", line_puts)


@pytest.mark.requires("debugger:gdb", "direct", "libc", arch=("x86", "x86_64"))
@pytest.mark.libcs(kind="glibc", system_only=True, variants=("nodebug",))
@pytest.mark.parametrize(
    "binary_name",
    (bins.reference_bin_nopie.on("x86_64-linux-gnu"), bins.reference_bin_nopie.on("x86-linux-gnu")),
    ids=["x86-64", "i386"],
)
async def test_command_got_for_target_binary_and_loaded_library(
    ctrl: Controller, binary_name: Debuggee, libc: Libc
) -> None:
    binary = ctrl.binary_path(binary_name)
    await ctrl.launch(binary)
    break_at_sym("main")

    # Before loading libc, we can't find .got.plt of libc
    out = (await ctrl.execute_and_capture("got -p libc")).splitlines()
    assert len(out) == 6
    assert out[0] == "Filtering by lib/objfile path: libc"
    assert out[1] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[2] == ""
    assert out[3] == "No shared library matching the path filter found."
    assert out[4] == "Available shared libraries:"
    assert out[5].endswith(("/ld-linux-x86-64.so.2", "/ld-linux.so.2"))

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
    # First should be ld-linux(-x86-64)?.so.2
    out = (await ctrl.execute_and_capture("got -p l")).splitlines()
    assert out[0] == "Filtering by lib/objfile path: l"
    assert out[1] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[2] == ""
    assert re.match(r"State of the GOT of .*/ld-linux(-x86-64)?.so.2:", out[3])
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
    assert out[2] == f"State of the GOT of {binary}:"
    assert out[3] == "GOT protection: Full RELRO | Found 0 GOT entries passing the filter"
    assert out[4] == ""
    out = out[5:]

    # Second should be ld-linux(-x86-64)?.so.2
    assert re.match(r"State of the GOT of .*/ld-linux(-x86-64)?.so.2:", out[0])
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
    assert out[2] == f"State of the GOT of {binary}:"
    assert out[3] == "GOT protection: Full RELRO | Found 1 GOT entries passing the filter"
    assert re.match(r"\[0x[0-9a-f]+\] puts@GLIBC_[0-9.]+ -> .*", out[4])
    assert out[5] == ""
    assert re.match(r"State of the GOT of .*/ld-linux(-x86-64)?.so.2:", out[6])
    assert re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found 0 GOT entries passing the filter", out[7]
    )
    assert out[8] == ""
    assert re.match(r"State of the GOT of .*/libc.so.6:", out[9])
    assert re.match(
        r"GOT protection: (?:Partial|Full) RELRO \| Found 0 GOT entries passing the filter", out[10]
    )
    assert len(out) == 11
