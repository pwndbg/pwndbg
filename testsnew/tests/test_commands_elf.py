from __future__ import annotations

import re

import pytest
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import Debuggee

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
