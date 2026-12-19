from __future__ import annotations

import re

import pytest

from ....buildsystem import Binary
from ....buildsystem import bins
from ....host import Controller


async def test_commands_plt_gotplt_got_when_no_sections(ctrl: Controller) -> None:
    await ctrl.launch(bins.gosample_i386)

    # elf.py commands
    assert (await ctrl.execute_and_capture("plt")) == "No .plt.* sections found\n"
    assert (await ctrl.execute_and_capture("gotplt")) == "Could not find section .got.plt\n"

    # got.py command
    out = (await ctrl.execute_and_capture("got")).splitlines()
    assert len(out) == 4
    assert out[0] == "Filtering out read-only entries (display them with -r or --show-readonly)"
    assert out[1] == ""
    assert out[2] == f"State of the GOT of {bins.gosample_i386.path}:"
    assert out[3] == "GOT protection: No RELRO | Found 0 GOT entries passing the filter"


@pytest.mark.parametrize(
    "binary,is_pie",
    ((bins.reference_bin_pie, True), (bins.reference_bin_nopie, False)),
    ids=lambda value: value.path.name if isinstance(value, Binary) else None,
)
async def test_command_plt(ctrl: Controller, binary: Binary, is_pie: bool) -> None:
    import pwndbg

    if pwndbg.dbg.is_gdblib_available():
        # Currently only GDB has pre-launch inferiors that let us run commands
        # like `plt`.
        import gdb

        await ctrl.load_binary(binary)

        out = gdb.execute("plt -a", to_string=True).splitlines()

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
    "binary,is_pie",
    ((bins.reference_bin_nopie, False), (bins.reference_bin_pie, True)),
    ids=lambda value: value.path.name if isinstance(value, Binary) else None,
)
async def test_command_elf(ctrl: Controller, binary: Binary, is_pie: bool) -> None:
    import pwndbg.aglib

    await ctrl.launch(binary)

    if pwndbg.aglib.arch.name != "x86-64":
        pytest.skip("TODO multiarch")

    out = (await ctrl.execute_and_capture("elf")).splitlines()
    # Depending on the host libc version, the number of sections can slightly vary
    assert len(out) in (25, 26, 27, 28, 29)

    # test for default
    for section in out[2:]:
        assert re.match(
            r"^\s*0x[\da-fA-F]+\s+0x[\da-fA-F]+\s+(?:[RWX-]{3})\s+0x[\da-fA-F]+\s+\.([^\s]+)$",
            section,
        )
        if is_pie:
            address = section.split()
            addr = int(address[0], 16)
            assert 0x0000550000000000 <= addr <= 0x00007FFFFFFFFFFF

    # if this is a pie binary, test for --no-rebase
    if is_pie:
        out = (await ctrl.execute_and_capture("elf -R")).splitlines()
        # Never versions of gcc emit an additional `.sframe` section.
        assert len(out) in (25, 26, 27, 28, 29)

        for section in out[2:]:
            assert re.match(
                r"^\s*0x[\da-fA-F]+\s+0x[\da-fA-F]+\s+(?:[RWX-]{3})\s+0x[\da-fA-F]+\s+\.([^\s]+)$",
                section,
            )


async def test_command_got_for_static_binary(ctrl: Controller) -> None:
    import pwndbg.aglib
    import pwndbg.aglib.elf
    import pwndbg.aglib.symbol

    await ctrl.launch(bins.static_ifunc)

    if pwndbg.aglib.arch.name != "x86-64":
        # pyelftools does not name IRELATIVE relocations correctly on aarch64, arm and riscv
        pytest.skip("TODO multiarch")

    # The slot of the ifunc is the only one in .got.plt. Its IRELATIVE relocation has no
    # symbol, so the entry is named after its addend: the address of the resolver
    got_plt = pwndbg.aglib.elf.section_by_name(str(bins.static_ifunc.path), ".got.plt")
    assert got_plt is not None
    resolver = pwndbg.aglib.symbol.lookup_symbol_addr("resolve_one")

    out = (await ctrl.execute_and_capture("got")).splitlines()
    assert out == [
        "Filtering out read-only entries (display them with -r or --show-readonly)",
        "",
        f"State of the GOT of {bins.static_ifunc.path}:",
        "GOT protection: Partial RELRO | Found 1 GOT entries passing the filter",
        f"[{got_plt[0]:#x}] *ABS*+{resolver:#x} -> 0",
    ]
