from __future__ import annotations

from pathlib import Path

from ....host import Controller
from . import get_binary
from . import pwndbg_test

XINFO_MMAP_BINARY = get_binary("xinfo_mmap.native.out")


def _stop_at_break_here(ctrl: Controller) -> None:
    import pwndbg
    from pwndbg.dbg_mod import BreakpointLocation

    inf = pwndbg.dbg.selected_inferior()
    addr = inf.lookup_symbol("break_here")
    assert addr is not None
    inf.break_at(BreakpointLocation(int(addr)))


@pwndbg_test
async def test_xinfo_on_not_an_elf_mapped_file(ctrl: Controller, tmp_path: Path) -> None:
    """
    A mapping backed by a file that is not an ELF object (a data blob, a Mach-O
    binary, ...) has no ELF segments or sections, but `xinfo` must still report
    the mapping instead of failing with an internal error.
    """
    import pwndbg.aglib.memory
    import pwndbg.aglib.symbol

    not_an_elf = tmp_path / "not-an-elf.bin"
    not_an_elf.write_bytes(b"pwndbg: this file does not start with the ELF magic\n")

    await ctrl.launch(XINFO_MMAP_BINARY, args=[str(not_an_elf)])
    _stop_at_break_here(ctrl)
    await ctrl.cont()

    mapped_file_addr = pwndbg.aglib.symbol.lookup_symbol_addr("mapped_file")
    assert mapped_file_addr is not None
    address = pwndbg.aglib.memory.read_pointer_width(mapped_file_addr)

    out = await ctrl.execute_and_capture(f"xinfo {address:#x}")

    # The mapping itself is reported, only the ELF-specific parts are skipped.
    assert "File (Base)" in out
    assert "File (Disk)" in out
