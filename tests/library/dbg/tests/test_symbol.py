from __future__ import annotations

from pathlib import Path

import pytest

from ....buildsystem import bins
from ....host import Controller
from . import launch_to

BINARIES = [
    pytest.param(bins.weird_symbols, id="debug-info"),
    pytest.param(bins.weird_symbols_nodebug, id="no-debug-info"),
]


@pytest.mark.parametrize("binary", BINARIES)
async def test_lookup_symbol_objfile_endswith_filtering(ctrl: Controller, binary: Path) -> None:
    import pwndbg
    import pwndbg.aglib.symbol
    import pwndbg.dbg_mod
    import pwndbg.libc
    from pwndbg.dbg_mod import DebuggerType
    from pwndbg.dbg_mod import SymbolLookupType

    await launch_to(ctrl, binary, "main")

    binary_name = binary.name
    libc_filepath = pwndbg.libc.filepath()
    assert libc_filepath is not None
    libc_path = str(libc_filepath)

    for sym in (
        "main",
        "_ZTSN5outer5inner6SquareE",
        "typeinfo name for outer::inner::Square",
        "_ZTVN5outer5inner6SquareE",
    ):
        expected = pwndbg.aglib.symbol.lookup_symbol_addr(sym)
        assert expected is not None
        assert pwndbg.aglib.symbol.lookup_symbol_addr(sym, objfile_endswith=binary_name) == expected
        assert pwndbg.aglib.symbol.lookup_symbol_addr(sym, objfile_endswith=libc_path) is None

    for sym in ("malloc", "fscanf", "__errno_location", "_IO_2_1_stdout_"):
        assert pwndbg.aglib.symbol.lookup_symbol_addr(sym, objfile_endswith=binary_name) is None
        assert pwndbg.aglib.symbol.lookup_symbol_addr(sym, objfile_endswith=libc_path) is not None

    for sym in ("errno", "tcache"):
        assert pwndbg.aglib.symbol.lookup_symbol_addr(sym, objfile_endswith=binary_name) is None
        if pwndbg.aglib.symbol.lookup_symbol_addr(sym) is not None:
            assert (
                pwndbg.aglib.symbol.lookup_symbol_addr(sym, objfile_endswith=libc_path) is not None
            )

    assert (
        pwndbg.aglib.symbol.lookup_symbol_addr(
            "main", type=SymbolLookupType.FUNCTION, objfile_endswith=binary_name
        )
        is not None
    )
    if pwndbg.dbg.name() == DebuggerType.GDB:
        assert (
            pwndbg.aglib.symbol.lookup_symbol_addr(
                "main", type=SymbolLookupType.VARIABLE, objfile_endswith=binary_name
            )
            is None
        )
    assert (
        pwndbg.aglib.symbol.lookup_symbol_addr(
            "_IO_2_1_stdout_", type=SymbolLookupType.VARIABLE, objfile_endswith=libc_path
        )
        is not None
    )
    assert (
        pwndbg.aglib.symbol.lookup_symbol_addr(
            "_IO_2_1_stdout_", type=SymbolLookupType.FUNCTION, objfile_endswith=libc_path
        )
        is None
    )

    with pytest.raises(pwndbg.dbg_mod.DebuggerError):
        pwndbg.aglib.symbol.lookup_symbol_addr(
            "main", objfile_endswith="nonexistent_objfile_3475.so"
        )


async def test_lookup_symbol_objfile_endswith_shadowed_symbol(ctrl: Controller) -> None:
    import pwndbg.aglib.symbol
    import pwndbg.aglib.vmmap
    import pwndbg.libc

    await launch_to(ctrl, bins.multiple_threads, "main")

    binary_name = bins.multiple_threads.name
    libc_filepath = pwndbg.libc.filepath()
    assert libc_filepath is not None
    libc_path = str(libc_filepath)

    bin_addr = pwndbg.aglib.symbol.lookup_symbol_addr(
        "__stack_chk_fail", objfile_endswith=binary_name
    )
    libc_addr = pwndbg.aglib.symbol.lookup_symbol_addr(
        "__stack_chk_fail", objfile_endswith=libc_path
    )

    assert bin_addr is not None
    assert libc_addr is not None
    assert bin_addr != libc_addr

    bin_page = pwndbg.aglib.vmmap.find(bin_addr)
    libc_page = pwndbg.aglib.vmmap.find(libc_addr)
    assert bin_page is not None and bin_page.objfile.endswith(binary_name)
    assert libc_page is not None and Path(libc_page.objfile).resolve() == Path(libc_path).resolve()


async def test_lookup_symbol_objfile_endswith_unstarted_and_rebased(ctrl: Controller) -> None:
    import pwndbg
    import pwndbg.aglib.symbol
    import pwndbg.libc
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() != DebuggerType.GDB:
        pytest.skip("LLDB does not resolve load addresses before process launch")
        return

    binary = bins.reference_bin_pie
    await ctrl.load_binary(binary)

    pre_start = pwndbg.aglib.symbol.lookup_symbol_addr("main", objfile_endswith=binary.name)
    assert pre_start is not None
    assert (
        pwndbg.aglib.symbol.lookup_symbol_addr("nonexistent_sym", objfile_endswith=binary.name)
        is None
    )

    await launch_to(ctrl, binary, "main")

    libc_filepath = pwndbg.libc.filepath()
    assert libc_filepath is not None
    libc_path = str(libc_filepath)

    post_start = pwndbg.aglib.symbol.lookup_symbol_addr("main", objfile_endswith=binary.name)
    assert post_start is not None
    assert post_start != pre_start
    assert pwndbg.aglib.symbol.lookup_symbol_addr("main", objfile_endswith=libc_path) is None


async def test_parse_msymbols_output_variants(ctrl: Controller) -> None:
    import pwndbg
    from pwndbg.dbg_mod import DebuggerType

    if pwndbg.dbg.name() != DebuggerType.GDB:
        pytest.skip("maint print msymbols parser is GDB-specific")
        return

    from pwndbg.dbg_mod.gdb.symbol import _MinimalSymbol
    from pwndbg.dbg_mod.gdb.symbol import _parse_msymbols_output

    lines = (
        "Object file /tmp/app:",
        "[ 0] A 0x0 GLIBC_2.10 section *ABS*  ",
        "[ 4] S 0x555555555090 malloc section .plt.sec  ",
        "[13] T 0x555555555169 c_helper section .text  crtstuff.c",
        "[14] T 0x555555555180 _ZN2ns6helperEi section .text  ns::helper(int)  crtstuff.c",
        "[15] D 0x555555556010 _ZTS3Foo section .rodata  typeinfo name for Foo  ",
        "[33] B 0x555555558040 _ZSt4cout section .bss  std::cout",
        "[34] T 0x555555555200 _Zinvalid section .text  fallback.c",
        "[35] d 0x555555557da8 _DYNAMIC section .dynamic  crtstuff.c",
        "[36] T 0x555555555220 _D4test3fooFZv section .text  test.foo()",
        "Object file /tmp/other:",
        "[ 1] T 0x7ffff7001000 other_sym section .text  other.c",
    )
    symbols: dict[str, list[_MinimalSymbol]] = {}
    _parse_msymbols_output("\n".join(lines), "/tmp/app", symbols)

    assert "GLIBC_2.10" not in symbols
    assert "malloc" not in symbols
    assert "crtstuff.c" not in symbols
    assert "fallback.c" not in symbols
    assert "other_sym" not in symbols
    assert symbols["c_helper"] == [_MinimalSymbol(0x555555555169, "T", ".text")]
    assert symbols["_ZN2ns6helperEi"] == [_MinimalSymbol(0x555555555180, "T", ".text")]
    assert symbols["ns::helper(int)"] == [_MinimalSymbol(0x555555555180, "T", ".text")]
    assert symbols["_ZTS3Foo"] == [_MinimalSymbol(0x555555556010, "D", ".rodata")]
    assert symbols["typeinfo name for Foo"] == [_MinimalSymbol(0x555555556010, "D", ".rodata")]
    assert symbols["_ZSt4cout"] == [_MinimalSymbol(0x555555558040, "B", ".bss")]
    assert symbols["std::cout"] == [_MinimalSymbol(0x555555558040, "B", ".bss")]
    assert symbols["_Zinvalid"] == [_MinimalSymbol(0x555555555200, "T", ".text")]
    assert symbols["_DYNAMIC"] == [_MinimalSymbol(0x555555557DA8, "d", ".dynamic")]
    assert symbols["_D4test3fooFZv"] == [_MinimalSymbol(0x555555555220, "T", ".text")]
    assert symbols["test.foo()"] == [_MinimalSymbol(0x555555555220, "T", ".text")]
