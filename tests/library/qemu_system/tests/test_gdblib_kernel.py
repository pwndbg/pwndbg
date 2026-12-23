from __future__ import annotations

import os

import gdb
import pytest

import pwndbg
import pwndbg.aglib.kernel
import pwndbg.aglib.kernel.kallsyms
import pwndbg.aglib.proc
import pwndbg.aglib.symbol
import pwndbg.lib.cache

ARCH = os.getenv("PWNDBG_ARCH")
KERNEL_TYPE = os.getenv("PWNDBG_KERNEL_TYPE")
KERNEL_VERSION = os.getenv("PWNDBG_KERNEL_VERSION")


@pytest.mark.skipif(
    not pwndbg.aglib.kernel.has_debug_symbols(), reason="test requires debug symbols"
)
def test_gdblib_kernel_archops_address_translation():
    # test address translation functions for LowMem
    min_low_pfn = int(pwndbg.dbg.selected_inferior().evaluate_expression("(long)min_low_pfn"))
    max_low_pfn = int(pwndbg.dbg.selected_inferior().evaluate_expression("(long)max_low_pfn"))
    pfns = [min_low_pfn, max_low_pfn - 1]

    kernel = pwndbg.aglib.kernel
    for pfn in pfns:
        assert kernel.paging.virt_to_pfn(kernel.paging.pfn_to_virt(pfn)) == pfn
        assert kernel.paging.phys_to_pfn(kernel.paging.pfn_to_phys(pfn)) == pfn
        assert kernel.paging.page_to_pfn(kernel.paging.pfn_to_page(pfn)) == pfn
        virt = kernel.paging.pfn_to_virt(pfn)
        assert kernel.paging.phys_to_virt(kernel.paging.virt_to_phys(virt)) == virt
        assert kernel.paging.page_to_virt(kernel.paging.virt_to_page(virt)) == virt
        phys = kernel.paging.pfn_to_phys(pfn)
        assert kernel.paging.page_to_phys(kernel.paging.phys_to_page(phys)) == phys


@pytest.mark.skipif(
    not pwndbg.aglib.kernel.has_debug_symbols(), reason="test requires debug symbols"
)
def test_gdblib_kernel_krelease():
    release_ver = pwndbg.aglib.kernel.krelease()
    # release should be int tuple of form (major, minor, patch) or (major, minor)
    assert len(release_ver) >= 2
    release_str = "Linux version " + ".".join([str(x) for x in release_ver])
    assert release_str in pwndbg.aglib.kernel.kversion()


@pytest.mark.skipif(
    not pwndbg.aglib.kernel.has_debug_symbols(), reason="test requires debug symbols"
)
def test_gdblib_kernel_nproc():
    # make sure no exception occurs
    pwndbg.aglib.kernel.nproc()


@pytest.mark.skipif(
    not pwndbg.aglib.kernel.has_debug_symbols(), reason="test requires debug symbols"
)
def test_gdblib_kernel_kbase():
    # newer arm/arm64 kernels reserve (_stext, _end] and other kernels reserve [_text, _end)
    # https://elixir.bootlin.com/linux/v6.8.4/source/arch/arm64/mm/init.c#L306
    base = pwndbg.aglib.kernel.paging.kbase
    assert base == pwndbg.aglib.symbol.lookup_symbol_addr(
        "_text"
    ) or base == pwndbg.aglib.symbol.lookup_symbol_addr("_stext")


@pytest.mark.skipif(
    not pwndbg.aglib.kernel.has_debug_symbols(), reason="test requires debug symbols"
)
def test_gdblib_kernel_kbase_without_symbols() -> None:
    # check that kbase lands on _text or _stext even without symbols
    # (landing kbase always on _text on aarch64 is hard so we don't do it)
    text = pwndbg.aglib.symbol.lookup_symbol_addr("_text")
    stext = pwndbg.aglib.symbol.lookup_symbol_addr("_stext")
    # when we have symbols, we can snap it to _text correctly
    base = pwndbg.aglib.kernel.paging.kbase
    assert base == text

    symbol_file = pwndbg.aglib.proc.exe()
    assert symbol_file is not None
    gdb.execute("symbol-file", to_string=True)  # disables symbols
    pwndbg.lib.cache.clear_caches()
    # are symbols actually gone?
    assert pwndbg.aglib.symbol.lookup_symbol_addr("_text") is None
    # lands sanely
    assert pwndbg.aglib.kernel.paging.kbase in (text, stext)


@pytest.mark.skipif(
    not pwndbg.aglib.kernel.has_debug_symbols(), reason="test requires debug symbols"
)
def test_gdblib_kernel_kallsyms():
    ks = pwndbg.aglib.kernel.kallsyms.get()
    for sym_name, _, sym_addr in ks:
        if sym_name == "commit_creds":
            assert sym_addr == pwndbg.aglib.symbol.lookup_symbol_addr("commit_creds")
