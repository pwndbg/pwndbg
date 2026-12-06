"""Memory and symbol regressions from the QEMU-system test suite."""

from __future__ import annotations

import re

import pytest

from testsnew.debugger import Controller
from testsnew.debugger.kernel import KernelGuest
from testsnew.tests.kernel_helpers import expect_lldb_symbol_file_bug
from testsnew.tests.kernel_helpers import parse_buddy_entries

pytestmark = pytest.mark.kernels(variants=True)


def check_memory_alias(address: int, direct_map_address: int) -> None:
    import pwndbg.aglib.memory

    expected = pwndbg.aglib.memory.read(address, 0x100)
    actual = pwndbg.aglib.memory.read(direct_map_address, 0x100)
    assert len(expected) == len(actual) == 0x100
    assert expected == actual


async def check_page(ctrl: Controller, page_type: str, address: int) -> None:
    import pwndbg.aglib.kernel
    import pwndbg.color

    output = pwndbg.color.strip(await ctrl.execute_and_capture(f"v2p {address}"))
    assert page_type in output
    lines = output.splitlines()
    page = int(lines[2].split()[2], 16)
    physical_address = int(lines[1].split()[-1], 16)
    paging = pwndbg.aglib.kernel.paging
    direct_map_address = paging.phys_to_virt(physical_address)
    check_memory_alias(address, direct_map_address)
    physical_address = paging.virt_to_phys(direct_map_address)
    output = pwndbg.color.strip(await ctrl.execute_and_capture(f"p2v {physical_address}"))
    assert direct_map_address == int(output.splitlines()[0].split()[-1], 16)
    output = pwndbg.color.strip(await ctrl.execute_and_capture(f"pageinfo {page}"))
    assert direct_map_address == int(output.splitlines()[0].split()[-1], 16)


async def test_kernel_vmmap(
    ctrl: Controller, kernel_guest: KernelGuest, request: pytest.FixtureRequest
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    expect_lldb_symbol_file_bug(ctrl, request)
    output = await ctrl.execute_and_capture("vmmap")
    for label in ("vmalloc", "fixmap", "physmap", "vmemmap", "kernel [.text]", "kernel [.bss]"):
        assert label in output


async def test_pagewalk(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib
    import pwndbg.aglib.kernel
    import pwndbg.aglib.memory
    import pwndbg.aglib.vmmap
    import pwndbg.color

    address = pwndbg.aglib.kernel.paging.kbase
    if address is None:
        address = pwndbg.aglib.vmmap.get()[0].start
    output = pwndbg.color.strip(await ctrl.execute_and_capture(f"pagewalk {address:#x}"))
    assert any(label in output for label in ("PMD", "L1", "L3"))
    result = output.splitlines()[-1]
    match = re.search(r"pagewalk result: (0x[0-9a-fA-F]+)", result)
    assert match is not None, result
    check_memory_alias(address, int(match.group(1), 16))

    root = "$cr3"
    if pwndbg.aglib.arch.name == "aarch64":
        register = "TTBR1_EL1" if pwndbg.aglib.memory.is_kernel(address) else "TTBR0_EL1"
        value = pwndbg.aglib.regs.read_reg(register)
        assert value is not None, register
        root = str(value)
    output = pwndbg.color.strip(
        await ctrl.execute_and_capture(f"pagewalk {address:#x} --pgd {root}")
    )
    assert result == output.splitlines()[-1]
    output = pwndbg.color.strip(await ctrl.execute_and_capture("pagewalk 0"))
    assert output.splitlines()[-1] == "address is not mapped"


async def test_paging(
    ctrl: Controller, kernel_guest: KernelGuest, request: pytest.FixtureRequest
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib
    import pwndbg.aglib.kernel

    if not pwndbg.aglib.kernel.has_debug_symbols():
        pytest.skip("test requires debug symbols")
    expect_lldb_symbol_file_bug(ctrl, request)
    paging = pwndbg.aglib.kernel.paging
    kernel_base = paging.kbase
    assert kernel_base is not None
    await check_page(ctrl, "initialized", kernel_base)
    vmemmap = paging.vmemmap
    if pwndbg.aglib.arch.name == "aarch64":
        vmemmap += paging.ram_phys_start >> (paging.page_shift - paging.STRUCT_PAGE_SHIFT)
    await check_page(ctrl, "initialized", vmemmap)

    output = await ctrl.execute_and_capture("buddydump")
    entries = parse_buddy_entries(output)
    if "free_area" in output:
        assert entries, "could not parse buddy allocator entries"
        await check_page(ctrl, "buddy", entries[-1][0])

    release = pwndbg.aglib.kernel.krelease()
    assert release is not None
    if release >= (6, 10):
        output = await ctrl.execute_and_capture("slab info -v -p kmalloc-32")
        entries = parse_buddy_entries(output)
        if entries:
            await check_page(ctrl, "slab", entries[-1][0])
        await ctrl.execute(f"pagewalk {kernel_base}")


async def test_archops_address_translation(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg
    import pwndbg.aglib.kernel

    if not pwndbg.aglib.kernel.has_debug_symbols():
        pytest.skip("test requires debug symbols")
    inferior = pwndbg.dbg.selected_inferior()
    first_pfn = int(inferior.evaluate_expression("(long)min_low_pfn"))
    last_pfn = int(inferior.evaluate_expression("(long)max_low_pfn")) - 1
    paging = pwndbg.aglib.kernel.paging
    for pfn in (first_pfn, last_pfn):
        assert paging.virt_to_pfn(paging.pfn_to_virt(pfn)) == pfn
        assert paging.phys_to_pfn(paging.pfn_to_phys(pfn)) == pfn
        assert paging.page_to_pfn(paging.pfn_to_page(pfn)) == pfn
        virtual = paging.pfn_to_virt(pfn)
        assert paging.phys_to_virt(paging.virt_to_phys(virtual)) == virtual
        assert paging.page_to_virt(paging.virt_to_page(virtual)) == virtual
        physical = paging.pfn_to_phys(pfn)
        assert paging.page_to_phys(paging.phys_to_page(physical)) == physical


async def test_kbase(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib.kernel
    import pwndbg.aglib.symbol

    if not pwndbg.aglib.kernel.has_debug_symbols():
        pytest.skip("test requires debug symbols")
    base = pwndbg.aglib.kernel.paging.kbase
    assert base is not None
    assert base in (
        pwndbg.aglib.symbol.lookup_symbol_addr("_text"),
        pwndbg.aglib.symbol.lookup_symbol_addr("_stext"),
    )


async def test_kallsyms(ctrl: Controller, kernel_guest: KernelGuest) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib.kernel
    import pwndbg.aglib.kernel.kallsyms
    import pwndbg.aglib.symbol

    if not pwndbg.aglib.kernel.has_debug_symbols():
        pytest.skip("test requires debug symbols")
    symbols = pwndbg.aglib.kernel.kallsyms.get()
    addresses = [address for name, _, address in symbols if name == "commit_creds"]
    assert addresses, "commit_creds missing from kallsyms"
    expected = pwndbg.aglib.symbol.lookup_symbol_addr("commit_creds")
    assert expected is not None
    assert all(address == expected for address in addresses)
