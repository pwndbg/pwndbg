from __future__ import annotations

import re
import shlex

import pytest

from testsnew.debugger import Controller
from testsnew.debugger.kernel import KernelGuest
from testsnew.tests import kernel_diagnostics as diagnostics
from testsnew.tests.kernel_helpers import expect_lldb_symbol_file_bug
from testsnew.tests.kernel_helpers import parse_buddy_entries

pytestmark = pytest.mark.kernels(variants=True)


async def test_slab_info(
    ctrl: Controller,
    kernel_guest: KernelGuest,
    caplog: pytest.LogCaptureFixture,
    request: pytest.FixtureRequest,
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib.kernel
    import pwndbg.aglib.kernel.slab
    import pwndbg.color

    expect_lldb_symbol_file_bug(ctrl, request)
    if not pwndbg.aglib.kernel.has_debug_symbols():
        await ctrl.execute("slab info kmalloc-512")
        diagnostics.check_missing_kernel_symbols("slab", caplog.messages)
        return

    # Initialize the types through the command, including debugger error reporting.
    await ctrl.execute("slab list")
    cache_names = [cache.name for cache in pwndbg.aglib.kernel.slab.caches()]
    assert cache_names
    for name in cache_names:
        output = pwndbg.color.strip(
            await ctrl.execute_and_capture(f"slab info {shlex.quote(name)}")
        )
        assert name in output
        assert "Freelist" in output
        for cpu in range(pwndbg.aglib.kernel.nproc()):
            assert f"[CPU {cpu}]" in output

    name = "nonexistent-pwndbg-test-cache"
    output = await ctrl.execute_and_capture(f"slab info -v {name}")
    diagnostics.check_slab_cache_not_found(output, name)


async def test_slab_contains(
    ctrl: Controller,
    kernel_guest: KernelGuest,
    caplog: pytest.LogCaptureFixture,
    request: pytest.FixtureRequest,
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib.kernel
    import pwndbg.aglib.kernel.slab
    import pwndbg.color

    expect_lldb_symbol_file_bug(ctrl, request)
    if not pwndbg.aglib.kernel.has_debug_symbols():
        await ctrl.execute("slab contains 0")
        diagnostics.check_missing_kernel_symbols("slab", caplog.messages)
        return

    await ctrl.execute("slab list")
    for cache in pwndbg.aglib.kernel.slab.caches():
        output = pwndbg.color.strip(
            await ctrl.execute_and_capture(f"slab info -v {shlex.quote(cache.name)}")
        )
        match = re.search(r"- \[0x[0-9a-fA-F-]+\] (0x[0-9a-fA-F]+)", output)
        if match is not None:
            address = int(match[1], 16)
            cache_name = cache.name
            break
    else:
        pytest.fail("Could not find any slab objects")

    output = pwndbg.color.strip(await ctrl.execute_and_capture(f"slab contains {address:#x}"))
    assert f"{address:#x} @ {cache_name}" in output
    assert "cpu" in output or "node" in output
    unaligned = pwndbg.color.strip(
        await ctrl.execute_and_capture(f"slab contains {address + 1:#x}")
    )
    assert output == unaligned, "unaligned object address test failed"


async def test_buddydump(
    ctrl: Controller,
    kernel_guest: KernelGuest,
    caplog: pytest.LogCaptureFixture,
    request: pytest.FixtureRequest,
) -> None:
    await ctrl.connect_kernel(kernel_guest)
    import pwndbg.aglib.kernel
    import pwndbg.color

    if not pwndbg.aglib.kernel.has_debug_symbols():
        pytest.skip("test requires debug symbols")
    expect_lldb_symbol_file_bug(ctrl, request)
    caplog.clear()
    output = pwndbg.color.strip(await ctrl.execute_and_capture("buddydump"))
    empty_message = "No free pages with specified filters found."
    for message in ("WARNING: Symbol 'node_data' not found", empty_message):
        if message in caplog.messages:
            assert caplog.messages == [message]
            # Type recovery may print compiler messages, but an empty report
            # must contain neither allocator sections nor freelist entries.
            assert not re.search(
                r"\[node #\d+\] zone\b|\b(?:per_cpu_pageset|free_area|order \d+)\b",
                output,
            )
            assert not parse_buddy_entries(output)
            return
    assert "order" in output and "zone" in output
    assert "per_cpu_pageset" in output or "free_area" in output

    entries = parse_buddy_entries(output)
    assert entries, "buddydump reported populated lists without any readable entries"
    for address, page in entries:
        # A fixed offset exercises unaligned lookup reproducibly on every page size.
        found = await ctrl.execute_and_capture(f"bud -f {address + 1:#x}")
        assert parse_buddy_entries(found) == [(address, page)]
        assert page == pwndbg.aglib.kernel.paging.virt_to_page(address)

    caplog.clear()
    output = pwndbg.color.strip(await ctrl.execute_and_capture("buddydump -n -1"))
    assert caplog.messages == [empty_message]
    # GDB may also capture the logger's stderr; no allocator output is allowed.
    assert output.strip() in ("", empty_message)

    output = pwndbg.color.strip(await ctrl.execute_and_capture("bud -z DMA")).lower()
    for zone in ("DMA32", "Normal", "HighMem", "Movable", "Device"):
        assert f"zone {zone.lower()}" not in output

    output = pwndbg.color.strip(await ctrl.execute_and_capture("bud -m Unmovable")).lower()
    for migration_type in ("Movable", "Reclaimable", "HighAtomic", "CMA", "Isolate"):
        assert f"- {migration_type.lower()}" not in output

    output = pwndbg.color.strip(await ctrl.execute_and_capture("bud -o 1"))
    assert set(re.findall(r"\border (\d+)\b", output)) <= {"1"}

    output = pwndbg.color.strip(await ctrl.execute_and_capture("bud -c 0"))
    assert set(re.findall(r"\bcpu #(\d+)\b", output)) <= {"0"}

    output = pwndbg.color.strip(await ctrl.execute_and_capture("bud -n 0"))
    assert set(re.findall(r"\bnode #(\d+)\b", output)) <= {"0"}

    output = pwndbg.color.strip(await ctrl.execute_and_capture("bud -p"))
    assert "free_area" not in output
