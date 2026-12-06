"""Assertions shared by the matrix and legacy GDB kernel tests."""

from __future__ import annotations

import re

import pytest


def check_kcmdline(output: str, messages: list[str]) -> None:
    import pwndbg.aglib.kernel

    if pwndbg.aglib.kernel.has_debug_info():
        assert "root=/dev/vda" in output.split()
    else:
        check_missing_debug_info("kcmdline", messages)


def check_kconfig(output: str) -> None:
    assert " = y" in output


def check_kchecksec(output: str) -> None:
    assert "CONFIG_" in output


def check_kmod(output: str) -> None:
    import pwndbg.aglib.kernel

    if pwndbg.aglib.kernel.has_debug_symbols("find_module_all"):
        assert (
            "Kernel modules address found at" in output
            or "The modules symbol was not found." in output
        )


def check_x86_context_labels(output: str) -> None:
    import pwndbg.color

    labels = set(re.findall(r"\b[A-Za-z][A-Za-z0-9_]*\b", pwndbg.color.strip(output)))
    missing_registers = {"CR0", "CR3", "CR4", "FS_BASE", "GS_BASE", "EFER", "SS", "CS"} - labels
    missing_flags = {"SMEP", "SMAP", "WP"} - {label.upper() for label in labels}
    assert not missing_registers, sorted(missing_registers)
    assert not missing_flags, sorted(missing_flags)


def check_missing_debug_info(command: str, messages: list[str]) -> None:
    assert (
        f"{command}: This command may only be run when debugging a Linux kernel with debug info."
        in messages
    )


def check_kdmesg(log: str, timed_log: str | None, messages: list[str]) -> None:
    if timed_log is None:
        check_missing_debug_info("kdmesg", messages)
        return
    assert "Linux version" in log
    timestamp = (
        r"(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
        r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}"
    )
    assert any(re.search(timestamp, line) for line in timed_log.splitlines()) or (
        "`struct tk_data` is not defined in the current debug symbols." in timed_log
    )


def check_krelease() -> tuple[int, ...]:
    import pwndbg.aglib.kernel

    if not pwndbg.aglib.kernel.has_debug_symbols():
        pytest.skip("test requires debug symbols")
    release = pwndbg.aglib.kernel.krelease()
    assert release is not None and len(release) >= 2
    banner = pwndbg.aglib.kernel.kversion()
    assert banner is not None and "Linux version " + ".".join(map(str, release)) in banner
    return release


def check_nproc() -> None:
    import pwndbg.aglib.kernel

    if not pwndbg.aglib.kernel.has_debug_symbols():
        pytest.skip("test requires debug symbols")
    assert pwndbg.aglib.kernel.nproc() >= 1


def check_callstack_readable() -> None:
    import pwndbg.aglib.memory
    import pwndbg.aglib.stack

    frames = pwndbg.aglib.stack.callstack()
    assert frames
    assert all(pwndbg.aglib.memory.is_readable_address(frame) for frame in frames)


def check_slab_list(output: str, messages: list[str]) -> None:
    import pwndbg.aglib.kernel

    if pwndbg.aglib.kernel.has_debug_symbols():
        assert "kmalloc" in output
    else:
        check_missing_kernel_symbols("slab", messages)


def check_missing_kernel_symbols(command: str, messages: list[str]) -> None:
    expected = (
        f"{command}: This command may only be run when debugging a Linux kernel with symbols."
    )
    assert any(message.partition("\n")[0] == expected for message in messages)


def check_slab_cache_not_found(output: str, name: str) -> None:
    assert f"Cache {name} not found" in output
