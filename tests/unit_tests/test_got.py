from __future__ import annotations

from pathlib import Path

from testsnew.binaries import bins
from testsnew.binaries.builder import Builder
from testsnew.binaries.builder import BuildStatus
from testsnew.binaries.libcs import Libc
from testsnew.harness.model import current_cell


def test_get_got_entry(tmp_path: Path) -> None:
    import pwndbg.lib.got

    # This test reads ELF relocations without executing the program, so use a
    # fixed glibc target even when the host uses another architecture or libc.
    binary = bins.reference_binary.on("x86_64-linux-gnu", libc=Libc("zig-glibc", "glibc")).resolve(
        current_cell()
    )
    builder = Builder(tmp_path, jobs=1)
    spec = binary.spec()
    result = builder.build_one(spec)
    assert result.status == BuildStatus.BUILT, result.log
    entries = pwndbg.lib.got.get_got_entry(str(builder.output(spec)))

    # Check structure
    assert entries

    # Verify structure and types
    for items in entries.values():
        for item in items:
            assert isinstance(item["offset"], int)
            assert isinstance(item["value"], int)
            assert isinstance(item["name"], str)
            assert item["offset"] >= 0

    # Check for specific expected symbols
    all_names = [str(item["name"]) for items in entries.values() for item in items]

    assert any("puts" in name for name in all_names), "Expected 'puts' symbol"
    assert any("libc_start_main" in name for name in all_names), (
        "Expected '__libc_start_main' symbol"
    )

    # Verify symbol versions are included
    versioned_symbols = [name for name in all_names if "@GLIBC" in name]
    assert len(versioned_symbols) > 0, "Expected at least one symbol with GLIBC version"
