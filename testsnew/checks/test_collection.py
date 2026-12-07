"""Dependency collection checks; run with plain pytest, without a debugger."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from testsnew.harness.collect import Case
from testsnew.harness.collect import collect
from testsnew.harness.model import CELL_ENV
from testsnew.harness.model import Cell
from testsnew.harness.model import Target
from testsnew.harness.profiles import load_profiles


@pytest.fixture
def cell(monkeypatch: pytest.MonkeyPatch) -> Cell:
    # Use a bundled libc so collection is independent of the host's OS/libc.
    cell = Cell("gdb", Target.parse("x86_64-linux-musl"), load_profiles()["process/direct"])
    monkeypatch.setenv(CELL_ENV, cell.to_json())
    return cell


def collect_source(tmp_path: Path, cell: Cell, name: str, source: str) -> list[Case]:
    path = tmp_path / f"test_{name}.py"
    path.write_text(textwrap.dedent(source))
    return collect(cell, path)


def names(case: Case) -> set[str]:
    return {Path(spec.path).name for spec in case.builds}


def test_only_selected_case_parameters_and_references_are_built(tmp_path: Path, cell: Cell) -> None:
    cases = collect_source(
        tmp_path,
        cell,
        "case_dependencies",
        """
        import pytest
        from testsnew.binaries import bins

        UNRELATED = bins.telescope_binary

        @pytest.mark.parametrize("binary", [bins.memory, bins.search_memory], ids=["a", "b"])
        async def test_parameter(ctrl, binary):
            await ctrl.launch(binary)

        async def test_direct_reference(ctrl):
            await ctrl.launch(bins.reference_binary)

        @pytest.mark.skip(reason="fixture unavailable")
        async def test_skipped(ctrl):
            await ctrl.launch(UNRELATED)
        """,
    )
    assert [names(case) for case in cases] == [
        {"memory"},
        {"search_memory"},
        {"reference-binary"},
        set(),
    ]
    assert cases[-1].skip_reason == "fixture unavailable"
    assert all(case.skip_reason is None for case in cases[:-1])


def test_helpers_are_followed_without_running_them(tmp_path: Path, cell: Cell) -> None:
    cases = collect_source(
        tmp_path,
        cell,
        "helper_dependencies",
        """
        from testsnew.binaries import bins

        BINARY = bins.telescope_binary
        UNRELATED = bins.search_memory

        async def leaf(ctrl, binary):
            raise AssertionError("the collector must not execute helpers")
            await ctrl.launch(binary)
            await root(ctrl)

        async def root(ctrl):
            await leaf(ctrl, BINARY)

        # Temporary modules have no package. Give these fixture helpers the
        # repository identity that enables recursive test-helper discovery.
        leaf.__module__ = root.__module__ = "testsnew.tests.collection_fixture"

        async def test_helper(ctrl):
            await root(ctrl)
        """,
    )
    assert len(cases) == 1
    assert names(cases[0]) == {"telescope_binary"}
    assert len(cases[0].builds) == 1


def test_literal_target_and_pinned_libc_do_not_build_default_variants(
    tmp_path: Path, cell: Cell
) -> None:
    cases = collect_source(
        tmp_path,
        cell,
        "pinned_dependencies",
        """
        import pytest
        from testsnew.binaries import Libc
        from testsnew.binaries import bins

        PINNED = bins.reference_binary.on(
            "x86-linux-gnu", libc=Libc("pinned", "glibc")
        )
        UNRELATED = bins.telescope_binary.on("aarch64-linux-gnu")

        @pytest.mark.parametrize("libc", [Libc("first", "glibc"), Libc("second", "glibc")])
        async def test_variants(ctrl, libc):
            await ctrl.launch(bins.memory.on("aarch64-linux-gnu", libc=libc))
            await ctrl.launch(PINNED)
        """,
    )
    assert len(cases) == 2
    for case, libc_id in zip(cases, ("first", "second")):
        assert {spec.path for spec in case.builds} == {
            f"binaries/aarch64-linux-gnu/{libc_id}/memory",
            "binaries/x86-linux-gnu/pinned/reference-binary",
        }


def test_command_smoke_parameters_follow_each_collected_cell(
    cell: Cell, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    # Import the real test module before its debugger-suite conftest is loaded.
    request.config.addinivalue_line("markers", "requires(*capabilities, arch=None, os=None)")
    from testsnew.harness.model import current_cell
    from testsnew.tests import test_commands as commands_tests

    probed_for: list[str] = []

    def command_names() -> list[str]:
        probed_for.append(current_cell().debugger)
        return ["telescope", "pc", "context"]

    monkeypatch.setattr(commands_tests, "gdb_command_names", command_names)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.delenv("RUN_FLAKY", raising=False)
    assert commands_tests.__file__ is not None
    path = Path(commands_tests.__file__)
    lldb_cell = Cell("lldb", cell.target, cell.profile)

    def smoke_cases(selected_cell: Cell) -> list[Case]:
        return [case for case in collect(selected_cell, path) if "::test_commands[" in case.nodeid]

    lldb_cases = smoke_cases(lldb_cell)
    assert len(lldb_cases) == 1
    assert lldb_cases[0].nodeid.endswith("::test_commands[*]")
    assert lldb_cases[0].skip_reason is not None
    assert probed_for == []

    gdb_cases = smoke_cases(cell)
    assert [case.nodeid.rsplit("::", 1)[1] for case in gdb_cases] == [
        "test_commands[context]",
        "test_commands[telescope]",
    ]
    assert all(case.skip_reason is None for case in gdb_cases)
    assert probed_for == ["gdb"]
    assert smoke_cases(lldb_cell) == lldb_cases
    assert probed_for == ["gdb"]

    monkeypatch.delenv("GITHUB_ACTIONS")
    skipped_cases = smoke_cases(cell)
    assert len(skipped_cases) == 1
    assert skipped_cases[0].nodeid.endswith("::test_commands[*]")
    assert skipped_cases[0].skip_reason == "flaky test"
    assert probed_for == ["gdb"]
