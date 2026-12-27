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
        from testsnew.binaries import Binary

        MEMORY = Binary("memory", "input.c")
        SEARCH = Binary("search_memory", "input.c")
        REFERENCE = Binary("reference-binary", "input.c")
        UNRELATED = Binary("unrelated", "input.c")

        @pytest.mark.parametrize("binary", [MEMORY, SEARCH], ids=["a", "b"])
        async def test_parameter(ctrl, binary):
            await ctrl.launch(binary)

        async def test_direct_reference(ctrl):
            await ctrl.launch(REFERENCE)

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
        from testsnew.binaries import Binary

        BINARY = Binary("helper_binary", "input.c")
        UNRELATED = Binary("unrelated", "input.c")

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
    assert names(cases[0]) == {"helper_binary"}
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
        from testsnew.binaries import Binary

        MEMORY = Binary("memory", "input.c")
        PINNED = Binary("reference-binary", "input.c").on(
            "x86-linux-gnu", libc=Libc("pinned", "glibc")
        )
        UNRELATED = Binary("unrelated", "input.c").on("aarch64-linux-gnu")

        @pytest.mark.parametrize("libc", [Libc("first", "glibc"), Libc("second", "glibc")])
        async def test_variants(ctrl, libc):
            await ctrl.launch(MEMORY.on("aarch64-linux-gnu", libc=libc))
            await ctrl.launch(PINNED)
        """,
    )
    assert len(cases) == 2
    for case, libc_id in zip(cases, ("first", "second")):
        assert {spec.path for spec in case.builds} == {
            f"binaries/aarch64-linux-gnu/{libc_id}/memory",
            "binaries/x86-linux-gnu/pinned/reference-binary",
        }
