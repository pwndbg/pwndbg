from __future__ import annotations

from pathlib import Path

import pytest

from ....buildsystem import bins
from ....host import Controller


async def test_comm_reload(
    ctrl: Controller, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pwndbg.commands import comments

    await ctrl.launch(bins.reference_binary)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(comments, "file_lists", {})
    comment = "TODO: check result: expected zero"
    await ctrl.execute(f'comm "{comment}"')

    comments.file_lists.clear()
    comments.init()

    assert comment in await ctrl.execute_and_capture("nearpc 1")


async def test_comm_reload_keeps_comments_on_their_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pwndbg.commands import comments

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(comments, "file_lists", {})
    (tmp_path / ".gdb_comments").write_text(
        "file:/tmp/app=0x10:original note\nfile:/tmp/app=0x10:debug=0x20:other executable's note\n"
    )

    comments.init()

    assert comments.file_lists["/tmp/app"]["0x10"] == "original note"
