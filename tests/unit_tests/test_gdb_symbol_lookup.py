from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from pwndbg.lib.memory import Page

GDB_SYMBOL_PATH = Path(__file__).resolve().parents[2] / "pwndbg" / "dbg_mod" / "gdb" / "symbol.py"


def _load_gdb_symbol_module(monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
    fake_gdb: Any = types.ModuleType("gdb")
    fake_gdb.SYMBOL_VAR_DOMAIN = 1
    fake_gdb.SYMBOL_FUNCTION_DOMAIN = 2

    class _FakeGdbError(Exception):
        pass

    fake_gdb.error = _FakeGdbError
    fake_gdb.GdbError = _FakeGdbError
    fake_gdb.selected_inferior = MagicMock()
    fake_gdb.parse_and_eval = MagicMock()
    fake_gdb.execute = MagicMock(return_value="No symbol matches 0x0.\n")
    fake_gdb.lookup_global_symbol = MagicMock(return_value=None)
    fake_gdb.lookup_static_symbol = MagicMock(return_value=None)

    fake_gdblib: Any = types.ModuleType("pwndbg.gdblib")
    fake_gdblib.gdb_version = (15, 0)

    monkeypatch.setitem(sys.modules, "gdb", fake_gdb)
    monkeypatch.setitem(sys.modules, "pwndbg.gdblib", fake_gdblib)

    spec = importlib.util.spec_from_file_location("_test_gdb_symbol", GDB_SYMBOL_PATH)
    assert spec is not None and spec.loader is not None
    mod: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, fake_gdb


def _make_objfile(filename: str) -> MagicMock:
    obj = MagicMock()
    obj.filename = filename
    obj.lookup_global_symbol.return_value = None
    obj.lookup_static_symbol.return_value = None
    return obj


def _install_fake_aglib(
    monkeypatch: pytest.MonkeyPatch, page: Page | None, alive: bool = True
) -> None:
    import pwndbg

    fake_aglib: Any = types.ModuleType("pwndbg.aglib")
    fake_vmmap: Any = types.ModuleType("pwndbg.aglib.vmmap")
    fake_vmmap.find = MagicMock(return_value=page)
    fake_proc: Any = types.ModuleType("pwndbg.aglib.proc")
    fake_proc.alive = MagicMock(return_value=alive)
    fake_aglib.vmmap = fake_vmmap
    fake_aglib.proc = fake_proc

    monkeypatch.setattr(pwndbg, "aglib", fake_aglib, raising=False)
    monkeypatch.setitem(sys.modules, "pwndbg.aglib", fake_aglib)
    monkeypatch.setitem(sys.modules, "pwndbg.aglib.vmmap", fake_vmmap)
    monkeypatch.setitem(sys.modules, "pwndbg.aglib.proc", fake_proc)


def test_lookup_symbol_fallback_rejects_other_objfile(monkeypatch: pytest.MonkeyPatch) -> None:
    mod, fake_gdb = _load_gdb_symbol_module(monkeypatch)
    main_obj = _make_objfile("/tmp/main")
    libc_obj = _make_objfile("/usr/lib/libc.so.6")
    fake_gdb.selected_inferior.return_value.progspace.objfiles.return_value = [main_obj, libc_obj]
    fake_gdb.parse_and_eval.return_value = 0x7FFFF7E01000

    libc_page = Page(0x7FFFF7E00000, 0x2000, 4, 0, 8, "/usr/lib/libc.so.6")
    _install_fake_aglib(monkeypatch, page=libc_page, alive=True)

    assert mod.lookup_symbol("tcache", objfile_endswith="main") is None


def test_lookup_symbol_fallback_rejects_anonymous_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    mod, fake_gdb = _load_gdb_symbol_module(monkeypatch)
    main_obj = _make_objfile("/tmp/main")
    fake_gdb.selected_inferior.return_value.progspace.objfiles.return_value = [main_obj]
    fake_gdb.parse_and_eval.return_value = 0x7FFFF7CB3800

    tls_page = Page(0x7FFFF7CB3000, 0x3000, 6, 0, 8, "[anon_7ffff7cb3]")
    _install_fake_aglib(monkeypatch, page=tls_page, alive=True)

    assert mod.lookup_symbol("tcache", objfile_endswith="main") is None


def test_lookup_symbol_fallback_accepts_bss_in_anonymous_mapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, fake_gdb = _load_gdb_symbol_module(monkeypatch)
    libc_obj = _make_objfile("/usr/lib/libc.so.6")
    fake_gdb.selected_inferior.return_value.progspace.objfiles.return_value = [libc_obj]
    fake_gdb.parse_and_eval.return_value = 0x7FFFF7E1C040
    fake_gdb.execute.return_value = "main_arena in section .bss of /usr/lib/libc.so.6\n"

    bss_page = Page(0x7FFFF7E1C000, 0xD000, 6, 0, 8, "[anon_7ffff7e1c]")
    _install_fake_aglib(monkeypatch, page=bss_page, alive=True)

    assert mod.lookup_symbol("main_arena", objfile_endswith="libc.so.6") == 0x7FFFF7E1C040


def test_lookup_symbol_fallback_accepts_matching_objfile(monkeypatch: pytest.MonkeyPatch) -> None:
    mod, fake_gdb = _load_gdb_symbol_module(monkeypatch)
    libc_obj = _make_objfile("/usr/lib/libc.so.6")
    fake_gdb.selected_inferior.return_value.progspace.objfiles.return_value = [libc_obj]
    fake_gdb.parse_and_eval.return_value = 0x7FFFF7E01234

    libc_page = Page(0x7FFFF7E00000, 0x2000, 5, 0, 8, "/usr/lib/libc.so.6")
    _install_fake_aglib(monkeypatch, page=libc_page, alive=True)

    assert mod.lookup_symbol("malloc", objfile_endswith="libc.so.6") == 0x7FFFF7E01234


def test_lookup_symbol_fallback_matches_resolved_symlink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    real_lib = tmp_path / "libc-2.39.so"
    real_lib.write_bytes(b"")
    link_lib = tmp_path / "libc.so.6"
    try:
        link_lib.symlink_to(real_lib)
    except OSError:
        # Symlink creation may require privileges on Windows
        return

    mod, fake_gdb = _load_gdb_symbol_module(monkeypatch)
    libc_obj = _make_objfile(str(link_lib))
    fake_gdb.selected_inferior.return_value.progspace.objfiles.return_value = [libc_obj]
    fake_gdb.parse_and_eval.return_value = 0x7FFFF7E01234

    libc_page = Page(0x7FFFF7E00000, 0x2000, 5, 0, 8, str(link_lib))
    _install_fake_aglib(monkeypatch, page=libc_page, alive=True)

    assert mod.lookup_symbol("malloc", objfile_endswith=str(real_lib)) == 0x7FFFF7E01234


def test_lookup_symbol_fallback_without_objfile_filter_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, fake_gdb = _load_gdb_symbol_module(monkeypatch)
    fake_gdb.parse_and_eval.return_value = 0x7FFFF7E01234

    assert mod.lookup_symbol("malloc") == 0x7FFFF7E01234


def test_lookup_symbol_fallback_before_process_start_single_objfile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, fake_gdb = _load_gdb_symbol_module(monkeypatch)
    main_obj = _make_objfile("/tmp/main")
    fake_gdb.selected_inferior.return_value.progspace.objfiles.return_value = [main_obj]
    fake_gdb.parse_and_eval.return_value = 0x401000

    _install_fake_aglib(monkeypatch, page=None, alive=False)

    assert mod.lookup_symbol("main", objfile_endswith="main") == 0x401000
