from __future__ import annotations

import collections
from collections.abc import Callable
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import pwndbg
from tests.unit_tests.mocks.dbg_mod import MockDebugger


def _create_mock_dbg() -> MockDebugger:
    mock_dbg = MockDebugger()
    mock_dbg.is_gdblib_available = lambda: False
    mock_dbg.history = MagicMock()
    mock_dbg.event_handler = lambda *args, **kwargs: lambda fn: fn
    return mock_dbg


_prev_dbg = pwndbg.dbg
if pwndbg.dbg is None:
    pwndbg.dbg = _create_mock_dbg()

try:
    from pwndbg.aglib.disasm import disassembly
    from pwndbg.aglib.disasm.instruction import CacheSource
    from pwndbg.aglib.disasm.instruction import SplitType
finally:
    pwndbg.dbg = _prev_dbg


def _make_fake_insn(addr: int, next_addr: int, *, enhanced: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        address=addr,
        next=next_addr,
        target=next_addr,
        size=1,
        jump_like=False,
        has_jump_target=False,
        causes_branch_delay=False,
        split=SplitType.NO_SPLIT,
        enhanced=enhanced,
    )


def _setup_near_env(monkeypatch: pytest.MonkeyPatch, pc_addr: int) -> None:
    if pwndbg.dbg is None:
        monkeypatch.setattr(pwndbg, "dbg", _create_mock_dbg())
    monkeypatch.setattr(pwndbg.aglib, "regs", SimpleNamespace(pc=pc_addr))
    monkeypatch.setattr(pwndbg.aglib, "arch", SimpleNamespace(name="x86-64"))
    monkeypatch.setattr(
        pwndbg.aglib,
        "symbol",
        SimpleNamespace(resolve_function_boundaries=lambda _addr: None),
    )
    monkeypatch.setattr(
        disassembly,
        "delay_slot_cache",
        collections.defaultdict(lambda: None),
    )
    monkeypatch.setattr(
        disassembly,
        "get_disassembly_assistant_for_current_arch",
        lambda: SimpleNamespace(supports_manual_emulation=False),
    )


def _make_prev_getter(
    remaining_past: list[SimpleNamespace],
) -> Callable[..., tuple[SimpleNamespace, CacheSource] | None]:
    def fake_get_previous(
        *args: object, **kwargs: object
    ) -> tuple[SimpleNamespace, CacheSource] | None:
        if remaining_past:
            return remaining_past.pop(), CacheSource.LINKED_LIST_DYNAMIC
        return None

    return fake_get_previous


@pytest.mark.parametrize("past_count", [0, 1, 2, 3, 5])
def test_near_looping_instruction_preserves_pc_and_next(
    monkeypatch: pytest.MonkeyPatch, past_count: int
) -> None:
    loop_addr = 0x4000AF
    total_count = 11
    _setup_near_env(monkeypatch, loop_addr)

    remaining_past = [_make_fake_insn(loop_addr, loop_addr) for _ in range(past_count)]

    created_forward: list[SimpleNamespace] = []

    def fake_one(address: int, *args: object, **kwargs: object) -> SimpleNamespace:
        insn = _make_fake_insn(address, loop_addr)
        created_forward.append(insn)
        return insn

    monkeypatch.setattr(disassembly, "get_previous_instruction", _make_prev_getter(remaining_past))
    monkeypatch.setattr(disassembly, "one", fake_one)

    insns, index_of_pc, _ = disassembly.near(
        loop_addr,
        forward_count=total_count,
        backward_count=past_count,
        total_count=total_count,
        emulate=False,
        show_prev_insns=True,
    )

    assert index_of_pc == past_count
    assert len(insns) == past_count + 2
    assert insns[index_of_pc] is created_forward[0]
    assert insns[index_of_pc + 1] is created_forward[1]


def test_near_looping_instruction_with_mixed_history_and_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop_addr = 0x4000AF
    exit_addr = 0x4000B0
    _setup_near_env(monkeypatch, loop_addr)

    # Case 1: distinct preceding addresses followed by repeating loop instructions
    remaining_past = [
        _make_fake_insn(0x4000A0, 0x4000A4),
        _make_fake_insn(0x4000A4, loop_addr),
    ]
    created_forward: list[SimpleNamespace] = []

    def fake_one_loop(address: int, *args: object, **kwargs: object) -> SimpleNamespace:
        insn = _make_fake_insn(address, loop_addr)
        created_forward.append(insn)
        return insn

    monkeypatch.setattr(disassembly, "get_previous_instruction", _make_prev_getter(remaining_past))
    monkeypatch.setattr(disassembly, "one", fake_one_loop)

    insns, index_of_pc, _ = disassembly.near(
        loop_addr,
        forward_count=10,
        backward_count=5,
        total_count=11,
        emulate=False,
        show_prev_insns=True,
    )

    assert index_of_pc == 2
    assert [insn.address for insn in insns] == [0x4000A0, 0x4000A4, loop_addr, loop_addr]
    assert insns[index_of_pc] is created_forward[0]

    # Case 2: repeating past + current, exiting to a different instruction stops trimming
    case2_past = [
        _make_fake_insn(loop_addr, loop_addr),
        _make_fake_insn(loop_addr, loop_addr),
    ]
    targets = iter([exit_addr, exit_addr + 1])

    def fake_one_exit(address: int, *args: object, **kwargs: object) -> SimpleNamespace:
        nxt = next(targets, address + 1)
        return _make_fake_insn(address, nxt)

    monkeypatch.setattr(disassembly, "get_previous_instruction", _make_prev_getter(case2_past))
    monkeypatch.setattr(disassembly, "one", fake_one_exit)

    insns, index_of_pc, _ = disassembly.near(
        loop_addr,
        forward_count=3,
        backward_count=5,
        total_count=5,
        emulate=False,
        show_prev_insns=True,
    )

    assert index_of_pc == 2
    assert [insn.address for insn in insns] == [
        loop_addr,
        loop_addr,
        loop_addr,
        exit_addr,
        exit_addr + 1,
    ]
