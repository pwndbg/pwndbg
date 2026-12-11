"""Scoped symbol hiding for testing the heap's fallback discovery paths."""

from __future__ import annotations

from types import TracebackType
from typing import Any
from unittest.mock import patch


class mock_for_heuristic:
    def __init__(self, mock_symbols: list[str] | None = None, mock_all: bool = False) -> None:
        assert not (mock_all and mock_symbols is not None)
        self.symbols = frozenset(mock_symbols or ())
        self.all = mock_all
        self.patcher: Any = None

    def __enter__(self) -> None:
        import pwndbg

        process_type = type(pwndbg.dbg.selected_inferior())
        original = process_type.lookup_symbol

        def lookup(process: Any, symbol: str, *args: Any, **kwargs: Any) -> Any:
            if self.all or symbol in self.symbols:
                return None
            return original(process, symbol, *args, **kwargs)

        self.patcher = patch.object(process_type, "lookup_symbol", lookup)
        self.patcher.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.patcher.stop()
