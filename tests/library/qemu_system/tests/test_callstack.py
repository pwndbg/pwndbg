from __future__ import annotations

from testsnew.tests.kernel_diagnostics import check_callstack_readable


def test_callstack_readable() -> None:
    check_callstack_readable()
