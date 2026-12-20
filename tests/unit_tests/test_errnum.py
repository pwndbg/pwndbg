from __future__ import annotations

import errno

import pytest

from pwndbg.lib.errnum import MAX_ERRNO
from pwndbg.lib.errnum import enrich_error
from pwndbg.lib.errnum import handle_syscall_ret

# Not every number up to MAX_ERRNO has a name in the errno module. On Linux these are
# 41 and 58. A target (or a seccomp filter) can return any of them, and the mmap and
# mprotect commands pass whatever comes back straight to handle_syscall_ret().
UNNAMED_ERRNOS = [n for n in range(1, MAX_ERRNO + 1) if n not in errno.errorcode]


def test_named_errno() -> None:
    assert enrich_error(errno.EPERM) == ("EPERM", "Operation not permitted")


@pytest.mark.parametrize("number", UNNAMED_ERRNOS or [9999])
def test_unnamed_errno_keeps_the_number(number: int) -> None:
    name, description = enrich_error(number)
    assert str(number) in name
    assert description


def test_handle_syscall_ret_with_unnamed_errno(capsys: pytest.CaptureFixture[str]) -> None:
    number = (UNNAMED_ERRNOS or [9999])[0]
    handle_syscall_ret("SYS_mmap", 2**64 - number, 64)
    out = capsys.readouterr().out
    assert "mmap syscall failed" in out
    assert str(number) in out
