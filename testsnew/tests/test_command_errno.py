from __future__ import annotations

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import break_at_sym
from testsnew.debugger import get_expr

# We use the heap_vis binary as it enforces pthreads and so will have TLS on all distros
REFERENCE_BINARY = bins.heap_vis


@pytest.mark.requires("libc", os="linux")
async def test_command_errno(ctrl: Controller) -> None:
    """
    Tests the errno command display
    """
    await ctrl.launch(REFERENCE_BINARY)

    break_at_sym("main")
    await ctrl.cont()

    result = await ctrl.execute_and_capture("errno")
    assert result == "Errno 0: OK\n"

    get_expr("*((int*(*)(void))__errno_location)()=11")
    result = await ctrl.execute_and_capture("errno")
    assert result == "Errno 11: EAGAIN\n"

    get_expr("*((int*(*)(void))__errno_location)()=111")
    result = await ctrl.execute_and_capture("errno")
    assert result == "Errno 111: ECONNREFUSED\n"

    result = await ctrl.execute_and_capture("errno 8")
    assert result == "Errno 8: ENOEXEC\n"

    result = await ctrl.execute_and_capture("errno 123")
    assert result == "Errno 123: ENOMEDIUM\n"

    result = await ctrl.execute_and_capture("errno 250")
    assert result == "Errno 250: Unknown error code\n"
