from __future__ import annotations

from ....buildsystem import bins
from ....host import Controller
from . import break_at_sym


async def test_command_errno(ctrl: Controller) -> None:
    """
    Tests the errno command display
    """
    # heap_vis links against pthreads so TLS is available on all distros.
    await ctrl.launch(bins.heap_vis)

    break_at_sym("main")
    await ctrl.cont()

    result = await ctrl.execute_and_capture("errno")
    assert result == "Errno 0: OK\n"

    await ctrl.execute("p *((int*(*)(void))__errno_location)()=11")
    result = await ctrl.execute_and_capture("errno")
    assert result == "Errno 11: EAGAIN\n"

    await ctrl.execute("p *((int*(*)(void))__errno_location)()=111")
    result = await ctrl.execute_and_capture("errno")
    assert result == "Errno 111: ECONNREFUSED\n"

    result = await ctrl.execute_and_capture("errno 8")
    assert result == "Errno 8: ENOEXEC\n"

    result = await ctrl.execute_and_capture("errno 123")
    assert result == "Errno 123: ENOMEDIUM\n"

    result = await ctrl.execute_and_capture("errno 250")
    assert result == "Errno 250: Unknown error code\n"
