"""
The debug servers and emulators a test connects to.

They are started by the debugger that runs the test, so they are in its
process group, which the test runner kills when the test ends or times out.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
import re
import select
import socket
import subprocess
import time
from pathlib import Path

from ..harness import probes
from ..harness.model import Target

_QEMU_ARCH = {
    "x86": "i386",
    "powerpc": "ppc",
    "powerpc64": "ppc64",
    "powerpc64le": "ppc64le",
}


@dataclasses.dataclass
class Server:
    process: subprocess.Popen[bytes]
    port: int
    ready: bool
    "Whether the server is known to be listening; if not, the client retries the connection."


def reserve_port() -> int:
    """
    A free TCP port. It can be taken by someone else before the server binds
    it, but the servers that can't report their port need one up front.
    """
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def _tool(name: str) -> str:
    path = probes.tools().get(name)
    if path is None:
        raise RuntimeError(f"{name} not found")
    return path


def _wait_for_line(
    process: subprocess.Popen[bytes], pattern: str, timeout: float = 15
) -> re.Match[str]:
    assert process.stderr is not None
    output = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        readable, _, _ = select.select([process.stderr], [], [], 0.1)
        if readable:
            chunk = os.read(process.stderr.fileno(), 4096)
            if not chunk:
                break
            output += chunk
            match = re.search(pattern, output.decode(errors="replace"))
            if match:
                return match
        elif process.poll() is not None:
            break
    raise RuntimeError(f"the server didn't start: {output.decode(errors='replace')}")


def start_gdbserver(binary: Path, args: list[str], env: dict[str, str]) -> Server:
    process = subprocess.Popen(
        [_tool("gdbserver"), "--once", "127.0.0.1:0", str(binary), *args],
        env={**os.environ, **env},
        stdin=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    match = _wait_for_line(process, r"Listening on port (\d+)")
    return Server(process, int(match[1]), ready=True)


def start_lldb_server(binary: Path, args: list[str], env: dict[str, str]) -> Server:
    read_fd, write_fd = os.pipe()
    with contextlib.ExitStack() as stack:
        stack.callback(os.close, read_fd)
        process = subprocess.Popen(
            [
                _tool("lldb-server"),
                "gdbserver",
                "127.0.0.1:0",
                "--pipe",
                str(write_fd),
                "--",
                str(binary),
                *args,
            ],
            env={**os.environ, **env},
            stdin=subprocess.DEVNULL,
            pass_fds=(write_fd,),
        )
        os.close(write_fd)
        # lldb-server writes the port it listens on to the pipe, NUL-terminated.
        data = b""
        deadline = time.monotonic() + 15
        while b"\0" not in data and time.monotonic() < deadline:
            readable, _, _ = select.select([read_fd], [], [], 0.1)
            if readable:
                chunk = os.read(read_fd, 64)
                if not chunk:
                    break
                data += chunk
            elif process.poll() is not None:
                break
    port = data.split(b"\0")[0]
    if not port.isdigit():
        raise RuntimeError(f"lldb-server didn't report its port ({data!r})")
    return Server(process, int(port), ready=True)


def start_debugserver(binary: Path, args: list[str], env: dict[str, str]) -> Server:
    port = reserve_port()
    process = subprocess.Popen(
        [_tool("debugserver"), f"127.0.0.1:{port}", str(binary), *args],
        env={**os.environ, **env},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return Server(process, port, ready=False)


def start_qemu_user(target: Target, binary: Path, args: list[str], env: dict[str, str]) -> Server:
    qemu = f"qemu-{_QEMU_ARCH.get(target.arch, target.arch)}"
    port = reserve_port()
    # qemu-user's gdbstub waits for the debugger before running the first instruction.
    process = subprocess.Popen(
        [_tool(qemu), "-g", str(port), str(binary), *args],
        env={**os.environ, **env},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return Server(process, port, ready=False)


def start_server(
    connection: str, target: Target, binary: Path, args: list[str], env: dict[str, str]
) -> Server:
    match connection:
        case "gdbserver":
            return start_gdbserver(binary, args, env)
        case "lldb-server":
            return start_lldb_server(binary, args, env)
        case "debugserver":
            return start_debugserver(binary, args, env)
        case "gdbstub":
            return start_qemu_user(target, binary, args, env)
    raise ValueError(f"no server for connection {connection}")
