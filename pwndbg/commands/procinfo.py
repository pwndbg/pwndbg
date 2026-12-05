from __future__ import annotations

import contextlib
import shlex
import string

import pwndbg.aglib.auxv
import pwndbg.aglib.file
import pwndbg.aglib.osdata
import pwndbg.aglib.proc
import pwndbg.aglib.qemu
import pwndbg.aglib.remote
import pwndbg.commands
import pwndbg.lib.cache
import pwndbg.lib.net
import pwndbg.lib.proc_fd
import pwndbg.lib.sock_diag
from pwndbg.color import message
from pwndbg.commands import CommandCategory

"""
PEDA prints it out like this:

exe = /bin/bash
fd[0] -> /dev/pts/96
fd[1] -> /dev/pts/96
fd[2] -> /dev/pts/96
pid = 31102
ppid = 31096
uid = [287138, 287138, 287138, 287138]
gid = [5000, 5000, 5000, 5000]
"""

capabilities = {
    0: "CAP_CHOWN",
    1: "CAP_DAC_OVERRIDE",
    2: "CAP_DAC_READ_SEARCH",
    3: "CAP_FOWNER",
    4: "CAP_FSETID",
    5: "CAP_KILL",
    6: "CAP_SETGID",
    7: "CAP_SETUID",
    8: "CAP_SETPCAP",
    9: "CAP_LINUX_IMMUTABLE",
    10: "CAP_NET_BIND_SERVICE",
    11: "CAP_NET_BROADCAST",
    12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW",
    14: "CAP_IPC_LOCK",
    15: "CAP_IPC_OWNER",
    16: "CAP_SYS_MODULE",
    17: "CAP_SYS_RAWIO",
    18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE",
    20: "CAP_SYS_PACCT",
    21: "CAP_SYS_ADMIN",
    22: "CAP_SYS_BOOT",
    23: "CAP_SYS_NICE",
    24: "CAP_SYS_RESOURCE",
    25: "CAP_SYS_TIME",
    26: "CAP_SYS_TTY_CONFIG",
    27: "CAP_MKNOD",
    28: "CAP_LEASE",
    29: "CAP_AUDIT_WRITE",
    30: "CAP_AUDIT_CONTROL",
    31: "CAP_SETFCAP",
    32: "CAP_MAC_OVERRIDE",
    33: "CAP_MAC_ADMIN",
    34: "CAP_SYSLOG",
    35: "CAP_WAKE_ALARM",
    36: "CAP_BLOCK_SUSPEND",
}


def tcp(tid: int):
    # For reference, see:
    # https://www.kernel.org/doc/Documentation/networking/proc_net_tcp.txt
    """
    It will first list all listening TCP sockets, and next list all established
    TCP connections. A typical entry of /proc/net/tcp would look like this (split
    up into 3 parts because of the length of the line):
    """
    data = pwndbg.aglib.file.get(f"/proc/{tid}/net/tcp").decode()
    return pwndbg.lib.net.tcp(data, pwndbg.aglib.arch.endian)


def tcp6(tid: int):
    data = pwndbg.aglib.file.get(f"/proc/{tid}/net/tcp6").decode()
    return pwndbg.lib.net.tcp6(data, pwndbg.aglib.arch.endian)


def unix(tid: int):
    # We use errors=ignore because of https://github.com/pwndbg/pwndbg/issues/1544
    # TODO/FIXME: this may not be the best solution because we may end up with
    # invalid UDS data. Can this be a problem?
    data = pwndbg.aglib.file.get(f"/proc/{tid}/net/unix").decode(errors="ignore")
    return pwndbg.lib.net.unix(data)


def netlink(tid: int):
    data = pwndbg.aglib.file.get(f"/proc/{tid}/net/netlink").decode()
    return pwndbg.lib.net.netlink(data)


def _augment_unix_peers(connections: list[pwndbg.lib.net.inode]) -> None:
    """Attach peer-process info to UnixSocket entries when running locally.

    SOCK_DIAG and /proc/*/fd are kernel-local: for any non-local target the
    answers would describe the wrong machine, so we silently skip.
    """
    unix_socks = [c for c in connections if isinstance(c, pwndbg.lib.net.UnixSocket)]
    if not unix_socks:
        return
    if pwndbg.aglib.remote.is_remote():
        return

    peers = pwndbg.lib.sock_diag.get_unix_peers()
    if not peers:
        return

    peer_inodes: set[int] = set()
    for u in unix_socks:
        peer = peers.get(u.inode) if u.inode is not None else None
        if peer:
            u.peer_inode = peer
            peer_inodes.add(peer)

    if not peer_inodes:
        return

    owners = pwndbg.lib.sock_diag.find_socket_inode_owners(peer_inodes)
    for u in unix_socks:
        if u.peer_inode and u.peer_inode in owners:
            pid, fd, comm = owners[u.peer_inode]
            u.peer_pid = pid
            u.peer_fd = fd
            u.peer_comm = comm or None


def _target_file_text(path: str) -> str:
    """Read a file from wherever the inferior lives (local procfs, or vFile)."""
    try:
        return pwndbg.aglib.file.get(path).decode(errors="ignore")
    except OSError:
        return ""


def _fdinfo_mode(pid: int, fd: int) -> str:
    return pwndbg.lib.proc_fd.parse_fdinfo_mode(_target_file_text(f"/proc/{pid}/fdinfo/{fd}"))


def _pipe_endpoints_system_wide(
    inodes: set[int],
) -> dict[int, list[tuple[int, int, str]]] | None:
    """All FDs on the target system holding one of ``inodes``, or None.

    Locally this walks /proc/*/fd directly. On a remote target vFile can't
    list directories, so we ask the stub for its "files" osdata table (the
    same walk, done on the remote side). Returns None when neither is
    possible (e.g. a stub without qXfer:osdata support, like qemu-user).
    """
    if not pwndbg.aglib.remote.is_remote():
        return pwndbg.lib.proc_fd.find_pipe_endpoints(inodes)

    rows = pwndbg.aglib.osdata.open_files()
    if rows is None:
        return None
    return pwndbg.lib.proc_fd.pipe_endpoints_from_fd_rows(rows, inodes)


def _augment_pipes(pipes: list[pwndbg.lib.proc_fd.Pipe], self_pid: int) -> None:
    """Fill in mode and peer endpoints for each Pipe entry.

    Works for both local and remote targets. When no system-wide FD listing
    is available (or it turns up nothing for an inode, e.g. for permission
    reasons), peers fall back to what the debuggee's own FD table proves:
    other FDs of the debuggee itself on the same pipe.
    """
    entries = [(p.inode, p.fd, p) for p in pipes if p.inode is not None and p.fd is not None]
    if not entries:
        return

    inodes = {inode for inode, _fd, _pipe in entries}
    self_comm = _target_file_text(f"/proc/{self_pid}/comm").strip()

    endpoints = _pipe_endpoints_system_wide(inodes) or {}

    # Fall back to the debuggee's own FD table for inodes the system-wide
    # listing didn't cover.
    for inode, _fd, _pipe in entries:
        if not endpoints.get(inode):
            endpoints[inode] = [
                (self_pid, other_fd, self_comm)
                for other_inode, other_fd, _other in entries
                if other_inode == inode
            ]

    # Resolve every endpoint's read/write end exactly once, from its fdinfo
    # text (fetched over vFile when the target is remote).
    modes = {
        (ep_pid, ep_fd): _fdinfo_mode(ep_pid, ep_fd)
        for eps in endpoints.values()
        for (ep_pid, ep_fd, _comm) in eps
    }

    for inode, fd, pipe_obj in entries:
        own = (self_pid, fd)
        pipe_obj.mode = modes[own] if own in modes else _fdinfo_mode(self_pid, fd)
        pipe_obj.peers = [
            (ep_pid, ep_fd, comm, modes[(ep_pid, ep_fd)])
            for (ep_pid, ep_fd, comm) in endpoints.get(inode, [])
            if not (ep_pid == self_pid and ep_fd == fd)
        ]


class Process:
    def __init__(self, pid=None, tid=None) -> None:
        if pid is None:
            pid = pwndbg.aglib.proc.pid()
        if tid is None:
            tid = pwndbg.aglib.proc.tid()
        if not tid:
            tid = pid
        self.pid = pid
        self.tid = tid

    @property
    @pwndbg.lib.cache.cache_until("stop")
    def selinux(self) -> str:
        path = f"/proc/{self.pid}/task/{self.tid}/attr/current"
        try:
            raw = pwndbg.aglib.file.get(path)
            return raw.decode().rstrip("\x00").strip()
        except OSError:
            # This file sometimes cannot be read. This indicates SELinux is not enabled
            return ""

    @property
    @pwndbg.lib.cache.cache_until("stop")
    def cmdline(self):
        raw = pwndbg.aglib.file.get(f"/proc/{self.pid}/cmdline")
        return " ".join(map(shlex.quote, raw.decode().split("\x00")))

    @property
    @pwndbg.lib.cache.cache_until("stop")
    def cwd(self) -> str:
        link = pwndbg.aglib.file.readlink(f"/proc/{self.pid}/cwd")
        return f"'{link}'"

    @property
    @pwndbg.lib.cache.cache_until("stop")
    def status(self):
        raw = pwndbg.aglib.file.get(f"/proc/{self.pid}/task/{self.pid}/status")

        status = {}
        for line in raw.splitlines():
            if not line:
                continue

            k_v = line.split(maxsplit=1)

            if len(k_v) == 1:
                k_v.append(b"")

            k, v = k_v

            k = k.decode("latin-1")
            v = v.decode("latin-1")

            k = k.lower().rstrip(":")

            # bit fields
            if set(v) < set(string.hexdigits) and len(v) == 16:
                with contextlib.suppress(AttributeError):
                    v = int(v, 16)

            # vm stats
            elif v.endswith(" kB"):
                v = int(v.split()[0]) * (1 << 10)
            elif v.endswith(" mB"):
                v = int(v.split()[0]) * (1 << 20)

            # misc integers like pid and ppid
            elif str(v).isdigit():
                v = int(v)

            # uid and gid and groups
            elif all(s.isdigit() for s in v.split()):
                v = list(map(int, v.split()))

            # capability sets
            if k in ["capeff", "capinh", "capprm", "capbnd"]:
                orig: int = v
                caps: list[str] = []
                for i in range(max(capabilities) + 1):
                    if (orig >> i) & 1 == 1:
                        caps.append(capabilities[i])
                v = caps

            status[k] = v
            setattr(self, k, v)
        return status

    @property
    @pwndbg.lib.cache.cache_until("stop")
    def open_files(self):
        fds = {}

        for i in range(self.fdsize):
            link = pwndbg.aglib.file.readlink(f"/proc/{pwndbg.aglib.proc.pid()}/fd/{i}")

            if link:
                fds[i] = link

        return fds

    @property
    @pwndbg.lib.cache.cache_until("stop")
    def connections(self):
        # Connections look something like this:
        # socket:[102422]
        fds = self.open_files
        socket = "socket:["
        result = []

        functions = [tcp, tcp6, unix, netlink]

        for fd, path in fds.items():
            if socket not in path:
                continue

            inode = path[len(socket) : -1]
            inode = int(inode)

            for func in functions:
                for x in func(self.tid):
                    if x.inode == inode:
                        x.fd = fd
                        result.append(x)

        _augment_unix_peers(result)
        return tuple(result)

    @property
    @pwndbg.lib.cache.cache_until("stop")
    def pipes(self) -> tuple[pwndbg.lib.proc_fd.Pipe, ...]:
        """Pipe FDs (anonymous pipe(2)) with read/write end + peer info."""
        result: list[pwndbg.lib.proc_fd.Pipe] = []
        prefix = "pipe:["
        for fd, path in self.open_files.items():
            if not path.startswith(prefix):
                continue
            try:
                inode = int(path[len(prefix) : -1])
            except ValueError:
                continue
            p = pwndbg.lib.proc_fd.Pipe()
            p.inode = inode
            p.fd = fd
            result.append(p)

        _augment_pipes(result, self.pid)
        return tuple(result)


@pwndbg.commands.Command("Gets the pid.", aliases=["getpid"], category=CommandCategory.PROCESS)
@pwndbg.commands.OnlyWhenRunning
def pid() -> None:
    print(pwndbg.aglib.proc.pid())


@pwndbg.commands.Command(
    "Display information about the running process.", category=CommandCategory.PROCESS
)
@pwndbg.commands.OnlyWhenRunning
def procinfo() -> None:
    """
    Display information about the running process.
    """
    if pwndbg.aglib.qemu.is_qemu():
        print(
            message.error(
                "QEMU target detected: showing result for the qemu process"
                " - so it will be a bit inaccurate (excessive for the parts"
                " used directly by the qemu process)"
            )
        )
    exe = pwndbg.aglib.auxv.get().AT_EXECFN
    print(f"{'exe':<10} {exe!r}")

    proc = Process()

    # qemu-usermode fail!
    if not proc.status:
        return

    print(f"{'cmdline':<10} {proc.cmdline}")
    print(f"{'cwd':<10} {proc.cwd}")

    files = dict(proc.open_files)

    for c in proc.connections:
        files[c.fd] = str(c)

    for p in proc.pipes:
        if p.fd is not None:
            files[p.fd] = str(p)

    print(f"{'pid':<10} {proc.pid}")
    print(f"{'tid':<10} {proc.tid}")

    if proc.selinux and proc.selinux != "unconfined":
        print(f"{'selinux':<10} {proc.selinux}")

    print(f"{'ppid':<10} {proc.ppid}")
    print(f"{'uid':<10} {proc.uid}")
    print(f"{'gid':<10} {proc.gid}")
    print(f"{'groups':<10} {proc.groups}")

    for fd, path in files.items():
        if not set(path) < set(string.printable):
            path = repr(path)
        print(f"{f'fd[{fd}]':<10} {path}")

    return
