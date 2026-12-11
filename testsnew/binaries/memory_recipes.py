"""Fixtures for memory, type rendering and process information commands."""

from __future__ import annotations

from . import Binary
from .recipes import CFLAGS

canary_x86_64 = Binary(
    "canary.x86-64",
    "canary.x86-64.c",
    CFLAGS,
    oses=frozenset({"linux"}),
    arches=frozenset({"x86_64"}),
)

canary_i386 = Binary(
    "canary.i386",
    "canary.i386.c",
    CFLAGS,
    oses=frozenset({"linux"}),
    arches=frozenset({"x86"}),
)

dt_recursive_offsets = Binary(
    "dt_recursive_offsets",
    "dt_recursive_offsets.native.c",
    CFLAGS,
)

dt_bitfields = Binary(
    "dt_bitfields",
    "dt_bitfields.native.c",
    CFLAGS,
)

linked_lists = Binary(
    "linked-lists",
    "linked-lists.native.c",
    CFLAGS,
)

reference_binary_net = Binary(
    "reference-binary-net",
    "reference-binary-net.native.c",
    CFLAGS,
)

reference_binary_netlink = Binary(
    "reference-binary-netlink",
    "reference-binary-netlink.native.c",
    CFLAGS,
    oses=frozenset({"linux"}),
)

reference_binary_socketpair = Binary(
    "reference-binary-socketpair",
    "reference-binary-socketpair.native.c",
    CFLAGS,
)

reference_binary_pipe = Binary(
    "reference-binary-pipe",
    "reference-binary-pipe.native.c",
    CFLAGS,
)

reference_binary_pipe_fork = Binary(
    "reference-binary-pipe-fork",
    "reference-binary-pipe-fork.native.c",
    CFLAGS,
    oses=frozenset({"linux"}),
)

xinfo_mmap = Binary(
    "xinfo_mmap",
    "xinfo_mmap.native.c",
    CFLAGS,
)

nested_structs = Binary(
    "nested_structs",
    "nested_structs.native.c",
    CFLAGS,
)

mmap_gaps = Binary(
    "mmap_gaps",
    "mmap_gaps.native.c",
    CFLAGS,
)

issue_1565 = Binary(
    "issue_1565",
    "issue_1565.native.c",
    CFLAGS,
    libs=("-pthread", "-lpthread"),
)
