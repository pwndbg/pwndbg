from __future__ import annotations

from . import Binary
from .recipes import CFLAGS
from .recipes import DEFAULT_CFLAGS
from .recipes import THREADS
from .recipes import X86_TARGETS

issue_1565 = Binary(
    "issue_1565",
    "issue_1565.native.c",
    ("-g", "-O0"),
    libs=THREADS,
)

linked_lists = Binary(
    "linked-lists",
    "linked-lists.native.c",
    DEFAULT_CFLAGS,
)

memory = Binary(
    "memory",
    "memory.native.c",
    DEFAULT_CFLAGS,
)

mmap_gaps = Binary(
    "mmap_gaps",
    "mmap_gaps.native.c",
    DEFAULT_CFLAGS,
)

reference_binary_net = Binary(
    "reference-binary-net",
    "reference-binary-net.native.c",
    DEFAULT_CFLAGS,
)

reference_binary_netlink = Binary(
    "reference-binary-netlink",
    "reference-binary-netlink.native.c",
    DEFAULT_CFLAGS,
)

reference_binary_pipe = Binary(
    "reference-binary-pipe",
    "reference-binary-pipe.native.c",
    DEFAULT_CFLAGS,
)

reference_binary_pipe_fork = Binary(
    "reference-binary-pipe-fork",
    "reference-binary-pipe-fork.native.c",
    DEFAULT_CFLAGS,
)

reference_binary_socketpair = Binary(
    "reference-binary-socketpair",
    "reference-binary-socketpair.native.c",
    DEFAULT_CFLAGS,
)

search_memory = Binary(
    "search_memory",
    "search_memory.native.c",
    DEFAULT_CFLAGS,
)

stack_vars = Binary(
    "stack_vars",
    "stack_vars.native.c",
    DEFAULT_CFLAGS,
)

telescope_binary = Binary(
    "telescope_binary",
    "telescope_binary.native.c",
    DEFAULT_CFLAGS,
)

xinfo_mmap = Binary(
    "xinfo_mmap",
    "xinfo_mmap.native.c",
    DEFAULT_CFLAGS,
)

canary_i386 = Binary(
    "canary",
    "canary.i386.c",
    (*CFLAGS, "-target", X86_TARGETS["i386"]),
    arch="i386",
)

canary_x86_64 = Binary(
    "canary",
    "canary.x86-64.c",
    (*CFLAGS, "-target", X86_TARGETS["x86-64"]),
    arch="x86-64",
)

pku = Binary(
    "pku",
    "pku.x86-64.c",
    DEFAULT_CFLAGS,
    arch="x86-64",
)
