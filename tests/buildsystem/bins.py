"""Paths to test binaries built by the host and QEMU user-mode recipes."""

from __future__ import annotations

from pathlib import Path

from .paths import BUILD_DIR
from .qemu_recipes import QemuArch

_host = BUILD_DIR / "host"
_qemu_user = BUILD_DIR / "qemu_user"

# Native programs
context_args = _host / "context_args.native.out"
crash_simple = _host / "crash_simple.native.out"
div_zero = _host / "div_zero.native.out"
dt_bitfields = _host / "dt_bitfields.native.out"
dt_recursive_offsets = _host / "dt_recursive_offsets.native.out"
exithandlers = _host / "exithandlers.native.out"
heap_bins = _host / "heap_bins.native.out"
heap_find_fake_fast = _host / "heap_find_fake_fast.native.out"
heap_glibc_2_43 = _host / "heap_glibc2.43.native.out"
heap_jemalloc_extent_info = _host / "heap_jemalloc_extent_info.native.out"
heap_jemalloc_heap = _host / "heap_jemalloc_heap.native.out"
heap_malloc_chunk = _host / "heap_malloc_chunk.native.out"
heap_malloc_chunk_dump = _host / "heap_malloc_chunk_dump.native.out"
heap_musl_dyn = _host / "heap_musl_dyn.native.out"
heap_musl_static = _host / "heap_musl_static.native.out"
heap_musl_static_stripped = _host / "heap_musl_static_stripped.native.out"
heap_tracker_symbols = _host / "heap_tracker_symbols.native.out"
heap_vis = _host / "heap_vis.native.out"
issue_1565 = _host / "issue_1565.native.out"
kernel_compound_head = _host / "kernel_compound_head.native.out"
kernel_list = _host / "kernel_list.native.out"
linked_lists = _host / "linked-lists.native.out"
memory = _host / "memory.native.out"
mmap_gaps = _host / "mmap_gaps.native.out"
multiple_threads = _host / "multiple_threads.native.out"
nested_structs = _host / "nested_structs.native.out"
reference_bin_nopie = _host / "reference_bin_nopie.native.out"
reference_bin_pie = _host / "reference_bin_pie.native.out"
reference_binary = _host / "reference-binary.native.out"
reference_binary_net = _host / "reference-binary-net.native.out"
reference_binary_netlink = _host / "reference-binary-netlink.native.out"
reference_binary_pipe = _host / "reference-binary-pipe.native.out"
reference_binary_pipe_fork = _host / "reference-binary-pipe-fork.native.out"
reference_binary_socketpair = _host / "reference-binary-socketpair.native.out"
search_memory = _host / "search_memory.native.out"
stack_vars = _host / "stack_vars.native.out"
static_ifunc = _host / "static_ifunc.native.out"
tabstop = _host / "tabstop.native.out"
telescope_binary = _host / "telescope_binary.native.out"
track_got = _host / "track_got.native.out"
use_fds = _host / "use-fds.native.out"
weird_symbols = _host / "weird_symbols.native.out"
weird_symbols_nodebug = _host / "weird_symbols_nodebug.native.out"
xinfo_mmap = _host / "xinfo_mmap.native.out"

# Architecture-specific programs
add_to_rsp = _host / "add_to_rsp.x86-64.out"
branch_visualization = _host / "branch_visualization.x86-64.out"
canary_i386 = _host / "canary.i386.out"
canary_x86_64 = _host / "canary.x86-64.out"
conditional_branch_breakpoints = _host / "conditional_branch_breakpoints.x86-64.out"
emulate_disasm = _host / "emulate_disasm.x86-64.out"
emulate_disasm_loop = _host / "emulate_disasm_loop.x86-64.out"
gosample_i386 = _host / "gosample.i386.out"
gosample_x86_64 = _host / "gosample.x86-64.out"
initialized_heap = _host / "initialized_heap.x86-64.out"
initialized_heap_big_i386 = _host / "initialized_heap_big.i386.out"
jmp_to_unmapped_page = _host / "jmp_to_unmapped_page.x86-64.out"
long_function = _host / "long_function.x86-64.out"
loop_instruction = _host / "loop_instruction.x86-64.out"
loop_instruction_ending_in_ret = _host / "loop_instruction_ending_in_ret.x86-64.out"
memory_indirect_jmp_unmapped_jump_target = (
    _host / "memory_indirect_jmp_unmapped_jump_target.x86-64.out"
)
memory_indirect_jmp_unmapped_memory_address = (
    _host / "memory_indirect_jmp_unmapped_memory_address.x86-64.out"
)
nextret_to_double_ret_chain = _host / "nextret_to_double_ret_chain.x86-64.out"
onegadget = _host / "onegadget.x86-64.out"
onegadget_i386 = _host / "onegadget.i386.out"
pku = _host / "pku.x86-64.out"
reference_bin_nopie_i386 = _host / "reference_bin_nopie.i386.out"
reference_bin_plt_no_pie_no_relro_i386 = _host / "reference_bin_plt_no_pie_no_relro.i386.out"
reference_bin_plt_pie_no_relro_x86_64 = _host / "reference_bin_plt_pie_no_relro.x86-64.out"
ret_to_unmapped_page = _host / "ret_to_unmapped_page.x86-64.out"
ret_with_rsp_at_unmapped_address = _host / "ret_with_rsp_at_unmapped_address.x86-64.out"
rop_duplicate_ret = _host / "rop_duplicate_ret.x86-64.out"
rop_duplicate_ret_variant_2 = _host / "rop_duplicate_ret_variant_2.x86-64.out"
segment_bases_i386 = _host / "segment_bases.i386.out"
stepsyscall = _host / "stepsyscall.x86-64.out"
stepuntilasm = _host / "stepuntilasm.x86-64.out"
syscall_args = _host / "syscall_args.x86-64.out"
syscalls = _host / "syscalls.x86-64.out"
tls_i386 = _host / "tls.i386.out"
tls_x86_64 = _host / "tls.x86-64.out"

# QEMU user mode
qemu_reference_aarch64 = _qemu_user / "reference-binary.aarch64.out"
qemu_reference_riscv64 = _qemu_user / "reference-binary.riscv64.out"


def qemu_basic(arch: QemuArch) -> Path:
    return _qemu_user / f"basic.{arch}.out"


def glibc(binary: Path, version: str, suffix: str = "") -> Path:
    """Return the versioned glibc build of a native program."""
    stem = binary.name.removesuffix(".native.out")
    return _host / f"{stem}.glibc-{version}{suffix}.out"


def heap_musl(version: str, linkage: str) -> Path:
    return _host / f"heap_musl.musl-{version}-{linkage}.out"
