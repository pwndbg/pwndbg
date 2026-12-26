"""The binary catalog exposed to tests as `bins.<name>`."""

from __future__ import annotations

from . import Binary
from .execution_recipes import add_to_rsp as add_to_rsp
from .execution_recipes import branch_visualization as branch_visualization
from .execution_recipes import conditional_branch_breakpoints as conditional_branch_breakpoints
from .execution_recipes import context_args as context_args
from .execution_recipes import crash_simple as crash_simple
from .execution_recipes import div_zero as div_zero
from .execution_recipes import emulate_disasm as emulate_disasm
from .execution_recipes import emulate_disasm_loop as emulate_disasm_loop
from .execution_recipes import exithandlers as exithandlers
from .execution_recipes import gosample_i386 as gosample_i386
from .execution_recipes import gosample_x86_64 as gosample_x86_64
from .execution_recipes import jmp_to_unmapped_page as jmp_to_unmapped_page
from .execution_recipes import long_function as long_function
from .execution_recipes import loop_instruction as loop_instruction
from .execution_recipes import loop_instruction_ending_in_ret as loop_instruction_ending_in_ret
from .execution_recipes import (
    memory_indirect_jmp_unmapped_jump_target as memory_indirect_jmp_unmapped_jump_target,
)
from .execution_recipes import (
    memory_indirect_jmp_unmapped_memory_address as memory_indirect_jmp_unmapped_memory_address,
)
from .execution_recipes import multiple_threads as multiple_threads
from .execution_recipes import nextret_to_double_ret_chain as nextret_to_double_ret_chain
from .execution_recipes import onegadget as onegadget
from .execution_recipes import onegadget_i386 as onegadget_i386
from .execution_recipes import reference_bin_nopie as reference_bin_nopie
from .execution_recipes import reference_bin_nopie_i386 as reference_bin_nopie_i386
from .execution_recipes import reference_bin_pie as reference_bin_pie
from .execution_recipes import (
    reference_bin_plt_no_pie_no_relro_i386 as reference_bin_plt_no_pie_no_relro_i386,
)
from .execution_recipes import (
    reference_bin_plt_pie_no_relro_x86_64 as reference_bin_plt_pie_no_relro_x86_64,
)
from .execution_recipes import ret_to_unmapped_page as ret_to_unmapped_page
from .execution_recipes import ret_with_rsp_at_unmapped_address as ret_with_rsp_at_unmapped_address
from .execution_recipes import rop_duplicate_ret as rop_duplicate_ret
from .execution_recipes import rop_duplicate_ret_variant_2 as rop_duplicate_ret_variant_2
from .execution_recipes import segment_bases_i386 as segment_bases_i386
from .execution_recipes import static_ifunc as static_ifunc
from .execution_recipes import stepsyscall as stepsyscall
from .execution_recipes import stepuntilasm as stepuntilasm
from .execution_recipes import syscall_args as syscall_args
from .execution_recipes import syscalls as syscalls
from .execution_recipes import tabstop as tabstop
from .execution_recipes import tls_i386 as tls_i386
from .execution_recipes import tls_x86_64 as tls_x86_64
from .execution_recipes import track_got as track_got
from .execution_recipes import use_fds as use_fds
from .execution_recipes import weird_symbols as weird_symbols
from .execution_recipes import weird_symbols_nodebug as weird_symbols_nodebug
from .heap_recipes import glibc as glibc
from .heap_recipes import heap_bins as heap_bins
from .heap_recipes import heap_find_fake_fast as heap_find_fake_fast
from .heap_recipes import heap_glibc_2_43 as heap_glibc_2_43
from .heap_recipes import heap_jemalloc_extent_info as heap_jemalloc_extent_info
from .heap_recipes import heap_jemalloc_heap as heap_jemalloc_heap
from .heap_recipes import heap_malloc_chunk as heap_malloc_chunk
from .heap_recipes import heap_malloc_chunk_dump as heap_malloc_chunk_dump
from .heap_recipes import heap_musl as heap_musl
from .heap_recipes import heap_musl_dyn as heap_musl_dyn
from .heap_recipes import heap_musl_static as heap_musl_static
from .heap_recipes import heap_musl_static_stripped as heap_musl_static_stripped
from .heap_recipes import heap_tracker_symbols as heap_tracker_symbols
from .heap_recipes import heap_vis as heap_vis
from .heap_recipes import initialized_heap as initialized_heap
from .heap_recipes import initialized_heap_big_i386 as initialized_heap_big_i386
from .heap_recipes import musl as musl
from .memory_recipes import canary_i386 as canary_i386
from .memory_recipes import canary_x86_64 as canary_x86_64
from .memory_recipes import issue_1565 as issue_1565
from .memory_recipes import linked_lists as linked_lists
from .memory_recipes import memory as memory
from .memory_recipes import mmap_gaps as mmap_gaps
from .memory_recipes import pku as pku
from .memory_recipes import reference_binary_net as reference_binary_net
from .memory_recipes import reference_binary_netlink as reference_binary_netlink
from .memory_recipes import reference_binary_pipe as reference_binary_pipe
from .memory_recipes import reference_binary_pipe_fork as reference_binary_pipe_fork
from .memory_recipes import reference_binary_socketpair as reference_binary_socketpair
from .memory_recipes import search_memory as search_memory
from .memory_recipes import stack_vars as stack_vars
from .memory_recipes import telescope_binary as telescope_binary
from .memory_recipes import xinfo_mmap as xinfo_mmap
from .qemu_recipes import qemu_basic as qemu_basic
from .qemu_recipes import qemu_reference_aarch64 as qemu_reference_aarch64
from .qemu_recipes import qemu_reference_riscv64 as qemu_reference_riscv64
from .recipes import DEFAULT_CFLAGS
from .recipes import X86_TARGETS

dt_bitfields = Binary(
    "dt_bitfields",
    "dt_bitfields.native.c",
    DEFAULT_CFLAGS,
)

dt_recursive_offsets = Binary(
    "dt_recursive_offsets",
    "dt_recursive_offsets.native.c",
    DEFAULT_CFLAGS,
)

kernel_compound_head = Binary(
    "kernel_compound_head",
    "kernel_compound_head.native.c",
    DEFAULT_CFLAGS,
)

kernel_list = Binary(
    "kernel_list",
    "kernel_list.native.c",
    DEFAULT_CFLAGS,
)

nested_structs = Binary(
    "nested_structs",
    "nested_structs.native.c",
    DEFAULT_CFLAGS,
)

reference_binary = Binary(
    "reference-binary",
    "reference-binary.native.c",
    DEFAULT_CFLAGS,
)

reference_binary_x86_64_linux_gnu = Binary(
    "reference-binary",
    "reference-binary.native.c",
    (*DEFAULT_CFLAGS, "-target", X86_TARGETS["x86-64"]),
    variant=X86_TARGETS["x86-64"],
)
