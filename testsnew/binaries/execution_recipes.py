"""Programs for execution, disassembly, context and symbol regression tests."""

from __future__ import annotations

from . import Binary
from .builder import Tool
from .recipes import CFLAGS

LINUX = frozenset({"linux"})
X86_64 = frozenset({"x86_64"})
X86 = frozenset({"x86"})

# NASM programs use the old fixtures' fixed text address, 0x400080. Their
# disassembly snapshots deliberately check instruction addresses and encodings.
add_to_rsp = Binary(
    "add_to_rsp",
    "add_to_rsp.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

branch_visualization = Binary(
    "branch_visualization",
    "branch_visualization.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

conditional_branch_breakpoints = Binary(
    "conditional_branch_breakpoints",
    "conditional_branch_breakpoints.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

emulate_disasm = Binary(
    "emulate_disasm",
    "emulate_disasm.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

emulate_disasm_loop = Binary(
    "emulate_disasm_loop",
    "emulate_disasm_loop.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

jmp_to_unmapped_page = Binary(
    "jmp_to_unmapped_page",
    "jmp_to_unmapped_page.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

long_function = Binary(
    "long_function",
    "long_function.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

loop_instruction = Binary(
    "loop_instruction",
    "loop_instruction.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

loop_instruction_ending_in_ret = Binary(
    "loop_instruction_ending_in_ret",
    "loop_instruction_ending_in_ret.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

memory_indirect_jmp_unmapped_jump_target = Binary(
    "memory_indirect_jmp_unmapped_jump_target",
    "memory_indirect_jmp_unmapped_jump_target.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

memory_indirect_jmp_unmapped_memory_address = Binary(
    "memory_indirect_jmp_unmapped_memory_address",
    "memory_indirect_jmp_unmapped_memory_address.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

nextret_to_double_ret_chain = Binary(
    "nextret_to_double_ret_chain",
    "nextret_to_double_ret_chain.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

ret_to_unmapped_page = Binary(
    "ret_to_unmapped_page",
    "ret_to_unmapped_page.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

ret_with_rsp_at_unmapped_address = Binary(
    "ret_with_rsp_at_unmapped_address",
    "ret_with_rsp_at_unmapped_address.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

rop_duplicate_ret = Binary(
    "rop_duplicate_ret",
    "rop_duplicate_ret.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

rop_duplicate_ret_variant_2 = Binary(
    "rop_duplicate_ret_variant_2",
    "rop_duplicate_ret_variant_2.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

stepsyscall = Binary(
    "stepsyscall",
    "stepsyscall.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

stepuntilasm = Binary(
    "stepuntilasm",
    "stepuntilasm.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

syscall_args = Binary(
    "syscall_args",
    "syscall_args.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

syscalls = Binary(
    "syscalls",
    "syscalls.x86-64.asm",
    oses=LINUX,
    arches=X86_64,
)

context_args = Binary(
    "context_args",
    "context_args.native.c",
    CFLAGS,
)

stack_vars = Binary(
    "stack_vars",
    "stack_vars.native.c",
    CFLAGS,
)

tabstop = Binary(
    "tabstop",
    "tabstop.native.c",
    CFLAGS,
)

use_fds = Binary(
    "use_fds",
    "use-fds.native.c",
    CFLAGS,
)

onegadget = Binary(
    "onegadget",
    "onegadget.native.c",
    CFLAGS,
    oses=LINUX,
    arches=X86_64,
)

onegadget_i386 = Binary(
    "onegadget_i386",
    "onegadget.native.c",
    CFLAGS,
    oses=LINUX,
    arches=X86,
)

pku = Binary(
    "pku",
    "pku.x86-64.c",
    CFLAGS,
    oses=LINUX,
    arches=X86_64,
)

tls_x86_64 = Binary(
    "tls_x86_64",
    "tls.x86-64.c",
    CFLAGS,
    oses=LINUX,
    arches=X86_64,
)

tls_i386 = Binary(
    "tls_i386",
    "tls.i386.c",
    CFLAGS,
    oses=LINUX,
    arches=X86,
)

segment_bases_i386 = Binary(
    "segment_bases_i386",
    "segment_bases.i386.c",
    CFLAGS,
    oses=LINUX,
    arches=X86,
)

gosample_x86_64 = Binary(
    "gosample_x86_64",
    "gosample.native.go",
    oses=LINUX,
    arches=X86_64,
)

gosample_i386 = Binary(
    "gosample_i386",
    "gosample.native.go",
    oses=LINUX,
    arches=X86,
)

reference_bin_pie = Binary(
    "reference_bin_pie",
    "reference-binary.native.c",
    ("-fpie",),
    oses=LINUX,
)

reference_bin_nopie = Binary(
    "reference_bin_nopie",
    "reference-binary.native.c",
    ("-fno-pie",),
    oses=LINUX,
)

reference_bin_plt_pie_no_relro_x86_64 = Binary(
    "reference_bin_plt_pie_no_relro_x86_64",
    "reference-binary-plt.native.c",
    ("-g", "-O0", "-Wl,-z,lazy", "-Wl,-z,norelro", "-fpie"),
    oses=LINUX,
    arches=X86_64,
)

reference_bin_plt_no_pie_no_relro_i386 = Binary(
    "reference_bin_plt_no_pie_no_relro_i386",
    "reference-binary-plt.native.c",
    ("-g", "-O0", "-Wl,-z,lazy", "-Wl,-z,norelro", "-no-pie", "-fno-pie"),
    oses=LINUX,
    arches=X86,
)

static_ifunc = Binary(
    "static_ifunc",
    "static_ifunc.native.c",
    ("-static", "-no-pie", "-fno-pie", "-nostdlib"),
    oses=LINUX,
    arches=X86_64,
)

exithandlers = Binary(
    "exithandlers",
    "exithandlers.native.c",
    CFLAGS,
    libs=("-pthread", "-lpthread"),
    compiler=Tool.CC,
    oses=LINUX,
)

weird_symbols = Binary(
    "weird_symbols",
    "weird_symbols.native.cpp",
    (*CFLAGS, "-std=c++20"),
    cxx=True,
)

weird_symbols_nodebug = Binary(
    "weird_symbols_nodebug",
    "weird_symbols.native.cpp",
    (*CFLAGS, "-std=c++20"),
    cxx=True,
    strip_debug=True,
)
