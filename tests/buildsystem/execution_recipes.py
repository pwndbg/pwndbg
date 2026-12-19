from __future__ import annotations

from . import Binary
from .builder import Tool
from .recipes import CFLAGS
from .recipes import DEFAULT_CFLAGS
from .recipes import THREADS
from .recipes import X86_TARGETS

context_args = Binary(
    "context_args",
    "context_args.native.c",
    DEFAULT_CFLAGS,
)

crash_simple = Binary(
    "crash_simple",
    "crash_simple.native.c",
    ("-O0", "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-sanitize=all"),
)

div_zero = Binary(
    "div_zero",
    "div_zero.native.c",
    ("-g", "-ggdb", "-O0", "-gdwarf-4", "-fsanitize-trap=undefined", "-Wno-division-by-zero"),
)

exithandlers = Binary(
    "exithandlers",
    "exithandlers.native.c",
    DEFAULT_CFLAGS,
    compiler=Tool.CC,
    libs=THREADS,
)

multiple_threads = Binary(
    "multiple_threads",
    "multiple_threads.native.c",
    ("-g", "-O0"),
    libs=THREADS,
)

reference_bin_nopie = Binary(
    "reference_bin_nopie",
    "reference-binary.native.c",
    ("-fno-pie",),
)

reference_bin_pie = Binary(
    "reference_bin_pie",
    "reference-binary.native.c",
    ("-fpie",),
)

static_ifunc = Binary(
    "static_ifunc",
    "static_ifunc.native.c",
    ("-static", "-no-pie", "-fno-pie", "-nostdlib"),
)

tabstop = Binary(
    "tabstop",
    "tabstop.native.c",
    DEFAULT_CFLAGS,
)

track_got = Binary(
    "track_got",
    "track_got.native.c",
    DEFAULT_CFLAGS,
)

use_fds = Binary(
    "use-fds",
    "use-fds.native.c",
    DEFAULT_CFLAGS,
)

weird_symbols = Binary(
    "weird_symbols",
    "weird_symbols.native.cpp",
    (*CFLAGS, "-std=c++20"),
    compiler=Tool.ZIG_CXX,
)

weird_symbols_nodebug = Binary(
    "weird_symbols_nodebug",
    "weird_symbols.native.cpp",
    (*CFLAGS, "-std=c++20"),
    compiler=Tool.ZIG_CXX,
    strip_debug=True,
)

add_to_rsp = Binary(
    "add_to_rsp",
    "add_to_rsp.x86-64.asm",
    arch="x86-64",
)

branch_visualization = Binary(
    "branch_visualization",
    "branch_visualization.x86-64.asm",
    arch="x86-64",
)

conditional_branch_breakpoints = Binary(
    "conditional_branch_breakpoints",
    "conditional_branch_breakpoints.x86-64.asm",
    arch="x86-64",
)

emulate_disasm = Binary(
    "emulate_disasm",
    "emulate_disasm.x86-64.asm",
    arch="x86-64",
)

emulate_disasm_loop = Binary(
    "emulate_disasm_loop",
    "emulate_disasm_loop.x86-64.asm",
    arch="x86-64",
)

gosample_i386 = Binary(
    "gosample",
    "gosample.native.go",
    arch="i386",
)

gosample_x86_64 = Binary(
    "gosample",
    "gosample.native.go",
    arch="x86-64",
)

jmp_to_unmapped_page = Binary(
    "jmp_to_unmapped_page",
    "jmp_to_unmapped_page.x86-64.asm",
    arch="x86-64",
)

long_function = Binary(
    "long_function",
    "long_function.x86-64.asm",
    arch="x86-64",
)

loop_instruction = Binary(
    "loop_instruction",
    "loop_instruction.x86-64.asm",
    arch="x86-64",
)

loop_instruction_ending_in_ret = Binary(
    "loop_instruction_ending_in_ret",
    "loop_instruction_ending_in_ret.x86-64.asm",
    arch="x86-64",
)

memory_indirect_jmp_unmapped_jump_target = Binary(
    "memory_indirect_jmp_unmapped_jump_target",
    "memory_indirect_jmp_unmapped_jump_target.x86-64.asm",
    arch="x86-64",
)

memory_indirect_jmp_unmapped_memory_address = Binary(
    "memory_indirect_jmp_unmapped_memory_address",
    "memory_indirect_jmp_unmapped_memory_address.x86-64.asm",
    arch="x86-64",
)

nextret_to_double_ret_chain = Binary(
    "nextret_to_double_ret_chain",
    "nextret_to_double_ret_chain.x86-64.asm",
    arch="x86-64",
)

onegadget = Binary(
    "onegadget",
    "onegadget.native.c",
    (*CFLAGS, "-target", X86_TARGETS["x86-64"]),
    arch="x86-64",
)

onegadget_i386 = Binary(
    "onegadget",
    "onegadget.native.c",
    (*CFLAGS, "-target", X86_TARGETS["i386"]),
    arch="i386",
)

reference_bin_nopie_i386 = Binary(
    "reference_bin_nopie",
    "reference-binary.native.c",
    ("-fno-pie", "-target", X86_TARGETS["i386"]),
    arch="i386",
)

reference_bin_plt_no_pie_no_relro_i386 = Binary(
    "reference_bin_plt_no_pie_no_relro",
    "reference-binary-plt.native.c",
    (
        "-target",
        X86_TARGETS["i386"],
        "-g",
        "-O0",
        "-Wl,-z,lazy",
        "-Wl,-z,norelro",
        "-no-pie",
        "-fno-pie",
    ),
    arch="i386",
)

reference_bin_plt_pie_no_relro_x86_64 = Binary(
    "reference_bin_plt_pie_no_relro",
    "reference-binary-plt.native.c",
    ("-target", X86_TARGETS["x86-64"], "-g", "-O0", "-Wl,-z,lazy", "-Wl,-z,norelro", "-fpie"),
    arch="x86-64",
)

ret_to_unmapped_page = Binary(
    "ret_to_unmapped_page",
    "ret_to_unmapped_page.x86-64.asm",
    arch="x86-64",
)

ret_with_rsp_at_unmapped_address = Binary(
    "ret_with_rsp_at_unmapped_address",
    "ret_with_rsp_at_unmapped_address.x86-64.asm",
    arch="x86-64",
)

rop_duplicate_ret = Binary(
    "rop_duplicate_ret",
    "rop_duplicate_ret.x86-64.asm",
    arch="x86-64",
)

rop_duplicate_ret_variant_2 = Binary(
    "rop_duplicate_ret_variant_2",
    "rop_duplicate_ret_variant_2.x86-64.asm",
    arch="x86-64",
)

segment_bases_i386 = Binary(
    "segment_bases",
    "segment_bases.i386.c",
    (*CFLAGS, "-target", X86_TARGETS["i386"]),
    arch="i386",
)

stepsyscall = Binary(
    "stepsyscall",
    "stepsyscall.x86-64.asm",
    arch="x86-64",
)

stepuntilasm = Binary(
    "stepuntilasm",
    "stepuntilasm.x86-64.asm",
    arch="x86-64",
)

syscall_args = Binary(
    "syscall_args",
    "syscall_args.x86-64.asm",
    arch="x86-64",
)

syscalls = Binary(
    "syscalls",
    "syscalls.x86-64.asm",
    arch="x86-64",
)

tls_i386 = Binary(
    "tls",
    "tls.i386.c",
    (*CFLAGS, "-target", X86_TARGETS["i386"]),
    arch="i386",
)

tls_x86_64 = Binary(
    "tls",
    "tls.x86-64.c",
    (*CFLAGS, "-target", X86_TARGETS["x86-64"]),
    arch="x86-64",
)
