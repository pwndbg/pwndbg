from __future__ import annotations

import pytest

from testsnew.binaries import Assembly
from testsnew.binaries import bins
from testsnew.debugger import Controller

# The legacy QEMU fixtures rendered context only when the test requested it.
pytestmark = pytest.mark.usefixtures("manual_context")

AARCH64_PREAMBLE = """
.text
.globl _start
_start:
"""

# The svc 0 is often the last instruction to be executed in these AArch64 tests and are placed in memory
# after all the other instructions. The bytes after it in memory (to fill the rest of the page) are typically filled with 0's.
# It was observed that compiling the program on different Linux distros even with the same Zig version might
# result in a couple of the bytes after svc being slightly different, resulting in the disassembly outputting
# slightly different instructions, like udf #0 or udf #23, depending on the source distro.
# To make this problem go away, the nops are added so that the disassembled instructions are consistent.
AARCH64_GRACEFUL_EXIT = """
mov x0, 0
mov x8, 93
svc 0
nop
nop
nop
nop
nop
nop
nop
nop
nop
"""

SIMPLE_FUNCTION = Assembly(
    "qemu_aarch64_simple_function",
    f"""
{AARCH64_PREAMBLE}

bl my_function
b end

my_function:
    ret

end:
{AARCH64_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_branch_enhancement(ctrl: Controller) -> None:
    """
    This test makes sures that the output of functions are correct in AArch64, and tests
    and case with AArch64 branches. BL and B instructions can be made conditional, and need
    manual handling to determine if they are not make conditional if there is no condition code.

    If the `b` instruction doesn't have a down arrow in the next line (the split), it means the detection to consider it an unconditional branch is broken.
    """

    import gdb
    from capstone6pwndbg.aarch64_const import AARCH64_INS_BL

    import pwndbg.aglib.disasm.disassembly
    import pwndbg.color

    await ctrl.launch(SIMPLE_FUNCTION)

    instruction = pwndbg.aglib.disasm.disassembly.one_with_config()

    assert instruction.id == AARCH64_INS_BL
    assert instruction.call_like
    assert not instruction.is_conditional_jump
    assert instruction.is_unconditional_jump
    assert instruction.target_string == "my_function"

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>      bl     my_function                 <my_function>\n"
        "        x0:        0\n"
        "        x1:        0\n"
        "        x2:        0\n"
        "        x3:        0\n"
        " \n"
        "   0x1010124 <_start+4>    b      end                         <end>\n"
        "    ↓\n"
        "   0x101012c <end>         mov    x0, #0        X0 => 0\n"
        "   0x1010130 <end+4>       mov    x8, #0x5d     X8 => 0x5d\n"
        "   0x1010134 <end+8>       svc    #0\n"
        "   0x1010138 <end+12>      nop   \n"
        "   0x101013c <end+16>      nop   \n"
        "   0x1010140 <end+20>      nop   \n"
        "   0x1010144 <end+24>      nop   \n"
        "   0x1010148 <end+28>      nop   \n"
        "   0x101014c <end+32>      nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected

    # Now, ensure the `b` instruction is set correctly.
    gdb.execute("ni")

    instruction = pwndbg.aglib.disasm.disassembly.one_with_config()
    assert not instruction.is_conditional_jump
    assert instruction.is_unconditional_jump


EXIT_SYSCALL = Assembly(
    "qemu_aarch64_exit_syscall",
    f"""
{AARCH64_PREAMBLE}
{AARCH64_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_syscall_annotation(ctrl: Controller) -> None:
    """
    Validate that we have enriched syscalls correctly.
    """

    import gdb

    import pwndbg.aglib
    import pwndbg.aglib.disasm.disassembly
    import pwndbg.color

    await ctrl.launch(EXIT_SYSCALL)

    instructions = pwndbg.aglib.disasm.disassembly.near(
        address=pwndbg.aglib.regs.pc, forward_count=3, emulate=True
    )[0]
    future_syscall_ins = instructions[2]

    assert future_syscall_ins.syscall == 93
    assert future_syscall_ins.syscall_name == "exit"

    # Verify that it shows up in the output
    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>       mov    x0, #0            X0 => 0\n"
        "   0x1010124 <_start+4>     mov    x8, #0x5d         X8 => 0x5d\n"
        "   0x1010128 <_start+8>     svc    #0 <SYS_exit>\n"
        "   0x101012c <_start+12>    nop   \n"
        "   0x1010130 <_start+16>    nop   \n"
        "   0x1010134 <_start+20>    nop   \n"
        "   0x1010138 <_start+24>    nop   \n"
        "   0x101013c <_start+28>    nop   \n"
        "   0x1010140 <_start+32>    nop   \n"
        "   0x1010144 <_start+36>    nop   \n"
        "   0x1010148 <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected

    gdb.execute("stepuntilasm svc")

    # Both for emulation and non-emulation, ensure a syscall at current PC gets enriched
    instructions = (
        pwndbg.aglib.disasm.disassembly.emulate_one(),
        pwndbg.aglib.disasm.disassembly.no_emulate_one(),
    )

    for i in instructions:
        assert i.syscall == 93
        assert i.syscall_name == "exit"


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64_be")
async def test_aarch64_be_disassembly(ctrl: Controller) -> None:
    """
    Make sure disassembly of big-endian aarch64 is correct.
    aarch64 instructions are always little-endian. The endianness refers to memory/register data layout.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(EXIT_SYSCALL)

    # Verify that it shows up in the output
    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>       mov    x0, #0            X0 => 0\n"
        "   0x1010124 <_start+4>     mov    x8, #0x5d         X8 => 0x5d\n"
        "   0x1010128 <_start+8>     svc    #0 <SYS_exit>\n"
        "   0x101012c <_start+12>    nop   \n"
        "   0x1010130 <_start+16>    nop   \n"
        "   0x1010134 <_start+20>    nop   \n"
        "   0x1010138 <_start+24>    nop   \n"
        "   0x101013c <_start+28>    nop   \n"
        "   0x1010140 <_start+32>    nop   \n"
        "   0x1010144 <_start+36>    nop   \n"
        "   0x1010148 <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


CONDITIONAL_JUMPS = Assembly(
    "qemu_aarch64_conditional_jumps",
    f"""
{AARCH64_PREAMBLE}
mov x2, 0b1010
mov x3, 0

cbz x3, A
nop

A:
cbnz x2, B
nop

B:
tbz x2, #0, C
nop

C:
tbnz x2, #3, D
nop

D:
cmp x2, x3
b.eq E
nop

E:
b.ne F
nop

F:
{AARCH64_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_conditional_jump_output(ctrl: Controller) -> None:
    """
    Test that branches are resolved correctly, and make sure we have an annotation on the cmp instruction.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(CONDITIONAL_JUMPS)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>      mov    x2, #0xa     X2 => 0xa\n"
        "   0x1010124 <_start+4>    mov    x3, #0       X3 => 0\n"
        "   0x1010128 <_start+8>  ✔ cbz    x3, A                       <A>\n"
        "    ↓\n"
        "   0x1010130 <A>         ✔ cbnz   x2, B                       <B>\n"
        "    ↓\n"
        "   0x1010138 <B>         ✔ tbz    w2, #0, C                   <C>\n"
        "    ↓\n"
        "   0x1010140 <C>         ✔ tbnz   w2, #3, D                   <D>\n"
        "    ↓\n"
        "   0x1010148 <D>           cmp    x2, x3       0xa - 0x0     CPSR => 0x20000000 [ n z C v q pan il d a i f el sp ]\n"
        "   0x101014c <D+4>       ✘ b.eq   E                           <E>\n"
        " \n"
        "   0x1010150 <D+8>         nop   \n"
        "   0x1010154 <E>         ✔ b.ne   F                           <F>\n"
        "    ↓\n"
        "   0x101015c <F>           mov    x0, #0       X0 => 0\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_conditional_jumps(ctrl: Controller) -> None:
    """
    Uses the same assembly has above, but ensures that the underlying manual determinations of the branches
    are correct, which is important for non-emulation.
    """

    import gdb

    import pwndbg.aglib.disasm.disassembly
    from pwndbg.aglib.disasm.instruction import InstructionCondition

    await ctrl.launch(CONDITIONAL_JUMPS)

    gdb.execute("stepuntilasm cbz")
    ins = pwndbg.aglib.disasm.disassembly.one_with_config()

    assert ins.condition == InstructionCondition.TRUE

    gdb.execute("si")
    ins = pwndbg.aglib.disasm.disassembly.one_with_config()

    assert ins.condition == InstructionCondition.TRUE

    gdb.execute("si")
    ins = pwndbg.aglib.disasm.disassembly.one_with_config()

    assert ins.condition == InstructionCondition.TRUE

    gdb.execute("si")
    ins = pwndbg.aglib.disasm.disassembly.one_with_config()

    assert ins.condition == InstructionCondition.TRUE

    gdb.execute("si")
    gdb.execute("si")

    ins = pwndbg.aglib.disasm.disassembly.one_with_config()

    assert ins.condition == InstructionCondition.FALSE

    gdb.execute("si")
    gdb.execute("si")

    ins = pwndbg.aglib.disasm.disassembly.one_with_config()

    assert ins.condition == InstructionCondition.TRUE


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_conditional_jumps_no_emulate(ctrl: Controller) -> None:
    import gdb

    gdb.execute("set emulate off")
    await test_aarch64_conditional_jumps(ctrl)


AARCH64_BINARY_OPERATIONS = Assembly(
    "qemu_aarch64_binary_operations",
    f"""
{AARCH64_PREAMBLE}
mov x0, 7
mov x1, 563
add x2, x0, x1
sub x3, x1, x0
adds x2, x0, x1
subs x3, x1, x0
and x4, x0, x1
orr x5, x0, x1
eor x6, x0, x1
mul x10, x0, x1
udiv x11, x1, x0
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_binary_operations(ctrl: Controller) -> None:
    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_BINARY_OPERATIONS)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>       mov    x0, #7          X0 => 7\n"
        "   0x1010124 <_start+4>     mov    x1, #0x233      X1 => 0x233\n"
        "   0x1010128 <_start+8>     add    x2, x0, x1      X2 => 0x23a (0x7 + 0x233)\n"
        "   0x101012c <_start+12>    sub    x3, x1, x0      X3 => 0x22c (0x233 - 0x7)\n"
        "   0x1010130 <_start+16>    adds   x2, x0, x1      X2 => 0x23a (0x7 + 0x233)\n"
        "   0x1010134 <_start+20>    subs   x3, x1, x0      X3 => 0x22c (0x233 - 0x7)\n"
        "   0x1010138 <_start+24>    and    x4, x0, x1      X4 => 3 (0x7 & 0x233)\n"
        "   0x101013c <_start+28>    orr    x5, x0, x1      X5 => 0x237 (0x7 | 0x233)\n"
        "   0x1010140 <_start+32>    eor    x6, x0, x1      X6 => 0x234 (0x7 ^ 0x233)\n"
        "   0x1010144 <_start+36>    mul    x10, x0, x1     X10 => 0xf65 (0x7 * 0x233)\n"
        "   0x1010148 <_start+40>    udiv   x11, x1, x0     X11 => 0x50 (0x233 / 0x7)\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


# Nops are so that when we break at `stores`, the display doesn't have any previous instructions
AARCH64_STORES = Assembly(
    "qemu_aarch64_stores",
    f"""
{AARCH64_PREAMBLE}

ldr x0, =0x123456789ABCDEF0

nop
nop
nop
nop
nop
nop
nop
nop
nop

stores:
ldr x4, =value1
strb w0, [x4]

ldr x5, =value2
strh w0, [x5]

ldr x6, =value4
str w0, [x6]

ldr x7, =value8
str x0, [x7]

mov x8, 93
mov x0, 0
svc 0

    .data
value1: .byte 0
value2: .hword 0
value4: .word 0
value8: .quad 0

""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_store_instructions(ctrl: Controller) -> None:
    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_STORES)

    gdb.execute("b stores")
    gdb.execute("c")

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        "b► 0x1010180 <stores>       ldr    x4, stores+56     X4, [stores+56] => 0x10201d8 (value1) ◂— 0\n"
        "   0x1010184 <stores+4>     strb   w0, [x4]          [value1] <= 0xf0\n"
        "   0x1010188 <stores+8>     ldr    x5, stores+64     X5, [stores+64] => 0x10201d9 (value2) ◂— 0\n"
        "   0x101018c <stores+12>    strh   w0, [x5]          [value2] <= 0xdef0\n"
        "   0x1010190 <stores+16>    ldr    x6, stores+72     X6, [stores+72] => 0x10201db (value4) ◂— 0\n"
        "   0x1010194 <stores+20>    str    w0, [x6]          [value4] <= 0x9abcdef0\n"
        "   0x1010198 <stores+24>    ldr    x7, stores+80     X7, [stores+80] => 0x10201df (value8) ◂— 0\n"
        "   0x101019c <stores+28>    str    x0, [x7]          [value8] <= 0x123456789abcdef0\n"
        "   0x10101a0 <stores+32>    mov    x8, #0x5d         X8 => 0x5d\n"
        "   0x10101a4 <stores+36>    mov    x0, #0            X0 => 0\n"
        "   0x10101a8 <stores+40>    svc    #0 <SYS_exit>\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


AARCH64_LOADS = Assembly(
    "qemu_aarch64_loads",
    f"""
{AARCH64_PREAMBLE}


ldr x0, =0x123456789ABCDEF0
stores:
    ldr x4, =value1
    strb w0, [x4]

    ldr x5, =value2
    strh w0, [x5]

    ldr x6, =value4
    str w0, [x6]

    ldr x7, =value8
    str x0, [x7]

loads:

    ldrb w9, [x4]
    ldrsb w10, [x4]

    ldrh w12, [x5]
    ldrsh w13, [x5]

    ldr w15, [x6]
    ldrsw x16, [x6]

    ldr x18, [x6]

mov x8, 93
mov x0, 0
svc 0

    .data
value1: .byte 0
value2: .hword 0
value4: .word 0
value8: .quad 0
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_load_instructions(ctrl: Controller) -> None:
    """
    Test load operations, taking into account sign-extension.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_LOADS)

    gdb.execute("b loads")
    gdb.execute("c")

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        "b► 0x101017c <loads>       ldrb   w9, [x4]          W9, [value1] => 0xf0\n"
        "   0x1010180 <loads+4>     ldrsb  w10, [x4]         W10, [value1] => 0xfffffff0\n"
        "   0x1010184 <loads+8>     ldrh   w12, [x5]         W12, [value2] => 0xdef0\n"
        "   0x1010188 <loads+12>    ldrsh  w13, [x5]         W13, [value2] => 0xffffdef0\n"
        "   0x101018c <loads+16>    ldr    w15, [x6]         W15, [value4] => 0x9abcdef0\n"
        "   0x1010190 <loads+20>    ldrsw  x16, [x6]         X16, [value4] => 0xffffffff9abcdef0\n"
        "   0x1010194 <loads+24>    ldr    x18, [x6]         X18, [value4] => 0x9abcdef09abcdef0\n"
        "   0x1010198 <loads+28>    mov    x8, #0x5d         X8 => 0x5d\n"
        "   0x101019c <loads+32>    mov    x0, #0            X0 => 0\n"
        "   0x10101a0 <loads+36>    svc    #0 <SYS_exit>\n"
        "   0x10101a4 <loads+40>    udf    #0\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


CPSR_REGISTER_TEST = Assembly(
    "qemu_aarch64_cpsr_register_test",
    f"""
{AARCH64_PREAMBLE}

mov x19, #8
cmn x19, #8
b.ne exit

nop
nop
nop
nop
nop

end:
exit:
{AARCH64_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_write_cpsr_when_zero(ctrl: Controller) -> None:
    """
    The purpose of this test is to ensure we writing our CPSR register to the Unicorn emulator always.

    We have an optimization to not write registers with the value zero to the emulator. This conflicts with the flags register.
    The CPSR register, by default, has the Z bit enabled, so the value is not 0. In this test, we do a comparison that sets the bit off,
    making CPSR have the value of zero. If we don't write 0 to this register explicitly emulator, Unicorn will take the "default" value which has the Z bit enabled.
    And therefore, the branch will be mispredicted.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(CPSR_REGISTER_TEST)

    # Warm up the instruction cache so when we step forward, we remember the earlier instructions
    gdb.execute("context disasm")

    gdb.execute("si")
    gdb.execute("si")

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        "   0x1010120 <_start>      mov    x19, #8     X19 => 8\n"
        "   0x1010124 <_start+4>    cmn    x19, #8     8 + 8     CPSR => 0x0 [ n z c v q pan il d a i f el sp ]\n"
        " ► 0x1010128 <_start+8>  ✔ b.ne   exit                        <exit>\n"
        "    ↓\n"
        "   0x1010140 <exit>        mov    x0, #0            X0 => 0\n"
        "   0x1010144 <exit+4>      mov    x8, #0x5d         X8 => 0x5d\n"
        "   0x1010148 <exit+8>      svc    #0 <SYS_exit>\n"
        "   0x101014c <exit+12>     nop   \n"
        "   0x1010150 <exit+16>     nop   \n"
        "   0x1010154 <exit+20>     nop   \n"
        "   0x1010158 <exit+24>     nop   \n"
        "   0x101015c <exit+28>     nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


AARCH64_MEMORY_OPERAND_TEST = Assembly(
    "qemu_aarch64_memory_operand_test",
    rf"""
{AARCH64_PREAMBLE}

LDR X1, =msg
LDR W0, [X1], #4
LDR W0, [X1, #4]
MOV X3, #8
LDR W4, [X1, X3]
LDR W5, [X1, #-4]
MOV X6, #-4
LDR W7, [X1, X6]

exit:
{AARCH64_GRACEFUL_EXIT}

data:
.data
msg:
    .asciz "ABCDEFGHIJKLMNOPQRSTUVWXYZ!"
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_memory_operands(ctrl: Controller) -> None:
    """
    Testing LDR instructions with interseting operands:
    - LDR a constant into a register
    - Post-index offset
    - Pre-index with constant/register
    - Pre-index with negated constants/register
    - Include shifts
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_MEMORY_OPERAND_TEST)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010158 <_start>       ldr    x1, data          X1, [data] => 0x10201b0 (msg) ◂— 'ABCDEFGHIJKLMNOPQRSTUVWXYZ!'\n"
        "   0x101015c <_start+4>     ldr    w0, [x1], #4      W0, [msg] => 0x44434241\n"
        "   0x1010160 <_start+8>     ldr    w0, [x1, #4]      W0, [msg+8] => 0x4c4b4a49\n"
        "   0x1010164 <_start+12>    mov    x3, #8            X3 => 8\n"
        "   0x1010168 <_start+16>    ldr    w4, [x1, x3]      W4, [msg+12] => 0x504f4e4d\n"
        "   0x101016c <_start+20>    ldur   w5, [x1, #-4]     W5, [msg] => 0x44434241\n"
        "   0x1010170 <_start+24>    mov    x6, #-4           X6 => 0xfffffffffffffffc\n"
        "   0x1010174 <_start+28>    ldr    w7, [x1, x6]      W7, [msg] => 0x44434241\n"
        "   0x1010178 <exit>         mov    x0, #0            X0 => 0\n"
        "   0x101017c <exit+4>       mov    x8, #0x5d         X8 => 0x5d\n"
        "   0x1010180 <exit+8>       svc    #0 <SYS_exit>\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


AARCH64_SHIFTS_AND_EXTENDS = Assembly(
    "qemu_aarch64_shifts_and_extends",
    f"""
{AARCH64_PREAMBLE}

mov X1, 1
mov X3, 8
ADD X0, X1, X1, LSL 2
ADD X0, X1, X3, LSR 2

MOV W2, 0xFFFFFFFF
ADD X0, X1, W2, SXTB
ADD X0, X1, W2, UXTB

ADD X0, X1, X2, ASR 2
ORR X0, xzr, X1, ror #2

SXTB X2, w2
ADD X0, X1, X2, ASR 2
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_shifts_and_extends(ctrl: Controller) -> None:
    """
    Ensure our logic in register shifts + extends are working correctly
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_SHIFTS_AND_EXTENDS)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>       mov    x1, #1                  X1 => 1\n"
        "   0x1010124 <_start+4>     mov    x3, #8                  X3 => 8\n"
        "   0x1010128 <_start+8>     add    x0, x1, x1, lsl #2      X0 => 5 (1 + 4)\n"
        "   0x101012c <_start+12>    add    x0, x1, x3, lsr #2      X0 => 3 (1 + 2)\n"
        "   0x1010130 <_start+16>    mov    w2, #-1                 W2 => 0xffffffff\n"
        "   0x1010134 <_start+20>    add    x0, x1, w2, sxtb        X0 => 0 (0x1 + 0xffffffffffffffff)\n"
        "   0x1010138 <_start+24>    add    x0, x1, w2, uxtb        X0 => 0x100 (0x1 + 0xff)\n"
        "   0x101013c <_start+28>    add    x0, x1, x2, asr #2      X0 => 0x40000000 (0x1 + 0x3fffffff)\n"
        "   0x1010140 <_start+32>    orr    x0, xzr, x1, ror #2     X0 => 0x4000000000000000 (0x0 | 0x4000000000000000)\n"
        "   0x1010144 <_start+36>    sxtb   x2, w2\n"
        "   0x1010148 <_start+40>    add    x0, x1, x2, asr #2      X0 => 0 (0x1 + 0xffffffffffffffff)\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


AARCH64_MEMORY_OPERAND_SHIFT = Assembly(
    "qemu_aarch64_memory_operand_shift",
    rf"""
{AARCH64_PREAMBLE}
LDR x2, =msg
ADD x2,x2,16
MOV w3, 0xffffffff
ldr x1, [x2, w3, sxtw]
ldr x1, [x2, w3, sxtw 3]
nop
.data
msg:
    .asciz "ABCDEFGHIJKLMNOPQRSTUVWXYZ!"
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_shifts_and_extends_in_memory_operands(ctrl: Controller) -> None:
    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_MEMORY_OPERAND_SHIFT)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010158 <_start>       ldr    x2, _start+24             X2, [_start+24] => 0x1020178 (msg) ◂— 'ABCDEFGHIJKLMNOPQRSTUVWXYZ!'\n"
        "   0x101015c <_start+4>     add    x2, x2, #0x10             X2 => 0x1020188 (msg+16) (0x1020178 + 0x10)\n"
        "   0x1010160 <_start+8>     mov    w3, #-1                   W3 => 0xffffffff\n"
        "   0x1010164 <_start+12>    ldr    x1, [x2, w3, sxtw]        X1, [msg+15] => 0x5756555453525150 ('PQRSTUVW')\n"
        "   0x1010168 <_start+16>    ldr    x1, [x2, w3, sxtw #3]     X1, [msg+8] => 0x504f4e4d4c4b4a49 ('IJKLMNOP')\n"
        "   0x101016c <_start+20>    nop   \n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


AARCH64_SHIFT_INSTRUCTIONS = Assembly(
    "qemu_aarch64_shift_instructions",
    f"""
{AARCH64_PREAMBLE}

MOV x0, #3
MOV x1, #0xF000
MOV x2, #0x1234
LSR x3, x1, #4
LSR x4, x1, x0
LSL x5, x4, #4
LSL x6, x4, x2
ASR x6, x4, #4
ASR x6, x4, x0
ROR x6, x4, #4
ROR x6, x4, x0
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_shift_instructions(ctrl: Controller) -> None:
    """
    Test annotations for shift instructions - the format of these has changed between Capstone versions.
    Special attention is paid to the shift-by-register amount
    - https://github.com/capstone-engine/capstone/issues/2631
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_SHIFT_INSTRUCTIONS)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>       mov    x0, #3          X0 => 3\n"
        "   0x1010124 <_start+4>     mov    x1, #0xf000     X1 => 0xf000\n"
        "   0x1010128 <_start+8>     mov    x2, #0x1234     X2 => 0x1234\n"
        "   0x101012c <_start+12>    lsr    x3, x1, #4      X3 => 0xf00 (0xf000 >> 0x4)\n"
        "   0x1010130 <_start+16>    lsr    x4, x1, x0      X4 => 0x1e00\n"
        "   0x1010134 <_start+20>    lsl    x5, x4, #4      X5 => 0x1e000 (0x1e00 << 0x4)\n"
        "   0x1010138 <_start+24>    lsl    x6, x4, x2      X6 => 0xe000000000000000\n"
        "   0x101013c <_start+28>    asr    x6, x4, #4      X6 => 0x1e0 (0x1e00 >>s 0x4)\n"
        "   0x1010140 <_start+32>    asr    x6, x4, x0      X6 => 0x3c0\n"
        "   0x1010144 <_start+36>    ror    x6, x4, #4      X6 => 0x1e0 (0x1e00 >>r 0x4)\n"
        "   0x1010148 <_start+40>    ror    x6, x4, x0      X6 => 0x3c0\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


AARCH64_BANNED_INSTRUCTION = Assembly(
    "qemu_aarch64_banned_instruction",
    f"""
{AARCH64_PREAMBLE}
mrs x3, TPIDR_EL0
add x2,x3,x4
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_banned_instructions(ctrl: Controller) -> None:
    """
    Certain instructions cannot be emulated, since they depend on coprocessors that Unicorn doesn't support,
    or system registers that we cannot reliably know the values of.

    This test ensures that we stop emulation in those cases.

    This means that the "add" instruction should show no annotation,
    since our emulation should have stopped meaning we cannot reason about that instruction.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_BANNED_INSTRUCTION)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>       mrs    x3, TPIDR_EL0\n"
        "   0x1010124 <_start+4>     add    x2, x3, x4\n"
        "   0x1010128 <_start+8>     nop   \n"
        "   0x101012c <_start+12>    nop   \n"
        "   0x1010130 <_start+16>    nop   \n"
        "   0x1010134 <_start+20>    nop   \n"
        "   0x1010138 <_start+24>    nop   \n"
        "   0x101013c <_start+28>    nop   \n"
        "   0x1010140 <_start+32>    nop   \n"
        "   0x1010144 <_start+36>    nop   \n"
        "   0x1010148 <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


AARCH64_CROSS_ARCH_PATCH_INSTRUCTIONS = Assembly(
    "qemu_aarch64_cross_arch_patch_instructions",
    f"""
{AARCH64_PREAMBLE}
{AARCH64_GRACEFUL_EXIT}
""",
)


@pytest.mark.xfail(
    reason="qemu-user 8.2.2 (version on Ubuntu24.04) does not support GDB writing to memory. This succeeds on newer versions of qemu. Remove the xfail when qemu is upgraded."
)
@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_cross_arch_patch(ctrl: Controller) -> None:
    """
    Make sure the `patch` command, which delegates to Zig to compile, works
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(AARCH64_CROSS_ARCH_PATCH_INSTRUCTIONS)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected_before = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>       mov    x0, #0            X0 => 0\n"
        "   0x1010124 <_start+4>     mov    x8, #0x5d         X8 => 0x5d\n"
        "   0x1010128 <_start+8>     svc    #0 <SYS_exit>\n"
        "   0x101012c <_start+12>    nop   \n"
        "   0x1010130 <_start+16>    nop   \n"
        "   0x1010134 <_start+20>    nop   \n"
        "   0x1010138 <_start+24>    nop   \n"
        "   0x101013c <_start+28>    nop   \n"
        "   0x1010140 <_start+32>    nop   \n"
        "   0x1010144 <_start+36>    nop   \n"
        "   0x1010148 <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected_before

    gdb.execute('patch $pc "nop; nop; nop"')

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected_after = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────────[ DISASM / aarch64 / set emulate on ]──────────────────────\n"
        " ► 0x1010120 <_start>       nop   \n"
        "   0x1010124 <_start+4>     nop   \n"
        "   0x1010128 <_start+8>     nop   \n"
        "   0x101012c <_start+12>    nop   \n"
        "   0x1010130 <_start+16>    nop   \n"
        "   0x1010134 <_start+20>    nop   \n"
        "   0x1010138 <_start+24>    nop   \n"
        "   0x101013c <_start+28>    nop   \n"
        "   0x1010140 <_start+32>    nop   \n"
        "   0x1010144 <_start+36>    nop   \n"
        "   0x1010148 <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected_after


REFERENCE_BINARY = bins.qemu_reference_aarch64


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_reference(ctrl: Controller) -> None:
    import gdb

    import pwndbg.aglib.symbol

    await ctrl.launch(REFERENCE_BINARY)
    gdb.execute("break *main")
    assert pwndbg.aglib.symbol.lookup_symbol("main") is not None
    gdb.execute("continue")

    # verify call argument are enriched
    gdb.execute("stepuntilasm bl")
    assembly = gdb.execute("emulate", to_string=True)
    assert "'Not enough args'" in assembly

    gdb.execute("argv", to_string=True)
    assert gdb.execute("argc", to_string=True).strip() == "1"
    gdb.execute("auxv", to_string=True)
    assert (
        gdb.execute("cpsr", to_string=True, from_tty=False).strip()
        == "cpsr 0x60000000 [ n Z C v q pan il d a i f el sp ]"
    )


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_memory_read_error_handling(ctrl: Controller) -> None:
    """
    This test ensures that memory access errors are correctly handled and partial reads
    are attempted when possible. Specifically, it tests that the function can handle
    memory access failures at different address ranges and report the correct result.
    """

    import pwndbg
    import pwndbg.aglib.vmmap
    import pwndbg.dbg_mod

    await ctrl.launch(SIMPLE_FUNCTION)

    # Find the first memory page where there is a gap after it
    stack_end_addr = -1
    page_prev = None
    for page in pwndbg.aglib.vmmap.get_memory_map().ranges():
        if page_prev is not None and page_prev.end != page.start:
            stack_end_addr = page_prev.end
            break
        page_prev = page

    assert stack_end_addr != -1, "Failed to find a memory page followed by a gap"

    result = pwndbg.dbg.selected_inferior().read_memory(stack_end_addr - 0xFF, 0xFF, partial=False)
    assert len(result) == 0xFF, f"Expected 0xff bytes, but got {len(result)}"

    try:
        pwndbg.dbg.selected_inferior().read_memory(stack_end_addr - 0xFE, 0xFF, partial=False)
        assert False, "Expected Error due to inaccessible memory address."
    except pwndbg.dbg_mod.DebuggerError:
        pass

    result = pwndbg.dbg.selected_inferior().read_memory(stack_end_addr - 0xFF, 0xFF, partial=True)
    assert len(result) == 0xFF, f"Expected 0xff bytes, but got {len(result)}"

    result = pwndbg.dbg.selected_inferior().read_memory(stack_end_addr - 0x10, 0xFF, partial=True)
    assert len(result) == 0x10, f"Expected 0x10 bytes, but got {len(result)}"

    result = pwndbg.dbg.selected_inferior().read_memory(stack_end_addr - 0x2, 0xFF, partial=True)
    assert len(result) == 0x2, f"Expected 0x2 bytes, but got {len(result)}"

    result = pwndbg.dbg.selected_inferior().read_memory(stack_end_addr - 0x1, 0xFF, partial=True)
    assert len(result) == 0x1, f"Expected 0x1 byte, but got {len(result)}"

    # make sure there is no exception when partial=True
    result = pwndbg.dbg.selected_inferior().read_memory(stack_end_addr - 0x0, 0xFF, partial=True)
    assert len(result) == 0


AARCH64_CANARY = Assembly(
    "qemu_aarch64_canary",
    f"""
{AARCH64_PREAMBLE}
    adrp x0, __stack_chk_guard
    ldr x0, [x0, :lo12:__stack_chk_guard]
    str x0, [sp, #-16]!
    nop
check:
    nop
{AARCH64_GRACEFUL_EXIT}

.data
.balign 8
.globl __stack_chk_guard
__stack_chk_guard:
    .quad 0x1122334455667700
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="aarch64")
async def test_aarch64_canary(ctrl: Controller) -> None:
    """
    On aarch64 the canary lives in the global __stack_chk_guard, not in TLS.
    """

    import gdb

    import pwndbg.aglib.memory
    import pwndbg.aglib.symbol
    import pwndbg.color

    await ctrl.launch(AARCH64_CANARY)

    gdb.execute("b check")
    gdb.execute("c")

    guard_addr = pwndbg.aglib.symbol.lookup_symbol_addr("__stack_chk_guard")
    assert guard_addr is not None
    assert pwndbg.aglib.memory.read_pointer_width(guard_addr) == 0x1122334455667700

    out = pwndbg.color.strip(gdb.execute("canary", to_string=True))
    assert f"__stack_chk_guard @ {guard_addr:#x}" in out
    assert "Canary     = 0x1122334455667700" in out
    assert "Found valid canary" in out
