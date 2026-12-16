from __future__ import annotations

import pytest

from testsnew.binaries import Assembly
from testsnew.debugger import Controller

# The legacy QEMU fixtures rendered context only when the test requested it.
pytestmark = pytest.mark.usefixtures("manual_context")

ARM_PREAMBLE = """
.text
.globl _start
_start:
"""

ARM_GRACEFUL_EXIT = """
mov r0, 0
mov r7, 0xf8
swi #0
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

ARM_BRANCHES = Assembly(
    "qemu_arm_branches",
    f"""
{ARM_PREAMBLE}
mov r2, #5
mov r1, #10
cmp r0, r1
bne not_equal
nop
nop
not_equal:
    mov r3, #1
    cmp r1, r3
    bgt greater
nop
nop
greater:
    cmp r3, r1
    bls end
nop
nop
end:
{ARM_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_simple_branch(ctrl: Controller) -> None:
    """
    Simple test to ensure branches are being followed correctly and that they are remembered when stepping past them
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_BRANCHES)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>         mov    r2, #5       R2 => 5\n"
        "   0x200b8 <_start+4>       mov    r1, #0xa     R1 => 0xa\n"
        "   0x200bc <_start+8>       cmp    r0, r1       0x0 - 0xa     CPSR => 0x80000010 [ N z c v q j t e a i f ]\n"
        "   0x200c0 <_start+12>    ✔ bne    not_equal                   <not_equal>\n"
        "    ↓\n"
        "   0x200cc <not_equal>      mov    r3, #1       R3 => 1\n"
        "   0x200d0 <not_equal+4>    cmp    r1, r3       0xa - 0x1     CPSR => 0x20000010 [ n z C v q j t e a i f ]\n"
        "   0x200d4 <not_equal+8>  ✔ bgt    greater                     <greater>\n"
        "    ↓\n"
        "   0x200e0 <greater>        cmp    r3, r1       0x1 - 0xa     CPSR => 0x80000010 [ N z c v q j t e a i f ]\n"
        "   0x200e4 <greater+4>    ✔ bls    end                         <end>\n"
        "    ↓\n"
        "   0x200f0 <end>            mov    r0, #0        R0 => 0\n"
        "   0x200f4 <end+4>          mov    r7, #0xf8     R7 => 0xf8\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected

    gdb.execute("si 8")

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        "   0x200c0 <_start+12>    ✔ bne    not_equal                   <not_equal>\n"
        "    ↓\n"
        "   0x200cc <not_equal>      mov    r3, #1       R3 => 1\n"
        "   0x200d0 <not_equal+4>    cmp    r1, r3       0xa - 0x1     CPSR => 0x20000010 [ n z C v q j t e a i f ]\n"
        "   0x200d4 <not_equal+8>  ✔ bgt    greater                     <greater>\n"
        "    ↓\n"
        "   0x200e0 <greater>        cmp    r3, r1       0x1 - 0xa     CPSR => 0x80000010 [ N z c v q j t e a i f ]\n"
        " ► 0x200e4 <greater+4>    ✔ bls    end                         <end>\n"
        "    ↓\n"
        "   0x200f0 <end>            mov    r0, #0                  R0 => 0\n"
        "   0x200f4 <end+4>          mov    r7, #0xf8               R7 => 0xf8\n"
        "   0x200f8 <end+8>          svc    #0 <SYS_exit_group>\n"
        "   0x200fc <end+12>         nop   \n"
        "   0x20100 <end+16>         nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_INTERWORKING_BRANCH = Assembly(
    "qemu_arm_interworking_branch",
    f"""
{ARM_PREAMBLE}
add r0, pc, #1
bx r0

.THUMB
mov r2, #4
add r2, r2, r0

end:
{ARM_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_interworking_branch(ctrl: Controller) -> None:
    """
    This test checks that we properly recognize a transition from Arm to Thumb mode.
    This requires Capstone to be synced with Unicorn, and for Unicorn to properly execute Thumb instructions.

    The code starts in Arm mode, then transitions to Thumb mode.
    If this breaks, it is likely that something has stopped Unicorn from correctly running Thumb mode instructions.

    Additionally, the lowest bit of the target must always be 0 - although interworking branches that transition to Thumb mode
    appear to write a 1 to the lowest bit, in the hardware the bit is directed to the Thumb bit in the CPSR flags register.
    See: https://github.com/pwndbg/pwndbg/pull/2292
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_INTERWORKING_BRANCH)

    dis_0 = gdb.execute("context disasm", to_string=True)
    dis_0 = pwndbg.color.strip(dis_0)

    expected_0 = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>       add    r0, pc, #1     R0 => 0x200bd (_start+9) (0x200bc + 0x1)\n"
        "   0x200b8 <_start+4>     bx     r0                          <_start+8>\n"
        "    ↓\n"
        "   0x200bc <_start+8>     mov.w  r2, #4                  R2 => 4\n"
        "   0x200c0 <_start+12>    add    r2, r0                  R2 => 0x200c1 (_start+13) (0x4 + 0x200bd)\n"
        "   0x200c2 <end>          mov.w  r0, #0                  R0 => 0\n"
        "   0x200c6 <end+4>        mov.w  r7, #0xf8               R7 => 0xf8\n"
        "   0x200ca <end+8>        svc    #0 <SYS_exit_group>\n"
        "   0x200cc <end+10>       nop   \n"
        "   0x200ce <end+12>       nop   \n"
        "   0x200d0 <end+14>       nop   \n"
        "   0x200d2 <end+16>       nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_0 == expected_0

    # Make sure the transition is remembered

    gdb.execute("si 2")

    dis_1 = gdb.execute("context disasm", to_string=True)
    dis_1 = pwndbg.color.strip(dis_1)

    expected_1 = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────[ DISASM / arm / thumb mode / set emulate on ]─────────────────\n"
        "   0x200b4 <_start>       add    r0, pc, #1     R0 => 0x200bd (_start+9) (0x200bc + 0x1)\n"
        "   0x200b8 <_start+4>     bx     r0                          <_start+8>\n"
        "    ↓\n"
        " ► 0x200bc <_start+8>     mov.w  r2, #4                  R2 => 4\n"
        "   0x200c0 <_start+12>    add    r2, r0                  R2 => 0x200c1 (_start+13) (0x4 + 0x200bd)\n"
        "   0x200c2 <end>          mov.w  r0, #0                  R0 => 0\n"
        "   0x200c6 <end+4>        mov.w  r7, #0xf8               R7 => 0xf8\n"
        "   0x200ca <end+8>        svc    #0 <SYS_exit_group>\n"
        "   0x200cc <end+10>       nop   \n"
        "   0x200ce <end+12>       nop   \n"
        "   0x200d0 <end+14>       nop   \n"
        "   0x200d2 <end+16>       nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_1 == expected_1


ARM_IMPLICIT_BRANCH = Assembly(
    "qemu_arm_implicit_branch",
    f"""
{ARM_PREAMBLE}
ldr     R1, =_target
ADD PC, R1, #1

nop

.THUMB
_target:
mov r1, #2
mov r2, #4
mov r6, #3
add r1, r2, r3
sub r4, r5, r6
orr r6, r6, r5
and r2, r2, r5
eor r1, r2, r1
lsr r3, #4
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_implicit_branch(ctrl: Controller) -> None:
    """
    In Arm, many general-purpose instructions can target the PC as the destination register, particularly while changing between Arm/Thumb mode

    For example, the `add` and `sub` instructions can be used to directory write to the PC, forming a branch.

    This test contains a "add" instruction that causes the PC to change. We want there to be a <target> displayed, and a space after it in the disasm
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_IMPLICIT_BRANCH)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>        ldr    r1, [pc, #0x28]     R1, [_target+36] => 0x200c0 (_target) ◂— 0x102f04f\n"
        "   0x200b8 <_start+4>      add    pc, r1, #1                  <_target>\n"
        "    ↓\n"
        "   0x200c0 <_target>       mov.w  r1, #2              R1 => 2\n"
        "   0x200c4 <_target+4>     mov.w  r2, #4              R2 => 4\n"
        "   0x200c8 <_target+8>     mov.w  r6, #3              R6 => 3\n"
        "   0x200cc <_target+12>    add.w  r1, r2, r3          R1 => 4 (4 + 0)\n"
        "   0x200d0 <_target+16>    sub.w  r4, r5, r6          R4 => 0xfffffffd (0 - 3)\n"
        "   0x200d4 <_target+20>    orr.w  r6, r6, r5          R6 => 3 (3 | 0)\n"
        "   0x200d8 <_target+24>    and.w  r2, r2, r5          R2 => 0 (4 & 0)\n"
        "   0x200dc <_target+28>    eor.w  r1, r2, r1          R1 => 4 (0 ^ 4)\n"
        "   0x200e0 <_target+32>    lsr.w  r3, r3, #4          R3 => 0 (0 >> 4)\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_IMPLICIT_BRANCH_NEXT_INSTRUCTION = Assembly(
    "qemu_arm_implicit_branch_next_instruction",
    f"""
{ARM_PREAMBLE}
ldr     R1, =_target
ADD PC, R1, #1

.THUMB
_target:
add r1, r2, r3
add r1, r2, r3
add r1, r2, r3
add r1, r2, r3
add r1, r2, r3
add r1, r2, r3
add r1, r2, r3
add r1, r2, r3
add r1, r2, r3
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_implicit_branch_next_instruction(ctrl: Controller) -> None:
    """
    This is near identical to the test above, with a minor change that makes it tricky.

    The branch target of the add instruction is the next instruction in memory. This requires special detection for this case, as we typically
    detect branches based on the "next pc" being NOT the address of the next instruction in memory.

    Seeing something like this is very typical while interworking
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_IMPLICIT_BRANCH_NEXT_INSTRUCTION)
    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>        ldr    r1, [pc, #0x24]     R1, [_target+36] => 0x200bc (_target) ◂— 0x103eb02\n"
        "   0x200b8 <_start+4>      add    pc, r1, #1                  <_target>\n"
        "    ↓\n"
        "   0x200bc <_target>       add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "   0x200c0 <_target+4>     add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "   0x200c4 <_target+8>     add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "   0x200c8 <_target+12>    add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "   0x200cc <_target+16>    add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "   0x200d0 <_target+20>    add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "   0x200d4 <_target+24>    add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "   0x200d8 <_target+28>    add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "   0x200dc <_target+32>    add.w  r1, r2, r3          R1 => 0 (0 + 0)\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_LDR_TO_PC = Assembly(
    "qemu_arm_ldr_to_pc",
    f"""
{ARM_PREAMBLE}

ldr    pc, =end
nop

end:
{ARM_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_implicit_branch_ldr(ctrl: Controller) -> None:
    """
    Like the previous test, but using the LDR instruction to load a value into the PC.

    These are very common as PLT trampolines:
        ldr    pc, [ip, #0xbf4]!           <printf>
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_LDR_TO_PC)
    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>    ldr    pc, [pc, #0x30]             <end>\n"
        "    ↓\n"
        "   0x200bc <end>       mov    r0, #0                  R0 => 0\n"
        "   0x200c0 <end+4>     mov    r7, #0xf8               R7 => 0xf8\n"
        "   0x200c4 <end+8>     svc    #0 <SYS_exit_group>\n"
        "   0x200c8 <end+12>    nop   \n"
        "   0x200cc <end+16>    nop   \n"
        "   0x200d0 <end+20>    nop   \n"
        "   0x200d4 <end+24>    nop   \n"
        "   0x200d8 <end+28>    nop   \n"
        "   0x200dc <end+32>    nop   \n"
        "   0x200e0 <end+36>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected

    gdb.execute("si")

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        "   0x200b4 <_start>    ldr    pc, [pc, #0x30]             <end>\n"
        "    ↓\n"
        " ► 0x200bc <end>       mov    r0, #0                  R0 => 0\n"
        "   0x200c0 <end+4>     mov    r7, #0xf8               R7 => 0xf8\n"
        "   0x200c4 <end+8>     svc    #0 <SYS_exit_group>\n"
        "   0x200c8 <end+12>    nop   \n"
        "   0x200cc <end+16>    nop   \n"
        "   0x200d0 <end+20>    nop   \n"
        "   0x200d4 <end+24>    nop   \n"
        "   0x200d8 <end+28>    nop   \n"
        "   0x200dc <end+32>    nop   \n"
        "   0x200e0 <end+36>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_mode_banner(ctrl: Controller) -> None:
    """
    Makes sure that we detect Arm mode correctly in the banner
    """

    import gdb

    await ctrl.launch(ARM_INTERWORKING_BRANCH)

    out = gdb.execute("context disasm", to_string=True).split("\n")

    assert (
        out[1] == "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────"
    )

    gdb.execute("si 2")

    out = gdb.execute("context disasm", to_string=True).split("\n")

    assert (
        out[1] == "─────────────────[ DISASM / arm / thumb mode / set emulate on ]─────────────────"
    )


ARM_STACK_CRASH = Assembly(
    "qemu_arm_stack_crash",
    f"""
{ARM_PREAMBLE}
mov r0, #4
mov r1, #3
add r2, r0, r1
sub r3, r2, #2
push {{r3}}
pop {{r4}}
mul r4, r2, r1
add r4, r4, #1
end:
{ARM_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_stack_pointer_check(ctrl: Controller) -> None:
    """
    This tests runs a small program that has an access to the stack in the middle.

    We are testing to ensure that Unicorn does not crash on this access to the stack pointer (the pop instruction).
    If the emulator registers are not instantiated in the correct order (CPSR is written AFTER stack pointer),
    the stack pointer will be reset to zero due to banked registers: https://github.com/unicorn-engine/unicorn/issues/1984

    If this test fails (annotations after the str/pop don't show), it likely means that the stack pointer has the incorrect value.

    See also: https://github.com/pwndbg/pwndbg/pull/2337
    """

    import gdb

    import pwndbg.aglib
    import pwndbg.color

    await ctrl.launch(ARM_STACK_CRASH)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    sp = pwndbg.aglib.regs.sp
    assert sp

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>       mov    r0, #4                  R0 => 4\n"
        "   0x200b8 <_start+4>     mov    r1, #3                  R1 => 3\n"
        "   0x200bc <_start+8>     add    r2, r0, r1              R2 => 7 (4 + 3)\n"
        "   0x200c0 <_start+12>    sub    r3, r2, #2              R3 => 5 (7 - 2)\n"
        f"   0x200c4 <_start+16>    str    r3, [sp, #-4]!          [{hex(sp - 4)}] <= 5\n"
        "   0x200c8 <_start+20>    pop    {r4}\n"
        "   0x200cc <_start+24>    mul    r4, r2, r1              R4 => 0x15 (7 * 3)\n"
        "   0x200d0 <_start+28>    add    r4, r4, #1              R4 => 0x16 (0x15 + 0x1)\n"
        "   0x200d4 <end>          mov    r0, #0                  R0 => 0\n"
        "   0x200d8 <end+4>        mov    r7, #0xf8               R7 => 0xf8\n"
        "   0x200dc <end+8>        svc    #0 <SYS_exit_group>\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_CMP = Assembly(
    "qemu_arm_cmp",
    f"""
{ARM_PREAMBLE}
mov r0, #5
mov r1, #5
cmp r0, r1
beq end
nop
nop
nop
end:
{ARM_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_cmp_instructions(ctrl: Controller) -> None:
    import gdb

    await ctrl.launch(ARM_CMP)
    dis = gdb.execute("context disasm", to_string=True)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>       mov    r0, #5     R0 => 5\n"
        "   0x200b8 <_start+4>     mov    r1, #5     R1 => 5\n"
        "   0x200bc <_start+8>     cmp    r0, r1     5 - 5     CPSR => 0x60000010 [ n Z C v q j t e a i f ]\n"
        "   0x200c0 <_start+12>  ✔ beq    end                         <end>\n"
        "    ↓\n"
        "   0x200d0 <end>          mov    r0, #0                  R0 => 0\n"
        "   0x200d4 <end+4>        mov    r7, #0xf8               R7 => 0xf8\n"
        "   0x200d8 <end+8>        svc    #0 <SYS_exit_group>\n"
        "   0x200dc <end+12>       nop   \n"
        "   0x200e0 <end+16>       nop   \n"
        "   0x200e4 <end+20>       nop   \n"
        "   0x200e8 <end+24>       nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_BRANCH_AND_LINK = Assembly(
    "qemu_arm_branch_and_link",
    f"""
{ARM_PREAMBLE}
nop
bl func
nop
nop

end:
{ARM_GRACEFUL_EXIT}

nop
nop
nop
nop

func:
mov r0, #0
bx lr
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_call_instructions(ctrl: Controller) -> None:
    """
    This test ensures that "call" instructions in Arm do not get unrolled.

    This means the `branch-and-link` instruction, `bl`
    """

    import gdb

    await ctrl.launch(ARM_BRANCH_AND_LINK)

    dis = gdb.execute("context disasm", to_string=True)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>       nop   \n"
        "   0x200b8 <_start+4>     bl     func                        <func>\n"
        " \n"
        "   0x200bc <_start+8>     nop   \n"
        "   0x200c0 <_start+12>    nop   \n"
        "   0x200c4 <end>          mov    r0, #0        R0 => 0\n"
        "   0x200c8 <end+4>        mov    r7, #0xf8     R7 => 0xf8\n"
        "   0x200cc <end+8>        svc    #0\n"
        "   0x200d0 <end+12>       nop   \n"
        "   0x200d4 <end+16>       nop   \n"
        "   0x200d8 <end+20>       nop   \n"
        "   0x200dc <end+24>       nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_STORE = Assembly(
    "qemu_arm_store",
    f"""
{ARM_PREAMBLE}
ldr r0, =value1
ldr r1, =0x87654321
ldr r2, =0x12345678

str r1, [r0]
strex r3, r2, [r0]
str r1, [r0], #1
add r0, r1
nop
nop
nop
nop
nop
{ARM_GRACEFUL_EXIT}

    .data
value1:
    .word 0x0
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_exclusive_store(ctrl: Controller) -> None:
    """
    This tests that we properly handle both stores, exclusive stores, and store with post-indexing
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_STORE)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200d4 <_start>       ldr    r0, [pc, #0x58]     R0, [_start+96] => 0x30140 (value1) ◂— 0\n"
        "   0x200d8 <_start+4>     ldr    r1, [pc, #0x58]     R1, [_start+100] => 0x87654321\n"
        "   0x200dc <_start+8>     ldr    r2, [pc, #0x58]     R2, [_start+104] => 0x12345678\n"
        "   0x200e0 <_start+12>    str    r1, [r0]            [value1] <= 0x87654321\n"
        "   0x200e4 <_start+16>    strex  r3, r2, [r0]        [value1] <= 0x12345678\n"
        "   0x200e8 <_start+20>    str    r1, [r0], #1        [value1] <= 0x87654321\n"
        "   0x200ec <_start+24>    add    r0, r0, r1          R0 => 0x87684462 (0x30141 + 0x87654321)\n"
        "   0x200f0 <_start+28>    nop   \n"
        "   0x200f4 <_start+32>    nop   \n"
        "   0x200f8 <_start+36>    nop   \n"
        "   0x200fc <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_SHIFTS = Assembly(
    "qemu_arm_shifts",
    f"""
{ARM_PREAMBLE}
MOV r0, #3
MOV r1, #0xF000
MOV r2, #0x1234
LSR r3, r1, #4
LSR r4, r1, r0
LSL r5, r4, #4
LSL r6, r4, r2
ASR r6, r4, #4
ASR r6, r4, r0
ROR r6, r4, #4
ROR r6, r4, r0
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_logical_shifts(ctrl: Controller) -> None:
    """
    Shifts have a different underlying Capstone representation if it's an constant or a register offset.
    This test ensures we handle both cases.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_SHIFTS)
    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>       mov    r0, #3          R0 => 3\n"
        "   0x200b8 <_start+4>     mov    r1, #0xf000     R1 => 0xf000\n"
        "   0x200bc <_start+8>     movw   r2, #0x1234     R2 => 0x1234\n"
        "   0x200c0 <_start+12>    lsr    r3, r1, #4      R3 => 0xf00 (0xf000 >> 0x4)\n"
        "   0x200c4 <_start+16>    lsr    r4, r1, r0      R4 => 0x1e00 (0xf000 >> 0x3)\n"
        "   0x200c8 <_start+20>    lsl    r5, r4, #4      R5 => 0x1e000 (0x1e00 << 0x4)\n"
        "   0x200cc <_start+24>    lsl    r6, r4, r2      R6 => 0 (0x1e00 << 0x1234)\n"
        "   0x200d0 <_start+28>    asr    r6, r4, #4      R6 => 0x1e0 (0x1e00 >>s 0x4)\n"
        "   0x200d4 <_start+32>    asr    r6, r4, r0      R6 => 0x3c0 (0x1e00 >>s 0x3)\n"
        "   0x200d8 <_start+36>    ror    r6, r4, #4      R6 => 0x1e0 (0x1e00 >>r 0x4)\n"
        "   0x200dc <_start+40>    ror    r6, r4, r0      R6 => 0x3c0 (0x1e00 >>r 0x3)\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


NEGATIVE_DISPONENTS = Assembly(
    "qemu_arm_negative_disponents",
    rf"""
{ARM_PREAMBLE}
LDR r1, =msg
ADD r1, 4
LDR r0, [r1, #-4]
nop
nop
nop
nop
nop
nop
nop
nop


.data
msg:
    .asciz "ABCDEFGHIJKLMNOPQRSTUVWXYZ!"
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_negative_disponent(ctrl: Controller) -> None:
    """
    Negative disponents are now represented by a positive offset and a flag that indicates it should be subtracted.
    This representation changed in CapstoneV6
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(NEGATIVE_DISPONENTS)
    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200d4 <_start>       ldr    r1, [pc, #0x24]     R1, [_start+44] => 0x30104 (msg) ◂— 'ABCDEFGHIJKLMNOPQRSTUVWXYZ!'\n"
        "   0x200d8 <_start+4>     add    r1, r1, #4          R1 => 0x30108 (msg+4) (0x30104 + 0x4)\n"
        "   0x200dc <_start+8>     ldr    r0, [r1, #-4]       R0, [msg] => 0x44434241 ('ABCD')\n"
        "   0x200e0 <_start+12>    nop   \n"
        "   0x200e4 <_start+16>    nop   \n"
        "   0x200e8 <_start+20>    nop   \n"
        "   0x200ec <_start+24>    nop   \n"
        "   0x200f0 <_start+28>    nop   \n"
        "   0x200f4 <_start+32>    nop   \n"
        "   0x200f8 <_start+36>    nop   \n"
        "   0x200fc <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


NEGATIVE_INDEX_REGISTER = Assembly(
    "qemu_arm_negative_index_register",
    rf"""
{ARM_PREAMBLE}
LDR R1, =msg
ADD r1, 4
ADD r2, r1, 4

MOV R3, #4
MOV R4, #2

LDR R5, [R1, -R3]
LDR R6, [R2, -R4, LSL #2]

nop
nop
nop
nop
nop
nop
nop

.data
msg:
    .asciz "ABCDEFGHIJKLMNOPQRSTUVWXYZ!"
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_negative_index_register(ctrl: Controller) -> None:
    """
    In the LDR instructions above, the index register is negated.

    This has a specific encoding that has changed in Capstone in the past, so we test to make sure we are handling it correctly.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(NEGATIVE_INDEX_REGISTER)
    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200d4 <_start>       ldr    r1, [pc, #0x30]           R1, [_start+56] => 0x30110 (msg) ◂— 'ABCDEFGHIJKLMNOPQRSTUVWXYZ!'\n"
        "   0x200d8 <_start+4>     add    r1, r1, #4                R1 => 0x30114 (msg+4) (0x30110 + 0x4)\n"
        "   0x200dc <_start+8>     add    r2, r1, #4                R2 => 0x30118 (msg+8) (0x30114 + 0x4)\n"
        "   0x200e0 <_start+12>    mov    r3, #4                    R3 => 4\n"
        "   0x200e4 <_start+16>    mov    r4, #2                    R4 => 2\n"
        "   0x200e8 <_start+20>    ldr    r5, [r1, -r3]             R5, [msg] => 0x44434241 ('ABCD')\n"
        "   0x200ec <_start+24>    ldr    r6, [r2, -r4, lsl #2]     R6, [msg] => 0x44434241 ('ABCD')\n"
        "   0x200f0 <_start+28>    nop   \n"
        "   0x200f4 <_start+32>    nop   \n"
        "   0x200f8 <_start+36>    nop   \n"
        "   0x200fc <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_IT_BLOCK = Assembly(
    "qemu_arm_it_block",
    f"""
{ARM_PREAMBLE}
add r0, pc, #1
bx r0

.THUMB
CMP     R0, #0
ITTTE   EQ
MOVEQ   R1, #1
MOVEQ   R2, #2
MOVEQ   R2, #3
MOVNE   R1, #4
nop
nop
nop
nop
nop
nop
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_it_block(ctrl: Controller) -> None:
    """
    The Unicorn engine cannot be paused in the IT block, so we need to handle these instructions specially.

    Additionally, if we are halfway through an IT block, and then copy the the process state into the emulator, it will finish the
    IT block upon single stepping, and sometimes step an additional step.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_IT_BLOCK)

    gdb.execute("si")
    gdb.execute("si")

    dis_1 = gdb.execute("context disasm", to_string=True)
    dis_1 = pwndbg.color.strip(dis_1)

    expected_1 = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────[ DISASM / arm / thumb mode / set emulate on ]─────────────────\n"
        " ► 0x200bc <_start+8>     cmp    r0, #0     0x200bd - 0x0     CPSR => 0x20000030 [ n z C v q j T e a i f ]\n"
        "   0x200be <_start+10>  ? ittte  eq\n"
        "   0x200c0 <_start+12>  ? moveq  r1, #1     R1 => 1\n"
        "   0x200c2 <_start+14>  ? moveq  r2, #2     R2 => 2\n"
        "   0x200c4 <_start+16>  ? moveq  r2, #3     R2 => 3\n"
        "   0x200c6 <_start+18>  ? movne  r1, #4     R1 => 4\n"
        "   0x200c8 <_start+20>    nop   \n"
        "   0x200ca <_start+22>    nop   \n"
        "   0x200cc <_start+24>    nop   \n"
        "   0x200ce <_start+26>    nop   \n"
        "   0x200d0 <_start+28>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_1 == expected_1


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_it_block_step_into(ctrl: Controller) -> None:
    """
    Tests 2 things:
    - Stepping into the IT block doesn't break our usage Unicorn (some of the instructions would appear to be jumps if so)
    - Instructions have IT mode suffixes

    TODO:
    - Fix suffixes not appearing here due to https://github.com/capstone-engine/capstone/issues/2702
    - See comments in https://github.com/pwndbg/pwndbg/pull/2979
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_IT_BLOCK)

    gdb.execute("si")
    gdb.execute("si")

    # Prime the instruction cache
    gdb.execute("context disasm", to_string=True)

    # Now, ensure that once we step into the block, the disassembly is still correct.
    gdb.execute("si")
    gdb.execute("si")
    gdb.execute("si")

    dis_2 = gdb.execute("context disasm", to_string=True)
    dis_2 = pwndbg.color.strip(dis_2)

    expected_2 = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "─────────────────[ DISASM / arm / thumb mode / set emulate on ]─────────────────\n"
        "   0x200bc <_start+8>     cmp    r0, #0     0x200bd - 0x0     CPSR => 0x20000030 [ n z C v q j T e a i f ]\n"
        "   0x200be <_start+10>  ? ittte  eq\n"
        "   0x200c0 <_start+12>  ? moveq  r1, #1     R1 => 1\n"
        " ► 0x200c2 <_start+14>    movs   r2, #2     R2 => 2\n"
        "   0x200c4 <_start+16>    movs   r2, #3     R2 => 3\n"
        "   0x200c6 <_start+18>    movs   r1, #4     R1 => 4\n"
        "   0x200c8 <_start+20>    nop   \n"
        "   0x200ca <_start+22>    nop   \n"
        "   0x200cc <_start+24>    nop   \n"
        "   0x200ce <_start+26>    nop   \n"
        "   0x200d0 <_start+28>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_2 == expected_2


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_it_block_cached_thumb_mode(ctrl: Controller) -> None:
    """
    This test ensures that we handle transitions to Thumb mode correctly once the emulator has been disabled.

    Emulation is disabled internally at the "ittte" instruction.
    """

    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_IT_BLOCK)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>       add    r0, pc, #1     R0 => 0x200bd (_start+9) (0x200bc + 0x1)\n"
        "   0x200b8 <_start+4>     bx     r0                          <_start+8>\n"
        "    ↓\n"
        "   0x200bc <_start+8>     cmp    r0, #0         0x200bd - 0x0     CPSR => 0x20000030 [ n z C v q j T e a i f ]\n"
        "   0x200be <_start+10>  ? ittte  eq\n"
        "   0x200c0 <_start+12>  ? moveq  r1, #1         R1 => 1\n"
        "   0x200c2 <_start+14>  ? moveq  r2, #2         R2 => 2\n"
        "   0x200c4 <_start+16>  ? moveq  r2, #3         R2 => 3\n"
        "   0x200c6 <_start+18>  ? movne  r1, #4         R1 => 4\n"
        "   0x200c8 <_start+20>    nop   \n"
        "   0x200ca <_start+22>    nop   \n"
        "   0x200cc <_start+24>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_CONDITIONAL_INSTRUCTIONS = Assembly(
    "qemu_arm_conditional_instructions",
    f"""
{ARM_PREAMBLE}

cmp r0, #0
ldrbne r2, [r0]
movne r0, #1
cmpne r2, #0
bxne lr

nop
nop
nop
nop
nop
nop
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_conditional_instructions(ctrl: Controller) -> None:
    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_CONDITIONAL_INSTRUCTIONS)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>       cmp    r0, #0       0 - 0     CPSR => 0x60000010 [ n Z C v q j t e a i f ]\n"
        "   0x200b8 <_start+4>   ✘ ldrbne r2, [r0]\n"
        "   0x200bc <_start+8>   ✘ movne  r0, #1\n"
        "   0x200c0 <_start+12>  ✘ cmpne  r2, #0\n"
        "   0x200c4 <_start+16>  ✘ bxne   lr                          <0>\n"
        " \n"
        "   0x200c8 <_start+20>    nop   \n"
        "   0x200cc <_start+24>    nop   \n"
        "   0x200d0 <_start+28>    nop   \n"
        "   0x200d4 <_start+32>    nop   \n"
        "   0x200d8 <_start+36>    nop   \n"
        "   0x200dc <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_CONDITIONAL_INSTRUCTIONS_SUCCESSFUL_BRANCH = Assembly(
    "qemu_arm_conditional_instructions_successful_branch",
    f"""
{ARM_PREAMBLE}

LDR lr, =jump_here
cmp r0, #0
ldrbne r2, [r0]
movne r0, #1
cmpne r2, #0
bxeq lr

nop
nop
nop
nop
nop
nop
nop
nop

jump_here:
    nop
    nop
    nop
    nop
    nop
    nop
    nop
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_conditional_instructions_successful_branch(ctrl: Controller) -> None:
    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_CONDITIONAL_INSTRUCTIONS_SUCCESSFUL_BRANCH)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>          ldr    lr, [pc, #0x4c]     R14, [jump_here+28] => 0x200ec (jump_here) ◂— nop \n"
        "   0x200b8 <_start+4>        cmp    r0, #0              0 - 0     CPSR => 0x60000010 [ n Z C v q j t e a i f ]\n"
        "   0x200bc <_start+8>      ✘ ldrbne r2, [r0]\n"
        "   0x200c0 <_start+12>     ✘ movne  r0, #1\n"
        "   0x200c4 <_start+16>     ✘ cmpne  r2, #0\n"
        "   0x200c8 <_start+20>     ✔ bxeq   lr                          <jump_here>\n"
        "    ↓\n"
        "   0x200ec <jump_here>       nop   \n"
        "   0x200f0 <jump_here+4>     nop   \n"
        "   0x200f4 <jump_here+8>     nop   \n"
        "   0x200f8 <jump_here+12>    nop   \n"
        "   0x200fc <jump_here+16>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


ARM_CONDITIONAL_INSTRUCTIONS_CALL = Assembly(
    "qemu_arm_conditional_instructions_call",
    f"""
{ARM_PREAMBLE}

cmp r0, #0
bleq func

nop
nop
nop
nop
nop
nop
nop
nop
nop

func:
    mov pc, lr
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="arm")
async def test_arm_conditional_call(ctrl: Controller) -> None:
    import gdb

    import pwndbg.color

    await ctrl.launch(ARM_CONDITIONAL_INSTRUCTIONS_CALL)

    dis = gdb.execute("context disasm", to_string=True)
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────[ DISASM / arm / arm mode / set emulate on ]──────────────────\n"
        " ► 0x200b4 <_start>       cmp    r0, #0     0 - 0     CPSR => 0x60000010 [ n Z C v q j t e a i f ]\n"
        "   0x200b8 <_start+4>   ✔ bleq   func                        <func>\n"
        " \n"
        "   0x200bc <_start+8>     nop   \n"
        "   0x200c0 <_start+12>    nop   \n"
        "   0x200c4 <_start+16>    nop   \n"
        "   0x200c8 <_start+20>    nop   \n"
        "   0x200cc <_start+24>    nop   \n"
        "   0x200d0 <_start+28>    nop   \n"
        "   0x200d4 <_start+32>    nop   \n"
        "   0x200d8 <_start+36>    nop   \n"
        "   0x200dc <_start+40>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected
