from __future__ import annotations

import pytest

from testsnew.binaries import Assembly
from testsnew.binaries import bins
from testsnew.debugger import Controller

# The legacy QEMU fixtures rendered context only when the test requested it.
pytestmark = pytest.mark.usefixtures("manual_context")

RISCV64_PREAMBLE = """
.text
.globl _start
_start:
"""

RISCV64_GRACEFUL_EXIT = """
    li a2, 30
    li a7, 93
    li a0, 0
    ecall
    nop
    nop
    nop
"""

RISCV64_JALR = Assembly(
    "qemu_riscv64_jalr",
    f"""
{RISCV64_PREAMBLE}
li a0, 10
li a1, 20

la t0, function
jalr ra, t0, 0

add a2, a0, a1

la t1, end
jalr ra, t1, 0

nop
nop

function:
    jr ra

end:
{RISCV64_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv64")
async def test_riscv64_jalr(ctrl: Controller) -> None:
    """
    Test that we resolve jalr branch correctly (don't crash) and that there are corresponding splits in the disassembly.
    """
    import pwndbg.color

    await ctrl.launch(RISCV64_JALR)

    dis = await ctrl.execute_and_capture("context disasm")
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "───────────────────────[ DISASM / rv64 / set emulate on ]───────────────────────\n"
        " ► 0x1001158 <_start>       c.li   a0, 0xa          A0 => 0xa\n"
        "   0x100115a <_start+2>     c.li   a1, 0x14         A1 => 0x14\n"
        "   0x100115c <_start+4>     auipc  t0, 0            T0 => 0x100115c (_start+4)\n"
        "   0x1001160 <_start+8>     addi   t0, t0, 0x1c     T0 => 0x1001178 (function) (0x100115c + 0x1c)\n"
        "   0x1001164 <_start+12>    c.jalr t0                          <function>\n"
        " \n"
        "   0x1001166 <_start+14>    add    a2, a0, a1\n"
        "   0x100116a <_start+18>    auipc  t1, 0            T1 => 0x100116a (_start+18)\n"
        "   0x100116e <_start+22>    addi   t1, t1, 0x10\n"
        "   0x1001172 <_start+26>    c.jalr t1\n"
        " \n"
        "   0x1001174 <_start+28>    c.nop \n"
        "   0x1001176 <_start+30>    c.nop \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


# .option norvc disables compressed instructions
RISCV64_JALR_VARIANTS = Assembly(
    "qemu_riscv64_jalr_variants",
    f"""
.option norvc
{RISCV64_PREAMBLE}
nop

one:
    la ra, two
    jalr x0, x1, 0
    nop

two:
    la x2, three
    li x3, 8
    sub x2, x2, x3

    jalr x1, 8(x2)
    nop

three:
    la x2, four
    jalr x2
    nop

four:
    la x2, end
    li x3, 8
    sub x2, x2, x3

    jalr x2, 8
    nop

end:
{RISCV64_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv64")
async def test_riscv64_jalr_variants(ctrl: Controller) -> None:
    """
    Ensure targets are resolved correctly for different variants of RISC-V JALR
    """
    import pwndbg.aglib.disasm.disassembly

    await ctrl.launch(RISCV64_JALR_VARIANTS)

    await ctrl.execute("stepuntilasm ret")
    ins = pwndbg.aglib.disasm.disassembly.emulate_one()
    assert ins is not None
    assert ins.target_string == "two"

    await ctrl.execute("stepuntilasm jalr")
    ins = pwndbg.aglib.disasm.disassembly.emulate_one()
    assert ins is not None
    assert ins.target_string == "three"

    await ctrl.execute("stepuntilasm jalr")
    ins = pwndbg.aglib.disasm.disassembly.emulate_one()
    assert ins is not None
    assert ins.target_string == "four"

    await ctrl.execute("stepuntilasm jalr")
    ins = pwndbg.aglib.disasm.disassembly.emulate_one()
    assert ins is not None
    assert ins.target_string == "end"


RISCV64_COMPRESSED_LOAD_STORE = Assembly(
    "qemu_riscv64_compressed_load_store",
    f"""
{RISCV64_PREAMBLE}
li a0, 0x1234567890ABCDEF
la a2, data

nop
nop
nop

store:
c.sd a0, 0(a2)
c.ld a1, 0(a2)

li a1, 0x10
li a2, 0x26

add a4, a1, a2
sub a5, a1, a3
xor a6, a1, a2
and a7, a1, a2
sll a3, a1, a2
mul a2, a1, a2
div a5, a3, a2

end:
{RISCV64_GRACEFUL_EXIT}

    .data
data:
    .dword 0
    .dword 0
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv64")
async def test_riscv64_compressed_loads(ctrl: Controller) -> None:
    """
    RISC-V support in Capstone is fairly new, and the underlying metadata of the instructions can change between versions.

    This test ensures that we properly handle compressed load and stores instruction, as the data representation changed between v5 and v6.
    """
    import pwndbg.color

    await ctrl.launch(RISCV64_COMPRESSED_LOAD_STORE)

    await ctrl.execute("b store")
    await ctrl.execute("c")

    dis = await ctrl.execute_and_capture("context disasm")
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "───────────────────────[ DISASM / rv64 / set emulate on ]───────────────────────\n"
        "b► 0x10011b8 <store>       c.sd   a0, 0(a2)      [data] <= 0x1234567890abcdef\n"
        "   0x10011ba <store+2>     c.ld   a1, 0(a2)      A1, [data] => 0x1234567890abcdef\n"
        "   0x10011bc <store+4>     c.li   a1, 0x10       A1 => 0x10\n"
        "   0x10011be <store+6>     li     a2, 0x26       A2 => 0x26\n"
        "   0x10011c2 <store+10>    add    a4, a1, a2     A4 => 0x36 (0x10 + 0x26)\n"
        "   0x10011c6 <store+14>    sub    a5, a1, a3     A5 => 0x10 (0x10 - 0x0)\n"
        "   0x10011ca <store+18>    xor    a6, a1, a2     A6 => 0x36 (0x10 ^ 0x26)\n"
        "   0x10011ce <store+22>    and    a7, a1, a2     A7 => 0 (0x10 & 0x26)\n"
        "   0x10011d2 <store+26>    sll    a3, a1, a2     A3 => 0x40000000000 (0x10 << 0x26)\n"
        "   0x10011d6 <store+30>    mul    a2, a1, a2     A2 => 0x260 (0x10 * 0x26)\n"
        "   0x10011da <store+34>    div    a5, a3, a2     A5 => 0x1af286bca (0x40000000000 / 0x260)\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv64")
async def test_riscv64_att_syntax_non_x86(ctrl: Controller) -> None:
    """
    https://github.com/pwndbg/pwndbg/issues/3073

    `set disassembly-flavor att` should not have an effect on the disassembly or enhancement of non-x86 architectures.
    """

    await ctrl.execute("set disassembly-flavor att")
    await test_riscv64_compressed_loads(ctrl)


RISCV64_JUMPS = Assembly(
    "qemu_riscv64_jumps",
    f"""
{RISCV64_PREAMBLE}
li t0, 4
li t1, 5
beq t0, t1, first
nop

first:
    bne t0, t2, second
    nop

second:
    blt t0, t3, third
    nop

third:
    bge t0, t4, fourth
    nop

fourth:
    blt t5, t0, end
    nop

end:
{RISCV64_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv64")
async def test_riscv64_jumps(ctrl: Controller) -> None:
    """
    Make sure jumps are resolved and caching works correctly
    """
    import pwndbg.color

    await ctrl.launch(RISCV64_JUMPS)

    dis = await ctrl.execute_and_capture("context disasm")
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "───────────────────────[ DISASM / rv64 / set emulate on ]───────────────────────\n"
        " ► 0x1001158 <_start>      c.li   t0, 4     T0 => 4\n"
        "   0x100115a <_start+2>    c.li   t1, 5     T1 => 5\n"
        "   0x100115c <_start+4>  ✘ beq    t0, t1, first               <first>\n"
        " \n"
        "   0x1001160 <_start+8>    c.nop \n"
        "   0x1001162 <first>     ✔ bne    t0, t2, second              <second>\n"
        "    ↓\n"
        "   0x1001168 <second>    ✘ blt    t0, t3, third               <third>\n"
        " \n"
        "   0x100116c <second+4>    c.nop \n"
        "   0x100116e <third>     ✔ bge    t0, t4, fourth              <fourth>\n"
        "    ↓\n"
        "   0x1001174 <fourth>    ✔ blt    t5, t0, end                 <end>\n"
        "    ↓\n"
        "   0x100117a <end>         c.li   a2, 0x1e     A2 => 0x1e\n"
        "   0x100117c <end+2>       li     a7, 0x5d     A7 => 0x5d\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected

    # Make sure the instructions are cached correctly across jumps
    await ctrl.execute("break *second+4")
    await ctrl.execute("c")

    dis = await ctrl.execute_and_capture("context disasm")
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "───────────────────────[ DISASM / rv64 / set emulate on ]───────────────────────\n"
        "   0x100115a <_start+2>    c.li   t1, 5     T1 => 5\n"
        "   0x100115c <_start+4>  ✘ beq    t0, t1, first               <first>\n"
        " \n"
        "   0x1001160 <_start+8>    c.nop \n"
        "   0x1001162 <first>     ✔ bne    t0, t2, second              <second>\n"
        "    ↓\n"
        "   0x1001168 <second>    ✘ blt    t0, t3, third               <third>\n"
        " \n"
        "b► 0x100116c <second+4>    c.nop \n"
        "   0x100116e <third>     ✔ bge    t0, t4, fourth              <fourth>\n"
        "    ↓\n"
        "   0x1001174 <fourth>    ✔ blt    t5, t0, end                 <end>\n"
        "    ↓\n"
        "   0x100117a <end>         c.li   a2, 0x1e     A2 => 0x1e\n"
        "   0x100117c <end+2>       li     a7, 0x5d     A7 => 0x5d\n"
        "   0x1001180 <end+6>       c.li   a0, 0        A0 => 0\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


RISCV64_JUMP_CHAIN = Assembly(
    "qemu_riscv64_jump_chain",
    f"""
{RISCV64_PREAMBLE}
j a

a:
    j b

b:
    j c

c:
    j d

d:
    j e

e:
    j end

end:
{RISCV64_GRACEFUL_EXIT}
""",
)


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv64")
async def test_riscv64_jump_chain(ctrl: Controller) -> None:
    """
    This test checks a sneaky edge case - when a jump target goes to the next address linearly in memory.

    Typically, we can determine jumps by seeing if the `next` address is NOT the address of the next instruction in memory, so this requires
    manual handling to make sure that the target is correctly displayed.
    """
    import pwndbg.color

    await ctrl.launch(RISCV64_JUMP_CHAIN)

    dis = await ctrl.execute_and_capture("context disasm")
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "───────────────────────[ DISASM / rv64 / set emulate on ]───────────────────────\n"
        " ► 0x1001158 <_start>    c.j    a                           <a>\n"
        "    ↓\n"
        "   0x100115a <a>         c.j    b                           <b>\n"
        "    ↓\n"
        "   0x100115c <b>         c.j    c                           <c>\n"
        "    ↓\n"
        "   0x100115e <c>         c.j    d                           <d>\n"
        "    ↓\n"
        "   0x1001160 <d>         c.j    e                           <e>\n"
        "    ↓\n"
        "   0x1001162 <e>         c.j    end                         <end>\n"
        "    ↓\n"
        "   0x1001164 <end>       c.li   a2, 0x1e       A2 => 0x1e\n"
        "   0x1001166 <end+2>     li     a7, 0x5d       A7 => 0x5d\n"
        "   0x100116a <end+6>     c.li   a0, 0          A0 => 0\n"
        "   0x100116c <end+8>     ecall  <SYS_exit>\n"
        "   0x1001170 <end+12>    c.nop \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


REFERENCE_BINARY = bins.qemu_reference_riscv64


@pytest.mark.requires("debugger:gdb", "qemu-user", arch="riscv64")
async def test_riscv64_reference(ctrl: Controller) -> None:
    import pwndbg.aglib.symbol

    await ctrl.launch(REFERENCE_BINARY)
    await ctrl.execute("break 4")
    assert pwndbg.aglib.symbol.lookup_symbol("main") is not None
    await ctrl.execute("continue")

    await ctrl.execute("stepuntilasm jalr")

    # verify call argument are enriched
    assembly = await ctrl.execute_and_capture("emulate")
    assert "'Not enough args'" in assembly

    await ctrl.execute("stepuntilasm c.jalr")

    # verify jump target is correct
    assembly = await ctrl.execute_and_capture("nearpc 1")
    target = assembly.splitlines()[0].split()[-1]
    await ctrl.execute("stepi")
    assembly = await ctrl.execute_and_capture("nearpc 1")
    assert assembly.split()[2] == target, (assembly.split()[2], target)
