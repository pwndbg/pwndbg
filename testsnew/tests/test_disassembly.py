from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable

import pytest

from testsnew.binaries import bins
from testsnew.debugger import Controller

pytestmark = pytest.mark.requires(arch="x86_64", os="linux")

LOOP_INSTRUCTION_BINARY = bins.loop_instruction


async def context_disasm_loop_instruction_helper(
    ctrl: Controller, callback: Callable[[Controller], Awaitable[None]] | None
) -> None:
    """
    This makes sure that when stepping through tight loops, the correct
    sequence of executed instructions is recorded
    """
    import pwndbg.color

    await ctrl.launch(LOOP_INSTRUCTION_BINARY)

    await ctrl.execute("set context-disasm-lines 30")
    dis = await ctrl.execute_and_capture("context disasm")
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────\n"
        " ► 0x400080 <_start>      nop   \n"
        "   0x400081 <_start+1>    nop   \n"
        "   0x400082 <_start+2>    xor    ecx, ecx     ECX => 0\n"
        "   0x400084 <loop>        inc    ecx          ECX => 1\n"
        "   0x400086 <loop+2>      cmp    ecx, 4       1 - 4     EFLAGS => 0x293 [ CF pf AF zf SF IF df of iopl:00 ac ]\n"
        "   0x400089 <loop+5>    ✔ jl     loop                        <loop>\n"
        "    ↓\n"
        "   0x400084 <loop>        inc    ecx          ECX => 2\n"
        "   0x400086 <loop+2>      cmp    ecx, 4       2 - 4     EFLAGS => 0x293 [ CF pf AF zf SF IF df of iopl:00 ac ]\n"
        "   0x400089 <loop+5>    ✔ jl     loop                        <loop>\n"
        "    ↓\n"
        "   0x400084 <loop>        inc    ecx          ECX => 3\n"
        "   0x400086 <loop+2>      cmp    ecx, 4       3 - 4     EFLAGS => 0x297 [ CF PF AF zf SF IF df of iopl:00 ac ]\n"
        "   0x400089 <loop+5>    ✔ jl     loop                        <loop>\n"
        "    ↓\n"
        "   0x400084 <loop>        inc    ecx          ECX => 4\n"
        "   0x400086 <loop+2>      cmp    ecx, 4       4 - 4     EFLAGS => 0x246 [ cf PF af ZF sf IF df of iopl:00 ac ]\n"
        "   0x400089 <loop+5>    ✘ jl     loop                        <loop>\n"
        " \n"
        "   0x40008b <loop+7>      nop   \n"
        "   0x40008c <loop+8>      nop   \n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected

    # Step to end of loop (after unrolling)
    for _ in range(14):
        await ctrl.step_instruction()
        if callback is not None:
            await callback(ctrl)

    dis = await ctrl.execute_and_capture("context disasm")
    dis = pwndbg.color.strip(dis)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────\n"
        "   0x400080 <_start>      nop   \n"
        "   0x400081 <_start+1>    nop   \n"
        "   0x400082 <_start+2>    xor    ecx, ecx     ECX => 0\n"
        "   0x400084 <loop>        inc    ecx          ECX => 1\n"
        "   0x400086 <loop+2>      cmp    ecx, 4       1 - 4     EFLAGS => 0x293 [ CF pf AF zf SF IF df of iopl:00 ac ]\n"
        "   0x400089 <loop+5>    ✔ jl     loop                        <loop>\n"
        "    ↓\n"
        "   0x400084 <loop>        inc    ecx          ECX => 2\n"
        "   0x400086 <loop+2>      cmp    ecx, 4       2 - 4     EFLAGS => 0x293 [ CF pf AF zf SF IF df of iopl:00 ac ]\n"
        "   0x400089 <loop+5>    ✔ jl     loop                        <loop>\n"
        "    ↓\n"
        "   0x400084 <loop>        inc    ecx          ECX => 3\n"
        "   0x400086 <loop+2>      cmp    ecx, 4       3 - 4     EFLAGS => 0x297 [ CF PF AF zf SF IF df of iopl:00 ac ]\n"
        "   0x400089 <loop+5>    ✔ jl     loop                        <loop>\n"
        "    ↓\n"
        "   0x400084 <loop>        inc    ecx          ECX => 4\n"
        "   0x400086 <loop+2>      cmp    ecx, 4       4 - 4     EFLAGS => 0x246 [ cf PF af ZF sf IF df of iopl:00 ac ]\n"
        " ► 0x400089 <loop+5>    ✘ jl     loop                        <loop>\n"
        " \n"
        "   0x40008b <loop+7>      nop   \n"
        "   0x40008c <loop+8>      nop   \n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected


async def test_context_disasm_loop_instruction(ctrl: Controller) -> None:
    await context_disasm_loop_instruction_helper(ctrl, None)


async def test_context_disasm_loop_instruction_with_multiple_ctx_disasm_calls(
    ctrl: Controller,
) -> None:
    """
    "context disasm" run multiple times when stopping should not mess with the caches.
    """

    async def ctx_disasm(ctrl: Controller) -> None:
        await ctrl.execute("context disasm")

    await context_disasm_loop_instruction_helper(ctrl, ctx_disasm)


ADD_TO_RSP_BINARY = bins.add_to_rsp


async def test_context_disasm_non_global_cache(ctrl: Controller) -> None:
    """
    This checks that a call to `nearpc` does not interfere with the `context disasm` instruction flow cache.

    The cache for `context disasm` should be isolated from the rest of the calls to disassemble instructions.

    We have an `add rsp, rax` (using RSP so it cannot be computed statically, so it must have been generated by the disasm system during emulation/while paused there)

    If the annotation for that disappears, it means the `nearpc` is messing with the `context disasm` cache.
    """
    import pwndbg.aglib
    import pwndbg.color

    await ctrl.launch(ADD_TO_RSP_BINARY)

    rsp: int = pwndbg.aglib.regs.sp

    await ctrl.step_instruction()
    await ctrl.step_instruction()

    # Do a nearpc at a faraway address.
    # This should not interfere with the context disasm caches
    await ctrl.execute("nearpc $rip+400")

    # Do not call context disasm after the nearpc
    await ctrl.step_instruction()

    dis_0 = await ctrl.execute_and_capture("context disasm")
    dis_0 = pwndbg.color.strip(dis_0)

    expected_0 = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────\n"
        "   0x400080 <_start>       mov    eax, 1        EAX => 1\n"
        f"   0x400085 <_start+5>     add    rsp, rax      RSP => 0x{rsp + 1:x} (0x{rsp:x} + 0x1)\n"
        "   0x400088 <_start+8>     mov    edx, 0x64     EDX => 0x64\n"
        " ► 0x40008d <_start+13>    add    rdx, rbx      RDX => 0x64 (0x64 + 0x0)\n"
        "   0x400090 <_start+16>    nop   \n"
        "   0x400091 <_start+17>    nop   \n"
        "   0x400092 <_start+18>    nop   \n"
        "   0x400093 <_start+19>    nop   \n"
        "   0x400094 <_start+20>    nop   \n"
        "   0x400095 <_start+21>    nop   \n"
        "   0x400096 <_start+22>    nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_0 == expected_0


RET_TO_UNMAPPED_PAGE_BINARY = bins.ret_to_unmapped_page


async def test_context_disasm_ret_to_unmapped_page(ctrl: Controller) -> None:
    import pwndbg.aglib
    import pwndbg.color

    await ctrl.launch(RET_TO_UNMAPPED_PAGE_BINARY)

    dis_0 = await ctrl.execute_and_capture("context disasm")
    dis_0 = pwndbg.color.strip(dis_0)

    expected_0 = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────\n"
        " ► 0x400080 <_start>      push   -0x21524111\n"
        "   0x400085 <_start+5>    ret                                <0xffffffffdeadbeef>\n"
        "    ↓\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_0 == expected_0

    # Do not call context disasm after the nearpc
    await ctrl.step_instruction()

    # With and without emulation, we should determine the same address
    for emulate_option in ("on", "off"):
        await ctrl.execute(f"set emulate {emulate_option}")

        dis_1 = await ctrl.execute_and_capture("context disasm")
        dis_1 = pwndbg.color.strip(dis_1)

        # Remove the header as it varies between the emulation being on or off
        dis_1 = "\n".join(dis_1.split("\n")[2:])

        expected_1 = (
            "   0x400080 <_start>      push   -0x21524111\n"
            " ► 0x400085 <_start+5>    ret                                <0xffffffffdeadbeef>\n"
            "    ↓\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "────────────────────────────────────────────────────────────────────────────────\n"
        )

        assert dis_1 == expected_1


JMP_TO_UNMAPPED_PAGE_BINARY = bins.jmp_to_unmapped_page


async def test_context_disasm_jmp_to_unmapped_page(ctrl: Controller) -> None:
    import pwndbg.aglib
    import pwndbg.color

    await ctrl.launch(JMP_TO_UNMAPPED_PAGE_BINARY)

    dis_0 = await ctrl.execute_and_capture("context disasm")
    dis_0 = pwndbg.color.strip(dis_0)

    expected_0 = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "──────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────\n"
        " ► 0x400080 <_start>      mov    eax, 0     EAX => 0\n"
        "   0x400085 <_start+5>    jmp    rax                         <0>\n"
        "    ↓\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_0 == expected_0

    # Do not call context disasm after the nearpc
    await ctrl.step_instruction()

    # With and without emulation, we should determine the same address
    for emulate_option in ("on", "off"):
        await ctrl.execute(f"set emulate {emulate_option}")

        dis_1 = await ctrl.execute_and_capture("context disasm")
        dis_1 = pwndbg.color.strip(dis_1)

        # Remove the header as it varies between the emulation being on or off
        dis_1 = "\n".join(dis_1.split("\n")[2:])

        expected_1 = (
            "   0x400080 <_start>      mov    eax, 0     EAX => 0\n"
            " ► 0x400085 <_start+5>    jmp    rax                         <0>\n"
            "    ↓\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "────────────────────────────────────────────────────────────────────────────────\n"
        )

        assert dis_1 == expected_1


MEMORY_INDIRECT_JMP_UNMAPPED_JUMP_TARGET = bins.memory_indirect_jmp_unmapped_jump_target


@pytest.mark.known_bug(
    "Indirect-jump annotations need stack mappings, unavailable in LLDB QEMU-user "
    "(https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)
async def test_context_disasm_memory_indirect_jmp_unmapped_jump_target(ctrl: Controller) -> None:

    import pwndbg.aglib
    import pwndbg.color

    await ctrl.launch(MEMORY_INDIRECT_JMP_UNMAPPED_JUMP_TARGET)

    dis_0 = await ctrl.execute_and_capture("context disasm")
    dis_0 = pwndbg.color.strip(dis_0)

    # Remove the header as it varies between the emulation being on or off
    dis_0 = "\n".join(dis_0.split("\n")[2:])

    rsp = pwndbg.aglib.regs.sp

    expected_0 = (
        f" ► 0x400080 <_start>      mov    rbx, rsp     RBX => {rsp:#x} ◂— 1\n"
        "   0x400083 <_start+3>    jmp    qword ptr [rbx]             <1>\n"
        "    ↓\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )
    assert dis_0 == expected_0

    # Without emulation, we don't know anything about the jump target
    await ctrl.execute("set emulate off")

    dis_1 = await ctrl.execute_and_capture("context disasm")
    dis_1 = pwndbg.color.strip(dis_1)

    # Remove the header as it varies between the emulation being on or off
    dis_1 = "\n".join(dis_1.split("\n")[2:])

    expected_1 = (
        f" ► 0x400080 <_start>      mov    rbx, rsp               RBX => {rsp:#x} ◂— 1\n"
        "   0x400083 <_start+3>    jmp    qword ptr [rbx]\n"
        " \n"
        "   0x400085               add    byte ptr [rax], al\n"
        "   0x400087               add    byte ptr [rax], al\n"
        "   0x400089               add    byte ptr [rax], al\n"
        "   0x40008b               add    byte ptr [rax], al\n"
        "   0x40008d               add    byte ptr [rax], al\n"
        "   0x40008f               add    byte ptr [rax], al\n"
        "   0x400091               add    byte ptr [rax], al\n"
        "   0x400093               add    byte ptr [rax], al\n"
        "   0x400095               add    byte ptr [rax], al\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_1 == expected_1

    await ctrl.step_instruction()

    # With and without emulation, we should determine the same address
    for emulate_option in ("on", "off"):
        await ctrl.execute(f"set emulate {emulate_option}")

        dis_2 = await ctrl.execute_and_capture("context disasm")
        dis_2 = pwndbg.color.strip(dis_2)

        # Remove the header as it varies between the emulation being on or off
        dis_2 = "\n".join(dis_2.split("\n")[2:])

        expected_2 = (
            f"   0x400080 <_start>      mov    rbx, rsp     RBX => {rsp:#x} ◂— 1\n"
            " ► 0x400083 <_start+3>    jmp    qword ptr [rbx]             <1>\n"
            "    ↓\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "────────────────────────────────────────────────────────────────────────────────\n"
        )

        assert dis_2 == expected_2


MEMORY_INDIRECT_JMP_UNMAPPED_MEMORY_ADDRESS = bins.memory_indirect_jmp_unmapped_memory_address


async def test_context_disasm_memory_indirect_jmp_unmapped_memory_address(ctrl: Controller) -> None:

    import pwndbg.color

    await ctrl.launch(MEMORY_INDIRECT_JMP_UNMAPPED_MEMORY_ADDRESS)

    # With and without emulation, we should determine the same address
    for emulate_option in ("on", "off"):
        await ctrl.execute(f"set emulate {emulate_option}")

        dis_0 = await ctrl.execute_and_capture("context disasm")
        dis_0 = pwndbg.color.strip(dis_0)

        # Remove the header as it varies between the emulation being on or off
        dis_0 = "\n".join(dis_0.split("\n")[2:])

        expected_0 = (
            " ► 0x400080 <_start>      mov    rax, 0xffffffffdeadbeef     RAX => 0xffffffffdeadbeef\n"
            "   0x400087 <_start+7>    jmp    qword ptr [rax]             <Cannot dereference [0xffffffffdeadbeef]>\n"
            " \n"
            "   0x400089               add    byte ptr [rax], al\n"
            "   0x40008b               add    byte ptr [rax], al\n"
            "   0x40008d               add    byte ptr [rax], al\n"
            "   0x40008f               add    byte ptr [rax], al\n"
            "   0x400091               add    byte ptr [rax], al\n"
            "   0x400093               add    byte ptr [rax], al\n"
            "   0x400095               add    byte ptr [rax], al\n"
            "   0x400097               add    byte ptr [rax], al\n"
            "   0x400099               add    byte ptr [rax], al\n"
            "────────────────────────────────────────────────────────────────────────────────\n"
        )

        assert dis_0 == expected_0

    await ctrl.step_instruction()

    # With and without emulation, we should determine the same address
    for emulate_option in ("on", "off"):
        await ctrl.execute(f"set emulate {emulate_option}")

        dis_1 = await ctrl.execute_and_capture("context disasm")
        dis_1 = pwndbg.color.strip(dis_1)

        # Remove the header as it varies between the emulation being on or off
        dis_1 = "\n".join(dis_1.split("\n")[2:])

        expected_1 = (
            "   0x400080 <_start>      mov    rax, 0xffffffffdeadbeef     RAX => 0xffffffffdeadbeef\n"
            " ► 0x400087 <_start+7>    jmp    qword ptr [rax]             <Cannot dereference [0xffffffffdeadbeef]>\n"
            " \n"
            "   0x400089               add    byte ptr [rax], al\n"
            "   0x40008b               add    byte ptr [rax], al\n"
            "   0x40008d               add    byte ptr [rax], al\n"
            "   0x40008f               add    byte ptr [rax], al\n"
            "   0x400091               add    byte ptr [rax], al\n"
            "   0x400093               add    byte ptr [rax], al\n"
            "   0x400095               add    byte ptr [rax], al\n"
            "   0x400097               add    byte ptr [rax], al\n"
            "   0x400099               add    byte ptr [rax], al\n"
            "────────────────────────────────────────────────────────────────────────────────\n"
        )

        assert dis_1 == expected_1


RET_WITH_RSP_AT_UNMAPPED_ADDRESS = bins.ret_with_rsp_at_unmapped_address


async def test_context_disasm_ret_with_rsp_at_unmapped_address(ctrl: Controller) -> None:

    import pwndbg.color

    await ctrl.launch(RET_WITH_RSP_AT_UNMAPPED_ADDRESS)

    dis_0 = await ctrl.execute_and_capture("context disasm")
    dis_0 = pwndbg.color.strip(dis_0)

    # Remove the header as it varies between the emulation being on or off
    dis_0 = "\n".join(dis_0.split("\n")[2:])

    # TODO: fix address truncation
    expected_0 = (
        " ► 0x400080 <_start>      mov    rsp, 0xffffffffdeadbeef     RSP => 0xffffffffdeadbeef\n"
        "   0x400087 <_start+7>    ret                                <Cannot dereference [0xffffffffdeadbeef]>\n"
        " \n"
        "   0x400088               add    byte ptr [rax], al\n"
        "   0x40008a               add    byte ptr [rax], al\n"
        "   0x40008c               add    byte ptr [rax], al\n"
        "   0x40008e               add    byte ptr [rax], al\n"
        "   0x400090               add    byte ptr [rax], al\n"
        "   0x400092               add    byte ptr [rax], al\n"
        "   0x400094               add    byte ptr [rax], al\n"
        "   0x400096               add    byte ptr [rax], al\n"
        "   0x400098               add    byte ptr [rax], al\n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis_0 == expected_0

    await ctrl.step_instruction()

    # With and without emulation, we should determine the same address
    for emulate_option in ("on", "off"):
        await ctrl.execute(f"set emulate {emulate_option}")

        dis_2 = await ctrl.execute_and_capture("context disasm")
        dis_2 = pwndbg.color.strip(dis_2)

        # Remove the header as it varies between the emulation being on or off
        dis_2 = "\n".join(dis_2.split("\n")[2:])

        expected_2 = (
            "   0x400080 <_start>      mov    rsp, 0xffffffffdeadbeef     RSP => 0xffffffffdeadbeef\n"
            " ► 0x400087 <_start+7>    ret                                <Cannot dereference [0xffffffffdeadbeef]>\n"
            " \n"
            "   0x400088               add    byte ptr [rax], al\n"
            "   0x40008a               add    byte ptr [rax], al\n"
            "   0x40008c               add    byte ptr [rax], al\n"
            "   0x40008e               add    byte ptr [rax], al\n"
            "   0x400090               add    byte ptr [rax], al\n"
            "   0x400092               add    byte ptr [rax], al\n"
            "   0x400094               add    byte ptr [rax], al\n"
            "   0x400096               add    byte ptr [rax], al\n"
            "   0x400098               add    byte ptr [rax], al\n"
            "────────────────────────────────────────────────────────────────────────────────\n"
        )

        assert dis_2 == expected_2
