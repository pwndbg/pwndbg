from __future__ import annotations

import re

import pytest
from elftools.elf.elffile import ELFFile

from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import Debuggee
from testsnew.debugger import break_at_sym
from testsnew.debugger import launch_to

pytestmark = pytest.mark.requires(os="linux")

lldb_qemu_user_vmmap = pytest.mark.known_bug(
    "nearpc needs mapped code and resolver addresses, unavailable in LLDB QEMU-user "
    "(https://github.com/pwndbg/pwndbg/issues/2631)",
    debugger="lldb",
    profile="process/qemu-user",
)

SYSCALLS_BINARY = bins.syscalls
BRANCH_VISUALIZATION_BINARY = bins.branch_visualization

OPCODE_BYTES_TESTS_EXPECTED_OUTPUT = {
    1: [
        "b8\x1b[90m...\x1b[0m",
        "bf\x1b[90m...\x1b[0m",
        "be\x1b[90m...\x1b[0m",
        "b9\x1b[90m...\x1b[0m",
        "0f\x1b[90m...\x1b[0m",
        "b8\x1b[90m...\x1b[0m",
        "cd\x1b[90m...\x1b[0m",
        "00\x1b[90m...\x1b[0m",
        "00\x1b[90m...\x1b[0m",
        "00\x1b[90m...\x1b[0m",
        "00\x1b[90m...\x1b[0m",
    ],
    2: [
        "b8 00\x1b[90m...\x1b[0m",
        "bf 37\x1b[90m...\x1b[0m",
        "be ef\x1b[90m...\x1b[0m",
        "b9 10\x1b[90m...\x1b[0m",
        "0f 05   ",
        "b8 0a\x1b[90m...\x1b[0m",
        "cd 80   ",
        "00 00   ",
        "00 00   ",
        "00 00   ",
        "00 00   ",
    ],
    3: [
        "b8 00 00\x1b[90m...\x1b[0m",
        "bf 37 13\x1b[90m...\x1b[0m",
        "be ef be\x1b[90m...\x1b[0m",
        "b9 10 00\x1b[90m...\x1b[0m",
        "0f 05      ",
        "b8 0a 00\x1b[90m...\x1b[0m",
        "cd 80      ",
        "00 00      ",
        "00 00      ",
        "00 00      ",
        "00 00      ",
    ],
    4: [
        "b8 00 00 00\x1b[90m...\x1b[0m",
        "bf 37 13 00\x1b[90m...\x1b[0m",
        "be ef be ad\x1b[90m...\x1b[0m",
        "b9 10 00 00\x1b[90m...\x1b[0m",
        "0f 05         ",
        "b8 0a 00 00\x1b[90m...\x1b[0m",
        "cd 80         ",
        "00 00         ",
        "00 00         ",
        "00 00         ",
        "00 00         ",
    ],
    5: [
        "b8 00 00 00 00   ",
        "bf 37 13 00 00   ",
        "be ef be ad de   ",
        "b9 10 00 00 00   ",
        "0f 05            ",
        "b8 0a 00 00 00   ",
        "cd 80            ",
        "00 00            ",
        "00 00            ",
        "00 00            ",
        "00 00            ",
    ],
}

OPCODE_SEPERATOR_TESTS_EXPECTED_OUTPUT = {
    0: [
        "b800000000   ",
        "bf37130000   ",
        "beefbeadde   ",
        "b910000000   ",
        "0f05         ",
        "b80a000000   ",
        "cd80         ",
        "0000         ",
        "0000         ",
        "0000         ",
        "0000         ",
    ],
    1: [
        "b8 00 00 00 00   ",
        "bf 37 13 00 00   ",
        "be ef be ad de   ",
        "b9 10 00 00 00   ",
        "0f 05            ",
        "b8 0a 00 00 00   ",
        "cd 80            ",
        "00 00            ",
        "00 00            ",
        "00 00            ",
        "00 00            ",
    ],
    2: [
        "b8  00  00  00  00   ",
        "bf  37  13  00  00   ",
        "be  ef  be  ad  de   ",
        "b9  10  00  00  00   ",
        "0f  05               ",
        "b8  0a  00  00  00   ",
        "cd  80               ",
        "00  00               ",
        "00  00               ",
        "00  00               ",
        "00  00               ",
    ],
}


@pytest.mark.parametrize("opcode_bytes", (1, 2, 3, 4, 5))
@pytest.mark.requires(arch="x86_64")
async def test_nearpc_opcode_bytes(ctrl: Controller, opcode_bytes: int) -> None:
    await ctrl.launch(SYSCALLS_BINARY)
    await ctrl.execute("nextsyscall")

    await ctrl.execute(f"set nearpc-num-opcode-bytes {opcode_bytes}")
    dis = await ctrl.execute_and_capture("emulate -t 11")
    expected = (
        "   0x400080 {} <_start>       mov    eax, 0                 EAX => 0\n"
        "   0x400085 {} <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        "   0x40008a {} <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f {} <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        " ► 0x400094 {} <_start+20>    syscall <SYS_read>\n"
        "        fd:        0x1337\n"
        "        buf:       0xdeadbeef\n"
        "        count:     0\n"
        "   0x400096 {} <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b {} <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d {}                add    byte ptr [rax], al\n"
        "   0x40009f {}                add    byte ptr [rax], al\n"
        "   0x4000a1 {}                add    byte ptr [rax], al\n"
        "   0x4000a3 {}                add    byte ptr [rax], al\n"
    ).format(*OPCODE_BYTES_TESTS_EXPECTED_OUTPUT[opcode_bytes])
    assert dis == expected


@pytest.mark.parametrize("separator_bytes", (0, 1, 2))
@pytest.mark.requires(arch="x86_64")
async def test_nearpc_opcode_seperator(ctrl: Controller, separator_bytes: int) -> None:
    await ctrl.launch(SYSCALLS_BINARY)
    await ctrl.execute("nextsyscall")

    await ctrl.execute("set nearpc-num-opcode-bytes 5")
    await ctrl.execute(f"set nearpc-opcode-separator-bytes {separator_bytes}")

    dis = await ctrl.execute_and_capture("emulate -t 11")
    excepted = (
        "   0x400080 {} <_start>       mov    eax, 0                 EAX => 0\n"
        "   0x400085 {} <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        "   0x40008a {} <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f {} <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        " ► 0x400094 {} <_start+20>    syscall <SYS_read>\n"
        "        fd:        0x1337\n"
        "        buf:       0xdeadbeef\n"
        "        count:     0\n"
        "   0x400096 {} <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b {} <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d {}                add    byte ptr [rax], al\n"
        "   0x40009f {}                add    byte ptr [rax], al\n"
        "   0x4000a1 {}                add    byte ptr [rax], al\n"
        "   0x4000a3 {}                add    byte ptr [rax], al\n"
    ).format(*OPCODE_SEPERATOR_TESTS_EXPECTED_OUTPUT[separator_bytes])
    assert dis == excepted


@pytest.mark.requires(arch="x86_64")
async def test_nearpc_opcode_flag(ctrl: Controller) -> None:
    import pwndbg.aglib.memory

    await ctrl.launch(SYSCALLS_BINARY)
    await ctrl.execute("nextsyscall")

    # The longest instruction shown is 5 bytes long
    expected = (
        "   0x400080 b8 00 00 00 00    <_start>       mov    eax, 0                 EAX => 0\n"
        "   0x400085 bf 37 13 00 00    <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        "   0x40008a be ef be ad de    <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f b9 10 00 00 00    <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        " ► 0x400094 0f 05             <_start+20>    syscall <SYS_read>\n"
        "   0x400096 b8 0a 00 00 00    <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b cd 80             <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d 00 00                            add    byte ptr [rax], al\n"
        "   0x40009f 00 00                            add    byte ptr [rax], al\n"
        "   0x4000a1 00 00                            add    byte ptr [rax], al\n"
        "   0x4000a3 00 00                            add    byte ptr [rax], al\n"
        "   0x4000a5 00 00                            add    byte ptr [rax], al\n"
        "   0x4000a7 00 00                            add    byte ptr [rax], al\n"
        "   0x4000a9 00 00                            add    byte ptr [rax], al\n"
    )
    assert await ctrl.execute_and_capture("nearpc --opcode") == expected
    assert await ctrl.execute_and_capture("nearpc -o") == expected

    # A value of 0x100 or more given to -o is the address
    assert await ctrl.execute_and_capture("nearpc -o $pc") == expected
    assert await ctrl.execute_and_capture("nearpc -o $pc 1") == (
        " ► 0x400094 0f 05    <_start+20>    syscall <SYS_read>\n"
    )
    assert await ctrl.execute_and_capture("nearpc -o 0x100") == "Invalid address 0x100\n"

    # The flag does not change the nearpc-num-opcode-bytes setting
    expected = (
        "   0x400080 <_start>       mov    eax, 0                 EAX => 0\n"
        "   0x400085 <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        "   0x40008a <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        " ► 0x400094 <_start+20>    syscall <SYS_read>\n"
        "   0x400096 <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d                add    byte ptr [rax], al\n"
        "   0x40009f                add    byte ptr [rax], al\n"
        "   0x4000a1                add    byte ptr [rax], al\n"
        "   0x4000a3                add    byte ptr [rax], al\n"
        "   0x4000a5                add    byte ptr [rax], al\n"
        "   0x4000a7                add    byte ptr [rax], al\n"
        "   0x4000a9                add    byte ptr [rax], al\n"
    )
    assert await ctrl.execute_and_capture("nearpc") == expected

    # mov rax, 0xffffffffdeadbeef is 7 bytes long, so the column gets wider, and a smaller
    # setting does not cut it
    pwndbg.aglib.memory.write(0x40009D, bytes.fromhex("48c7c0efbeadde"))
    await ctrl.execute("set nearpc-num-opcode-bytes 2")
    expected = (
        "   0x400080 b8 00 00 00 00          <_start>       mov    eax, 0                      EAX => 0\n"
        "   0x400085 bf 37 13 00 00          <_start+5>     mov    edi, 0x1337                 EDI => 0x1337\n"
        "   0x40008a be ef be ad de          <_start+10>    mov    esi, 0xdeadbeef             ESI => 0xdeadbeef\n"
        "   0x40008f b9 10 00 00 00          <_start+15>    mov    ecx, 0x10                   ECX => 0x10\n"
        " ► 0x400094 0f 05                   <_start+20>    syscall <SYS_read>\n"
        "   0x400096 b8 0a 00 00 00          <_start+22>    mov    eax, 0xa                    EAX => 0xa\n"
        "   0x40009b cd 80                   <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d 48 c7 c0 ef be ad de                   mov    rax, 0xffffffffdeadbeef     RAX => 0xffffffffdeadbeef\n"
        "   0x4000a4 00 00                                  add    byte ptr [rax], al\n"
        "   0x4000a6 00 00                                  add    byte ptr [rax], al\n"
        "   0x4000a8 00 00                                  add    byte ptr [rax], al\n"
        "   0x4000aa 00 00                                  add    byte ptr [rax], al\n"
        "   0x4000ac 00 00                                  add    byte ptr [rax], al\n"
        "   0x4000ae 00 00                                  add    byte ptr [rax], al\n"
    )
    assert await ctrl.execute_and_capture("nearpc -o") == expected

    # With a number of bytes, the column has a fixed width and longer instructions are cut,
    # as with the setting
    expected = (
        "   0x400080 b8 00 00 00\x1b[90m...\x1b[0m <_start>       mov    eax, 0                      EAX => 0\n"
        "   0x400085 bf 37 13 00\x1b[90m...\x1b[0m <_start+5>     mov    edi, 0x1337                 EDI => 0x1337\n"
        "   0x40008a be ef be ad\x1b[90m...\x1b[0m <_start+10>    mov    esi, 0xdeadbeef             ESI => 0xdeadbeef\n"
        "   0x40008f b9 10 00 00\x1b[90m...\x1b[0m <_start+15>    mov    ecx, 0x10                   ECX => 0x10\n"
        " ► 0x400094 0f 05          <_start+20>    syscall <SYS_read>\n"
        "   0x400096 b8 0a 00 00\x1b[90m...\x1b[0m <_start+22>    mov    eax, 0xa                    EAX => 0xa\n"
        "   0x40009b cd 80          <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d 48 c7 c0 ef\x1b[90m...\x1b[0m                mov    rax, 0xffffffffdeadbeef     RAX => 0xffffffffdeadbeef\n"
        "   0x4000a4 00 00                         add    byte ptr [rax], al\n"
        "   0x4000a6 00 00                         add    byte ptr [rax], al\n"
        "   0x4000a8 00 00                         add    byte ptr [rax], al\n"
        "   0x4000aa 00 00                         add    byte ptr [rax], al\n"
        "   0x4000ac 00 00                         add    byte ptr [rax], al\n"
        "   0x4000ae 00 00                         add    byte ptr [rax], al\n"
    )
    assert await ctrl.execute_and_capture("nearpc -o 4") == expected


@pytest.mark.requires(arch="x86_64")
async def test_nearpc_highlight_breakpoint(ctrl: Controller) -> None:
    import pwndbg.aglib.symbol
    from pwndbg.dbg_mod import BreakpointLocation

    await ctrl.launch(SYSCALLS_BINARY)

    start_base = pwndbg.aglib.symbol.lookup_symbol_addr("_start")

    bp1 = pwndbg.dbg.selected_inferior().break_at(BreakpointLocation(start_base + 5))
    bp2 = pwndbg.dbg.selected_inferior().break_at(BreakpointLocation(start_base + 22))

    dis = await ctrl.execute_and_capture("nearpc -t 11")
    expected = (
        " ► 0x400080 <_start>       mov    eax, 0                 EAX => 0\n"
        "b+ 0x400085 <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        "   0x40008a <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        "   0x400094 <_start+20>    syscall <SYS_read>\n"
        "b+ 0x400096 <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d                add    byte ptr [rax], al\n"
        "   0x40009f                add    byte ptr [rax], al\n"
        "   0x4000a1                add    byte ptr [rax], al\n"
        "   0x4000a3                add    byte ptr [rax], al\n"
    )
    assert dis == expected

    await ctrl.step_instruction()
    dis = await ctrl.execute_and_capture("nearpc -t 11")

    # When we stop on a breakpoint, we show a special marker
    expected = (
        "   0x400080 <_start>       mov    eax, 0                 EAX => 0\n"
        "b► 0x400085 <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        "   0x40008a <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        "   0x400094 <_start+20>    syscall <SYS_read>\n"
        "b+ 0x400096 <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d                add    byte ptr [rax], al\n"
        "   0x40009f                add    byte ptr [rax], al\n"
        "   0x4000a1                add    byte ptr [rax], al\n"
        "   0x4000a3                add    byte ptr [rax], al\n"
    )
    assert dis == expected

    await ctrl.step_instruction()
    dis = await ctrl.execute_and_capture("nearpc -t 11")
    expected = (
        "   0x400080 <_start>       mov    eax, 0                 EAX => 0\n"
        "b+ 0x400085 <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        " ► 0x40008a <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        "   0x400094 <_start+20>    syscall <SYS_read>\n"
        "b+ 0x400096 <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d                add    byte ptr [rax], al\n"
        "   0x40009f                add    byte ptr [rax], al\n"
        "   0x4000a1                add    byte ptr [rax], al\n"
        "   0x4000a3                add    byte ptr [rax], al\n"
    )
    assert dis == expected

    bp1.set_enabled(False)
    dis = await ctrl.execute_and_capture("nearpc -t 11")
    expected = (
        "   0x400080 <_start>       mov    eax, 0                 EAX => 0\n"
        "   0x400085 <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        " ► 0x40008a <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        "   0x400094 <_start+20>    syscall <SYS_read>\n"
        "b+ 0x400096 <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d                add    byte ptr [rax], al\n"
        "   0x40009f                add    byte ptr [rax], al\n"
        "   0x4000a1                add    byte ptr [rax], al\n"
        "   0x4000a3                add    byte ptr [rax], al\n"
    )
    assert dis == expected

    bp1.set_enabled(True)
    dis = await ctrl.execute_and_capture("nearpc -t 11")
    expected = (
        "   0x400080 <_start>       mov    eax, 0                 EAX => 0\n"
        "b+ 0x400085 <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        " ► 0x40008a <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        "   0x400094 <_start+20>    syscall <SYS_read>\n"
        "b+ 0x400096 <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d                add    byte ptr [rax], al\n"
        "   0x40009f                add    byte ptr [rax], al\n"
        "   0x4000a1                add    byte ptr [rax], al\n"
        "   0x4000a3                add    byte ptr [rax], al\n"
    )
    assert dis == expected

    bp1.remove()
    dis = await ctrl.execute_and_capture("nearpc -t 11")
    expected = (
        "   0x400080 <_start>       mov    eax, 0                 EAX => 0\n"
        "   0x400085 <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        " ► 0x40008a <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        "   0x400094 <_start+20>    syscall <SYS_read>\n"
        "b+ 0x400096 <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d                add    byte ptr [rax], al\n"
        "   0x40009f                add    byte ptr [rax], al\n"
        "   0x4000a1                add    byte ptr [rax], al\n"
        "   0x4000a3                add    byte ptr [rax], al\n"
    )
    assert dis == expected

    bp2.remove()
    dis = await ctrl.execute_and_capture("nearpc -t 11")
    expected = (
        "   0x400080 <_start>       mov    eax, 0                 EAX => 0\n"
        "   0x400085 <_start+5>     mov    edi, 0x1337            EDI => 0x1337\n"
        " ► 0x40008a <_start+10>    mov    esi, 0xdeadbeef        ESI => 0xdeadbeef\n"
        "   0x40008f <_start+15>    mov    ecx, 0x10              ECX => 0x10\n"
        "   0x400094 <_start+20>    syscall <SYS_read>\n"
        "   0x400096 <_start+22>    mov    eax, 0xa               EAX => 0xa\n"
        "   0x40009b <_start+27>    int    0x80 <SYS_unlink>\n"
        "   0x40009d                add    byte ptr [rax], al\n"
        "   0x40009f                add    byte ptr [rax], al\n"
        "   0x4000a1                add    byte ptr [rax], al\n"
        "   0x4000a3                add    byte ptr [rax], al\n"
    )
    assert dis == expected


@pytest.mark.requires(arch="x86_64")
async def test_nearpc_branch_visualization(ctrl: Controller) -> None:
    import pwndbg.color

    await ctrl.launch(BRANCH_VISUALIZATION_BINARY)

    dis = await ctrl.execute_and_capture("nearpc 11")
    dis = pwndbg.color.strip(dis)

    expected = (
        " ► 0x400080 <_start>                            mov    eax, 0     EAX => 0\n"
        "   0x400085 <_start+5>                          cmp    eax, 1     0 - 1\n"
        "   0x400088 <_start+8>                     ┌<   je     B                           <B>\n"
        "                                           │ \n"
        "   0x40008a <_start+10>                    │    add    eax, 2\n"
        "   0x40008d <_start+13>                   ┌─<   jmp    C                           <C>\n"
        "                                          ││ \n"
        "   0x40008f <B>                           │└>   sub    eax, 1\n"
        "   0x400092 <B+3>                         │     cmp    eax, 0\n"
        "   0x400095 <B+6>                         │┌<   jne    C                           <C>\n"
        "                                          ││ \n"
        "   0x400097 <B+8>                         ││    nop   \n"
        "   0x400098 <B+9>                         ││    nop   \n"
        "   0x400099 <C>                           └└>   ret   \n"
    )

    assert dis == expected


@pytest.mark.requires(arch="x86_64")
async def test_nearpc_function(ctrl: Controller) -> None:
    await launch_to(ctrl, bins.initialized_heap, "break_here")
    await ctrl.execute("set disasm-annotations off")
    await ctrl.step_instruction()

    # disassemble current function
    dis = await ctrl.execute_and_capture("nearpc --function")
    expected_break_here = (
        "b+ 0x1001530 <break_here>      push   rbp\n"
        " ► 0x1001531 <break_here+1>    mov    rbp, rsp\n"
        "   0x1001534 <break_here+4>    pop    rbp\n"
        "   0x1001535 <break_here+5>    ret   \n"
    )
    assert dis == expected_break_here

    # disassemble parent function
    await ctrl.select_frame(1)
    dis = (await ctrl.execute_and_capture("nearpc --function")).splitlines()[-4:]
    expected = [
        " ► 0x1001562 <main+34>    xor    eax, eax",
        "   0x1001564 <main+36>    add    rsp, 0x10",
        "   0x1001568 <main+40>    pop    rbp",
        "   0x1001569 <main+41>    ret   ",
    ]
    assert dis == expected

    # disassemble break_here again
    dis = await ctrl.execute_and_capture("nearpc -f (char*)break_here+2")
    # no "►" prefix this time cause we switched to the parent frame:
    assert dis == expected_break_here.replace("►", " ")


STEPSYSCALL_X64_BINARY = bins.stepsyscall


@pytest.mark.requires(arch="x86_64")
@lldb_qemu_user_vmmap
async def test_syscall_annotated_on_pc_address(ctrl: Controller) -> None:
    import pwndbg.aglib

    await ctrl.launch(STEPSYSCALL_X64_BINARY)

    # Enable the heuristic
    await ctrl.execute_and_capture("set heuristic-backwards-disasm on")

    dis = await ctrl.execute_and_capture("nearpc $rip-3 -n -t 11")

    # Data region location can differ based on the system
    buf_addr = int(pwndbg.aglib.symbol.lookup_symbol_addr("buf"))

    expected = (
        "   0x4000b7 <syscall_write_stderr_label+2>    ret   \n"
        " \n"
        "   0x4000b8 <do_read>                         mov    eax, 0          EAX => 0\n"
        "   0x4000bd <do_read+5>                       mov    edi, 0          EDI => 0\n"
        f"   0x4000c2 <do_read+10>                      movabs rsi, buf        RSI => 0x{buf_addr:x} (buf)\n"
        "   0x4000cc <do_read+20>                      mov    edx, 1          EDX => 1\n"
        " ► 0x4000d1 <syscall_read_label>              syscall <SYS_read>\n"
        "   0x4000d3 <syscall_read_label+2>            ret   \n"
        " \n"
        "   0x4000d4 <_start>                          nop   \n"
        "   0x4000d5 <_start+1>                        jmp    label1                      <label1>\n"
        " \n"
        "   0x4000d7 <_start+3>                        nop   \n"
        "   0x4000d8 <label1>                          call   write_stdout                <write_stdout>\n"
    )

    assert dis == expected


PLT_NO_RELRO_LAZY_BINDING_BINARY = bins.reference_bin_plt_pie_no_relro_x86_64


def _plt_addresses(ctrl: Controller, binary: Debuggee) -> tuple[int, int]:
    import pwndbg.aglib.memory
    import pwndbg.aglib.proc
    import pwndbg.aglib.vmmap

    with ctrl.binary_path(binary).open("rb") as stream:
        elf = ELFFile(stream)
        plt = elf.get_section_by_name(".plt")
        got = elf.get_section_by_name(".got.plt")
        assert plt is not None and got is not None
        bias = pwndbg.aglib.proc.binary_base_addr() if elf["e_type"] == "ET_DYN" else 0
        plt_address = bias + int(plt["sh_addr"])
        resolver_slot = bias + int(got["sh_addr"]) + 2 * (elf.elfclass // 8)

    resolver = pwndbg.aglib.memory.read_pointer_width(resolver_slot)
    mapping = pwndbg.aglib.vmmap.find(resolver)
    assert mapping is not None and mapping.execute
    assert "ld-linux" in mapping.objfile
    return plt_address, resolver


def _normalize_plt(
    disassembly: str, plt_address: int, snapshot_plt: int, resolver: int, resolver_name: str
) -> str:
    # The loader selects a resolver for the CPU's XSAVE capabilities. Stripped
    # loaders expose only its address; require the actual GOT entry in that case.
    disassembly = disassembly.replace(f"now={resolver:#x}>", f"now={resolver_name}>")
    disassembly = re.sub(
        r"(?<=now=)_dl_runtime_resolve(?:_[a-z0-9]+)?(?=>)", resolver_name, disassembly
    )

    # Keep the complete instruction/branch snapshot, adjusting only the image's
    # load address. Small instruction immediates and addresses outside it stay exact.
    def rebase(match: re.Match[str]) -> str:
        address = int(match.group(), 16)
        if plt_address <= address < plt_address + 0x2000:
            return hex(address - plt_address + snapshot_plt)
        return match.group()

    return re.sub(r"0x[0-9a-f]+", rebase, disassembly)


@pytest.mark.requires(arch="x86_64")
@lldb_qemu_user_vmmap
async def test_nearpc_plt_jumps_lazy_binding_x86_64(
    ctrl: Controller, request: pytest.FixtureRequest
) -> None:
    """
    Checks that we handle `jmp [rip+offset]` where the address is in writable memory
    """
    import pwndbg.color
    from pwndbg.dbg_mod import DebuggerType

    await launch_to(ctrl, PLT_NO_RELRO_LAZY_BINDING_BINARY, "break_here")

    if pwndbg.dbg.name() != DebuggerType.GDB:
        request.node.add_marker(
            pytest.mark.xfail(reason="LLDB does not correctly find the symbol names", strict=True)
        )

    PLT_ADDRESS, resolver = _plt_addresses(ctrl, PLT_NO_RELRO_LAZY_BINDING_BINARY)
    dis_0 = await ctrl.execute_and_capture(f"nearpc {PLT_ADDRESS} -r 0 -t 15")
    dis_0 = pwndbg.color.strip(dis_0)

    expected_0 = (
        " ► 0x5555555556a0                                ┌┌┌┌─>   push   qword ptr [rip + 0x11a2]\n"
        "   0x5555555556a6                                ╎╎╎╎     jmp    qword ptr [rip + 0x11a4]    <[0x555555556850], now=_dl_runtime_resolve_xsavec>\n"
        "                                                 ╎╎╎╎  \n"
        "   0x5555555556ac                                ╎╎╎╎     nop    dword ptr [rax]\n"
        "   0x5555555556b0 <puts@plt>                     ╎╎╎╎┌<   jmp    qword ptr [rip + 0x11a2]    <[puts@got[plt]], now=puts@plt+6>\n"
        "                                                 ╎╎╎╎│ \n"
        "   0x5555555556b6 <puts@plt+6>                   ╎╎╎╎└>   push   0\n"
        "   0x5555555556bb <puts@plt+11>                  ╎╎╎└─<   jmp    0x5555555556a0              <0x5555555556a0>\n"
        "                                                 ╎╎╎   \n"
        "   0x5555555556c0 <printf@plt>                   ╎╎╎ ┌<   jmp    qword ptr [rip + 0x119a]    <[printf@got[plt]], now=printf@plt+6>\n"
        "                                                 ╎╎╎ │ \n"
        "   0x5555555556c6 <printf@plt+6>                 ╎╎╎ └>   push   1\n"
        "   0x5555555556cb <printf@plt+11>                ╎╎└──<   jmp    0x5555555556a0              <0x5555555556a0>\n"
        "                                                 ╎╎    \n"
        "   0x5555555556d0 <write@plt>                    ╎╎  ┌<   jmp    qword ptr [rip + 0x1192]    <[write@got[plt]], now=write@plt+6>\n"
        "                                                 ╎╎  │ \n"
        "   0x5555555556d6 <write@plt+6>                  ╎╎  └>   push   2\n"
        "   0x5555555556db <write@plt+11>                 ╎└───<   jmp    0x5555555556a0              <0x5555555556a0>\n"
        "                                                 ╎     \n"
        "   0x5555555556e0 <srand@plt>                    ╎   ┌<   jmp    qword ptr [rip + 0x118a]    <[srand@got[plt]], now=srand@plt+6>\n"
        "                                                 ╎   │ \n"
        "   0x5555555556e6 <srand@plt+6>                  ╎   └>   push   3\n"
        "   0x5555555556eb <srand@plt+11>                 └────<   jmp    0x5555555556a0              <0x5555555556a0>\n"
    )

    assert (
        _normalize_plt(dis_0, PLT_ADDRESS, 0x5555555556A0, resolver, "_dl_runtime_resolve_xsavec")
        == expected_0
    )

    break_at_sym("break_here")
    await ctrl.cont()

    dis_1 = await ctrl.execute_and_capture(f"nearpc {PLT_ADDRESS} -r 0 -t 15")
    dis_1 = pwndbg.color.strip(dis_1)

    # At this point, some of the symbols have been resolved
    expected_1 = (
        " ► 0x5555555556a0                                 ┌┌┌┌>   push   qword ptr [rip + 0x11a2]\n"
        "   0x5555555556a6                                 ╎╎╎╎    jmp    qword ptr [rip + 0x11a4]    <[0x555555556850], now=_dl_runtime_resolve_xsavec>\n"
        "                                                  ╎╎╎╎ \n"
        "   0x5555555556ac                                 ╎╎╎╎    nop    dword ptr [rax]\n"
        "   0x5555555556b0 <puts@plt>                      ╎╎╎╎    jmp    qword ptr [rip + 0x11a2]    <[puts@got[plt]], now=puts>\n"
        "                                                  ╎╎╎╎ \n"
        "   0x5555555556b6 <puts@plt+6>                    ╎╎╎╎    push   0\n"
        "   0x5555555556bb <puts@plt+11>                   ╎╎╎└<   jmp    0x5555555556a0              <0x5555555556a0>\n"
        "                                                  ╎╎╎  \n"
        "   0x5555555556c0 <printf@plt>                    ╎╎╎     jmp    qword ptr [rip + 0x119a]    <[printf@got[plt]], now=printf>\n"
        "                                                  ╎╎╎  \n"
        "   0x5555555556c6 <printf@plt+6>                  ╎╎╎     push   1\n"
        "   0x5555555556cb <printf@plt+11>                 ╎╎└─<   jmp    0x5555555556a0              <0x5555555556a0>\n"
        "                                                  ╎╎   \n"
        "   0x5555555556d0 <write@plt>                     ╎╎ ┌<   jmp    qword ptr [rip + 0x1192]    <[write@got[plt]], now=write@plt+6>\n"
        "                                                  ╎╎ │ \n"
        "   0x5555555556d6 <write@plt+6>                   ╎╎ └>   push   2\n"
        "   0x5555555556db <write@plt+11>                  ╎└──<   jmp    0x5555555556a0              <0x5555555556a0>\n"
        "                                                  ╎    \n"
        "   0x5555555556e0 <srand@plt>                     ╎  ┌<   jmp    qword ptr [rip + 0x118a]    <[srand@got[plt]], now=srand@plt+6>\n"
        "                                                  ╎  │ \n"
        "   0x5555555556e6 <srand@plt+6>                   ╎  └>   push   3\n"
        "   0x5555555556eb <srand@plt+11>                  └───<   jmp    0x5555555556a0              <0x5555555556a0>\n"
    )

    assert (
        _normalize_plt(dis_1, PLT_ADDRESS, 0x5555555556A0, resolver, "_dl_runtime_resolve_xsavec")
        == expected_1
    )


I386_PLT_NO_RELRO_LAZY_BINDING_BINARY = bins.reference_bin_plt_no_pie_no_relro_i386.on(
    "x86-linux-gnu"
)


@pytest.mark.requires(arch=("x86", "x86_64"))
@lldb_qemu_user_vmmap
async def test_nearpc_plt_jumps_lazy_binding_i386(
    ctrl: Controller, request: pytest.FixtureRequest
) -> None:
    """
    Checks that we handle `jmp [literal_address]` where the address is in writable memory
    """
    import pwndbg.color
    from pwndbg.dbg_mod import DebuggerType

    await launch_to(ctrl, I386_PLT_NO_RELRO_LAZY_BINDING_BINARY, "break_here")

    if pwndbg.dbg.name() != DebuggerType.GDB:
        request.node.add_marker(
            pytest.mark.xfail(reason="LLDB does not correctly find the symbol names", strict=True)
        )

    PLT_ADDRESS, resolver = _plt_addresses(ctrl, I386_PLT_NO_RELRO_LAZY_BINDING_BINARY)
    dis = await ctrl.execute_and_capture(f"nearpc {PLT_ADDRESS} -r 0 -t 21")
    dis = pwndbg.color.strip(dis)

    expected = (
        " ► 0x11490                                           ┌┌┌┌┌>   push   dword ptr [_GLOBAL_OFFSET_TABLE_+4]\n"
        "   0x11496                                           ╎╎╎╎╎    jmp    dword ptr [_GLOBAL_OFFSET_TABLE_+8] <[_GLOBAL_OFFSET_TABLE_+8], now=_dl_runtime_resolve>\n"
        "                                                     ╎╎╎╎╎ \n"
        "   0x1149c                                           ╎╎╎╎╎    nop   \n"
        "   0x1149d                                           ╎╎╎╎╎    nop   \n"
        "   0x1149e                                           ╎╎╎╎╎    nop   \n"
        "   0x1149f                                           ╎╎╎╎╎    nop   \n"
        "   0x114a0 <__libc_start_main@plt>                   ╎╎╎╎╎    jmp    dword ptr [__libc_start_main@got.plt] <[__libc_start_main@got.plt], now=__libc_start_main>\n"
        "                                                     ╎╎╎╎╎ \n"
        "   0x114a6 <__libc_start_main@plt+6>                 ╎╎╎╎╎    push   0\n"
        "   0x114ab <__libc_start_main@plt+11>                ╎╎╎╎└<   jmp    0x11490                     <0x11490>\n"
        "                                                     ╎╎╎╎  \n"
        "   0x114b0 <puts@plt>                                ╎╎╎╎┌<   jmp    dword ptr [puts@got[plt]]   <[puts@got[plt]], now=puts@plt+6>\n"
        "                                                     ╎╎╎╎│ \n"
        "   0x114b6 <puts@plt+6>                              ╎╎╎╎└>   push   8\n"
        "   0x114bb <puts@plt+11>                             ╎╎╎└─<   jmp    0x11490                     <0x11490>\n"
        "                                                     ╎╎╎   \n"
        "   0x114c0 <printf@plt>                              ╎╎╎ ┌<   jmp    dword ptr [printf@got[plt]] <[printf@got[plt]], now=printf@plt+6>\n"
        "                                                     ╎╎╎ │ \n"
        "   0x114c6 <printf@plt+6>                            ╎╎╎ └>   push   0x10\n"
        "   0x114cb <printf@plt+11>                           ╎╎└──<   jmp    0x11490                     <0x11490>\n"
        "                                                     ╎╎    \n"
        "   0x114d0 <write@plt>                               ╎╎  ┌<   jmp    dword ptr [write@got[plt]]  <[write@got[plt]], now=write@plt+6>\n"
        "                                                     ╎╎  │ \n"
        "   0x114d6 <write@plt+6>                             ╎╎  └>   push   0x18\n"
        "   0x114db <write@plt+11>                            ╎└───<   jmp    0x11490                     <0x11490>\n"
        "                                                     ╎     \n"
        "   0x114e0 <srand@plt>                               ╎   ┌<   jmp    dword ptr [srand@got[plt]]  <[srand@got[plt]], now=srand@plt+6>\n"
        "                                                     ╎   │ \n"
        "   0x114e6 <srand@plt+6>                             ╎   └>   push   0x20\n"
        "   0x114eb <srand@plt+11>                            └────<   jmp    0x11490                     <0x11490>\n"
    )

    # In some platforms (Fedora), it uses the `_impl` symbol instead.
    # This simplifies the test so can just compare against one expected output
    dis = dis.replace("__libc_start_main_impl", "__libc_start_main")

    assert _normalize_plt(dis, PLT_ADDRESS, 0x11490, resolver, "_dl_runtime_resolve") == expected
