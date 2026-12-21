from __future__ import annotations

from ....host import Controller
from .. import QemuLauncher
from . import context_disasm

LOONGARCH64_PREAMBLE = """
.text
.globl _start
_start:

"""

LOONGARCH64_BRANCHES = f"""
{LOONGARCH64_PREAMBLE}

one:
    beqz $a0, two
    nop
    nop

two:
    la $t0, func
    jirl $ra,$t0,0
    b end
    nop
    nop

func:
    add.d $a0,$a0,$a1
    jr $ra
    nop

end:
    nop
    nop
    nop

"""


async def test_loongarch64_simple_branches(
    ctrl: Controller, qemu_assembly_run: QemuLauncher
) -> None:
    await qemu_assembly_run(ctrl, LOONGARCH64_BRANCHES, "loongarch64")

    dis = await context_disasm(ctrl)

    expected = (
        "LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA\n"
        "───────────────────[ DISASM / loongarch64 / set emulate on ]────────────────────\n"
        " ► 0x1010190 <_start>  ✔ beqz   $a0, two                    <two>\n"
        "    ↓\n"
        "   0x101019c <two>       pcalau12i $t0, 0\n"
        "   0x10101a0 <two+4>     addi.d $t0, $t0, 0x1b4\n"
        "   0x10101a4 <two+8>     jirl   $ra, $t0, 0\n"
        " \n"
        "   0x10101a8 <two+12>    b      end                         <end>\n"
        "    ↓\n"
        "   0x10101c0 <end>       nop   \n"
        "   0x10101c4 <end+4>     nop   \n"
        "   0x10101c8 <end+8>     nop   \n"
        "────────────────────────────────────────────────────────────────────────────────\n"
    )

    assert dis == expected
