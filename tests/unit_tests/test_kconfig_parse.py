from __future__ import annotations

import pytest

from pwndbg.lib.kconfig_parse import parse_config_line
from pwndbg.lib.kconfig_parse import parse_config_text

# A .config file as the kernel's olddefconfig writes it, including two values that
# contain "=" themselves.
CONFIG = """\
#
# Automatically generated file; DO NOT EDIT.
#
CONFIG_LOCALVERSION="-custom"
CONFIG_CMDLINE="console=ttyS0 root=/dev/vda"
CONFIG_DEFAULT_HOSTNAME="host=1"
# CONFIG_DEBUG_INFO is not set
CONFIG_SMP=y
CONFIG_ZONE_DMA=y
"""


def test_value_may_contain_equals() -> None:
    assert parse_config_line('CONFIG_CMDLINE="console=ttyS0 root=/dev/vda"') == (
        "CONFIG_CMDLINE",
        '"console=ttyS0 root=/dev/vda"',
    )


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("CONFIG_SMP=y", ("CONFIG_SMP", "y")),
        ("CONFIG_A=", ("CONFIG_A", "")),
        ("CONFIG_A=b=c", ("CONFIG_A", "b=c")),
        ("  CONFIG_A=y  \n", ("CONFIG_A", "y")),
        ("", None),
        ("#", None),
        ("# CONFIG_DEBUG_INFO is not set", None),
        ("not a setting", None),
    ],
)
def test_line_shapes(line: str, expected: tuple[str, str] | None) -> None:
    assert parse_config_line(line) == expected


def test_text_parse_keeps_every_setting() -> None:
    assert parse_config_text(CONFIG) == {
        "CONFIG_LOCALVERSION": '"-custom"',
        "CONFIG_CMDLINE": '"console=ttyS0 root=/dev/vda"',
        "CONFIG_DEFAULT_HOSTNAME": '"host=1"',
        "CONFIG_SMP": "y",
        "CONFIG_ZONE_DMA": "y",
    }


def test_text_parse_handles_crlf() -> None:
    assert parse_config_text('CONFIG_A=y\r\nCONFIG_CMDLINE="a=b"\r\n') == {
        "CONFIG_A": "y",
        "CONFIG_CMDLINE": '"a=b"',
    }
