from __future__ import annotations


def parse_config_line(line: str) -> tuple[str, str] | None:
    """Split one line of a kernel config into its name and value.

    A value can contain "=" itself, e.g. ``CONFIG_CMDLINE="console=ttyS0 root=/dev/vda"``,
    so the line is split at the first one only. Blank lines and comments are not settings.
    """
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        return None

    name, value = line.split("=", 1)
    return name, value


def parse_config_text(config_text: str) -> dict[str, str]:
    """Parse the text of a kernel config file into a name to value mapping."""
    res: dict[str, str] = {}

    for line in config_text.splitlines():
        parsed = parse_config_line(line)
        if parsed is not None:
            res[parsed[0]] = parsed[1]

    return res
