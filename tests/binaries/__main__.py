"""Build fixture binaries without starting a debugger."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import build_binaries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=("host", "qemu_user"))
    parser.add_argument("-j", "--jobs", type=int)
    args = parser.parse_args()
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be positive")
    directory = Path(__file__).resolve().parent / args.group
    return 0 if build_binaries(directory, args.jobs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
