from __future__ import annotations

import argparse

from . import BUILD_GROUPS
from . import build_binaries
from .builder import DEFAULT_JOBS


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=BUILD_GROUPS)
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=DEFAULT_JOBS,
        help="Number of parallel build jobs (default: %(default)s)",
    )
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    return 0 if build_binaries(args.group, args.jobs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
