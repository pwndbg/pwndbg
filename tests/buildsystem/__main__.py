from __future__ import annotations

import argparse

from . import RECIPES
from . import build_binaries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=RECIPES)
    parser.add_argument("-j", "--jobs", type=int)
    args = parser.parse_args()
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be positive")
    return 0 if build_binaries(args.group, args.jobs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
