"""
Builds the test binaries: `python -m tests.binaries.host [name ...]`.
"""

from __future__ import annotations

import argparse
import shlex
import sys

from .. import builder
from . import BUILD_DIR
from . import TARGETS
from . import new_builder
from . import report


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tests.binaries.host",
        description="Build the test binaries (all the ones this host can build, by default).",
    )
    parser.add_argument(
        "names", nargs="*", help="binaries to build, e.g. reference-binary.native.out"
    )
    parser.add_argument("-j", "--jobs", type=int, default=None, help="parallel builds")
    parser.add_argument(
        "--list", action="store_true", help="list the binaries, and why some can't be built here"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="print the build commands instead of running them"
    )
    args = parser.parse_args()

    unknown = [name for name in args.names if name not in TARGETS]
    if unknown:
        parser.error(f"unknown binaries: {', '.join(unknown)}")
    targets = [TARGETS[name] for name in args.names] if args.names else list(TARGETS.values())

    if args.list:
        for t in targets:
            reason = t.unavailable_reason()
            print(f"{t.name:<50} {'ok' if reason is None else f'unavailable: {reason}'}")
        return 0

    b = new_builder(args.jobs)
    if args.dry_run:
        for t in targets:
            reason = t.unavailable_reason()
            if reason is not None:
                print(f"# {t.name}: unavailable: {reason}")
                continue
            try:
                commands = b.commands(t, BUILD_DIR / t.name)
            except builder.ToolNotFound as e:
                print(f"# {t.name}: {e}")
                continue
            for argv, env in commands:
                print(" ".join([*(f"{k}={v}" for k, v in env.items()), shlex.join(argv)]))
        return 0

    results = b.build(targets)
    return 1 if report(results) else 0


if __name__ == "__main__":
    sys.exit(main())
