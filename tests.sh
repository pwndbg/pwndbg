#!/usr/bin/env bash
cd "$(dirname "$0")" || exit 1
if [[ ${PWNDBG_NO_UV:-} == 1 ]]; then
    exec python3 -m testsnew "$@"
fi
exec uv run --group tests -m testsnew "$@"
