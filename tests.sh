#!/usr/bin/env bash
cd "$(dirname "$0")" || exit 1
if [[ -n ${TESTSNEW_PYTHON:-} ]]; then
    exec "$TESTSNEW_PYTHON" -m testsnew "$@"
fi
exec uv run --group tests -m testsnew "$@"
