from __future__ import annotations

import os
from pathlib import Path


def get_binary(name: str) -> Path:
    return Path(os.environ.get("TEST_BINARIES_ROOT", "/")) / name
