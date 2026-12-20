from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from pathlib import Path

from ...buildsystem.qemu_recipes import QemuArch
from ...host import Controller

QemuLauncher = Callable[[Controller, str, QemuArch], Awaitable[None]]
QemuBinaryLauncher = Callable[[Controller, Path, QemuArch], Awaitable[None]]
