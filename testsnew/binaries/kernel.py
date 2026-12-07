"""Boot images, symbols and CPU variants for the kernel tests."""

from __future__ import annotations

import functools
import sys
import tomllib
from dataclasses import dataclass
from dataclasses import replace
from pathlib import Path

from testsnew.harness.model import Target
from testsnew.harness.paths import KERNEL_IMAGES
from testsnew.harness.paths import TESTSNEW

# Target arch -> boot image prefix and architecture suffix in the downloaded bundle.
LINUX_KERNEL_ARCHES = {"aarch64": ("Image", "arm64"), "x86_64": ("bzImage", "x86_64")}


@dataclass(frozen=True)
class KernelImage:
    arch: str
    release: str
    case_id: str
    image: Path
    symbols: Path
    rootfs: Path
    la57: bool = False

    @classmethod
    def linux(cls, arch: str, *, bundle: str, release: str) -> KernelImage:
        prefix, file_arch = LINUX_KERNEL_ARCHES[arch]
        suffix = f"{bundle}-{file_arch}"
        return cls(
            arch=arch,
            release=release,
            case_id=bundle.removeprefix("linux-"),
            image=KERNEL_IMAGES / f"{prefix}-{suffix}",
            symbols=KERNEL_IMAGES / f"vmlinux-{suffix}",
            rootfs=KERNEL_IMAGES / f"alpine-{file_arch}.img",
        )

    def unavailable_reason(self) -> str | None:
        for path in (self.rootfs, self.image, self.symbols):
            if not path.is_file():
                return f"missing {path.name} (run ./scripts/download-kernel-images.sh)"
        return None


@functools.cache
def select(target: Target) -> tuple[KernelImage, ...]:
    """Image and CPU configurations for a test, including images still to be downloaded."""
    if target.os != "linux" or target.arch not in LINUX_KERNEL_ARCHES:
        return ()
    with (TESTSNEW / "kernels.toml").open("rb") as f:
        catalog = tomllib.load(f)
    entries = catalog.get("images")
    if not isinstance(entries, list) or not entries:
        raise ValueError("kernels.toml must contain at least one [[images]] entry")
    images: list[KernelImage] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("kernels.toml images must be [[images]] tables")
        bundle, release, arches = entry.get("bundle"), entry.get("release"), entry.get("arches")
        if (
            not isinstance(bundle, str)
            or not bundle.strip()
            or not isinstance(release, str)
            or not release.strip()
        ):
            raise ValueError("each kernels.toml image needs non-empty bundle and release strings")
        if (
            not isinstance(arches, list)
            or not arches
            or any(not isinstance(arch, str) or arch not in LINUX_KERNEL_ARCHES for arch in arches)
        ):
            raise ValueError(f"kernels.toml image {bundle!r} must list supported arches")
        if target.arch in arches:
            images.append(KernelImage.linux(target.arch, bundle=bundle, release=release))
    if not images:
        raise ValueError(f"kernels.toml has no images for Linux {target.arch}")
    la57 = catalog.get("variants", {}).get(target.arch, {}).get("la57", False)
    if not isinstance(la57, bool) or (la57 and target.arch != "x86_64"):
        raise ValueError("kernels.toml la57 must be a boolean and can only be enabled for x86_64")
    if la57:
        images += [replace(image, case_id=f"{image.case_id}-la57", la57=True) for image in images]
    case_ids = [image.case_id for image in images]
    if len(set(case_ids)) != len(case_ids):
        raise ValueError(f"duplicate Linux {target.arch} image IDs in kernels.toml")
    return tuple(images)


def main() -> int:
    """Fail CI if any image required by the kernel matrix is unavailable."""
    missing = {
        reason
        for arch in LINUX_KERNEL_ARCHES
        for image in select(Target(arch, "linux"))
        if (reason := image.unavailable_reason()) is not None
    }
    if missing:
        for reason in sorted(missing):
            print(reason, file=sys.stderr)
        return 1
    print("All kernel images required by kernels.toml are available.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
