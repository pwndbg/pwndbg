"""Boot images, symbols and CPU variants for the kernel tests."""

from __future__ import annotations

import functools
import sys
import tomllib
from dataclasses import dataclass
from dataclasses import replace
from pathlib import Path

from testsnew.harness.model import Target
from testsnew.harness.paths import REPO_ROOT
from testsnew.harness.paths import TESTSNEW

_KIMAGES = REPO_ROOT / "tests/binaries/kernel-images"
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
    def linux(cls, arch: str, release: str, *, bundle: str | None = None) -> KernelImage:
        prefix, file_arch = LINUX_KERNEL_ARCHES[arch]
        image_name = bundle or f"linux-{release}"
        suffix = f"{image_name}-{file_arch}"
        return cls(
            arch=arch,
            release=release,
            case_id=bundle or release,
            image=_KIMAGES / f"{prefix}-{suffix}",
            symbols=_KIMAGES / f"vmlinux-{suffix}",
            rootfs=_KIMAGES / f"alpine-{file_arch}.img",
        )

    def unavailable_reason(self) -> str | None:
        for path in (self.rootfs, self.image, self.symbols):
            if not path.is_file():
                return f"missing {path.name} (run ./scripts/download-kernel-images.sh)"
        return None


@functools.cache
def select(target: Target, *, variants: bool = False) -> tuple[KernelImage, ...]:
    """Image and CPU configurations for a test, including images still to be downloaded."""
    if target.os != "linux" or target.arch not in LINUX_KERNEL_ARCHES:
        return ()
    with (TESTSNEW / "kernels.toml").open("rb") as f:
        linux = tomllib.load(f)["linux"]
    catalog = linux[target.arch]
    versions = catalog["versions"]
    if (
        not isinstance(versions, list)
        or not versions
        or not all(isinstance(version, str) and version.strip() for version in versions)
    ):
        raise ValueError(
            f"kernels.toml must list at least one Linux {target.arch} version as a string"
        )
    if len(set(versions)) != len(versions):
        raise ValueError(f"duplicate Linux {target.arch} version in kernels.toml")
    upstream = tuple(KernelImage.linux(target.arch, version) for version in versions)
    if not variants:
        return upstream
    images = list(upstream)
    for bundle, release in linux.get("ack", {}).items():
        images.append(KernelImage.linux(target.arch, release, bundle=bundle))
    if catalog.get("la57", False):
        images += [replace(image, case_id=f"{image.case_id}-la57", la57=True) for image in images]
    return tuple(images)


def main() -> int:
    """Fail CI if any image required by the kernel matrix is unavailable."""
    missing = {
        reason
        for arch in LINUX_KERNEL_ARCHES
        for image in select(Target(arch, "linux"), variants=True)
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
