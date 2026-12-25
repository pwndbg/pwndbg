from __future__ import annotations

import os
import os.path
import shutil
import stat
import subprocess
import sys
import typing
from pathlib import Path

ANDROID_NDK = os.environ.get("PWNDBG_ANDROID_NDK")


def check_file_type(file_path: Path) -> str | None:
    with open(str(file_path), 'rb') as f:
        header = f.read(4)

    if header == b'\x7fELF':
        return "ELF"
    elif header == b'\xfe\xed\xfa\xce':
        return "Mach-O 32-bit (Little Endian)"
    elif header == b'\xfe\xed\xfa\xcf':
        return "Mach-O 64-bit (Little Endian)"
    elif header == b'\xce\xfa\xed\xfe':
        return "Mach-O 32-bit (Big Endian)"
    elif header == b'\xcf\xfa\xed\xfe':
        return "Mach-O 64-bit (Big Endian)"
    elif header == b'\xca\xfe\xba\xbe':
        return "Mach-O Fat Binary (Universal, Little Endian)"
    elif header == b'\xbe\xba\xfe\xca':
        return "Mach-O Fat Binary (Universal, Big Endian)"
    else:
        return None


def eprint(msg: str):
    print(msg, file=sys.stderr)


def try_run(args: list[str]) -> str | None:
    """Like `run`, but returns None instead of bailing out when the command fails."""
    result = subprocess.run(args, capture_output=True)
    if result.returncode != 0:
        return None
    return result.stdout.decode("utf-8")


def run(args: list[str], no_error=False) -> str:
    result = subprocess.run(args, capture_output=True)
    if result.returncode != 0:
        if no_error:
            eprint(result.stderr)
            eprint(f"WARNING: Command failed with return code {result.returncode}: {args}")
            return ''

        eprint(result.stderr)
        eprint(f"Command failed with return code {result.returncode}: {args}")
        sys.exit(result.returncode)
    return result.stdout.decode("utf-8")


def iter_macho_deps(binary_path: Path) -> typing.Iterator[Path]:
    for line in run(["otool", "-L", str(binary_path)]).splitlines():
        line = line.strip()
        if not line.startswith('/nix/store/'):
            continue

        splited = line.split(' (', 1)
        if len(splited) != 2:
            continue

        lib_path = Path(splited[0])
        if not lib_path.exists():
            eprint(f'WARNING: skipping not exists file={lib_path}')
            continue

        yield lib_path


def stripped_strs(strs: typing.Iterable[str]) -> typing.Iterable[str]:
    return (cleaned for x in strs for cleaned in [x.strip()] if cleaned != "")


def parse_rpaths(raw_rpath: str) -> list[str]:
    # An empty entry means "current working directory" to the loader, drop those.
    return list(stripped_strs(raw_rpath.split(":")))


def iter_elf_deps(binary_path: Path) -> typing.Iterator[Path]:
    def get_rpaths(exe: str) -> typing.Iterable[str]:
        return parse_rpaths(run(["patchelf", "--print-rpath", exe]))

    def resolve_origin(origin: str, paths: typing.Iterable[str]) -> typing.Iterable[str]:
        return (path.replace("$ORIGIN", origin).replace("${ORIGIN}", origin) for path in paths)

    def get_needed(exe: str) -> typing.Iterable[str]:
        return stripped_strs(run(["patchelf", "--print-needed", exe]).splitlines())

    def resolve_paths(needed: typing.Iterable[str], rpaths: list[str]) -> typing.Iterable[str]:
        existing_paths = lambda lib, paths: (
            abs_path for path in paths for abs_path in [os.path.join(path, lib)]
            if os.path.exists(abs_path)
        )
        for lib in needed:
            for found in [next(existing_paths(lib, rpaths), None)]:
                if found is None:
                    eprint(f"WARNING: can't find {lib} in {rpaths}")
                    continue

                yield found

    dirname = os.path.dirname(str(binary_path))
    rpaths_raw = list(get_rpaths(str(binary_path)))
    rpaths_raw = [dirname] if rpaths_raw == [] else rpaths_raw
    rpaths = list(resolve_origin(dirname, rpaths_raw))
    if ANDROID_NDK:
        rpaths.append(os.path.join(ANDROID_NDK, 'lib'))
    for path in (x for x in resolve_paths(get_needed(str(binary_path)), rpaths) if x is not None):
        if not path.startswith('/nix/store/'):
            continue
        if ANDROID_NDK and Path(path).is_relative_to(ANDROID_NDK):
            continue
        yield Path(path)


if sys.platform == 'darwin':
    iter_deps = iter_macho_deps
else:
    iter_deps = iter_elf_deps


def iter_deps_recursive(binary_path: Path, depth: int=None, visited: set[Path]=None)  -> typing.Iterator[Path]:
    is_first = depth is None
    if depth is None:
        depth = 0
    if visited is None:
        visited = set()

    if depth > 20:
        raise ValueError(f'depth exceeded {depth}')

    binary_path = Path(os.path.normpath(binary_path))
    if binary_path in visited:
        return

    visited.add(binary_path)
    if not is_first:
        yield binary_path

    for dep in iter_deps(binary_path):
        yield from iter_deps_recursive(dep, depth=depth + 1, visited=visited)


def iter_dir_recursive(dir_path: Path, depth: int = None, visited: set[Path] = None) -> typing.Iterator[
    tuple[Path, list[Path]]]:
    if depth is None:
        depth = 0
    if visited is None:
        visited = set()

    if depth > 20:
        raise ValueError(f'depth exceeded {depth}')

    if dir_path in visited:
        return

    visited.add(dir_path)

    stored_dirs = []
    stored_files = []

    for entry in dir_path.iterdir():
        if entry.is_dir():
            stored_dirs.append(entry)
        elif entry.is_file():
            stored_files.append(entry)
        else:
            eprint(f"WARNING: Unrecognized entry {entry}")
            continue

    yield dir_path, stored_files
    del stored_files

    for subdir in stored_dirs:
        yield from iter_dir_recursive(subdir, depth=depth + 1, visited=visited)


def cleanup_nixrefs(binary_path: Path):
    # Modify the binary to replace references to actual Nix store paths (e.g., /nix/store/valid-hash)
    # with invalid or placeholder paths (e.g., /nix/store/invalid-hash), ensuring the binary
    # doesn’t inadvertently depend on specific Nix store contents.
    run(['nuke-refs', str(binary_path)])

    if sys.platform == 'darwin':
        # Force an "ad-hoc" code signature on the binary (using '-' as the identity placeholder).
        # This is typically used to satisfy macOS code signing requirements without a valid signing certificate.
        # The `-f` option forces re-signing if the binary is already signed.
        run(['codesign', '-f', '-s', '-', str(binary_path)], no_error=True)


def patch_library_macho(binary_path: Path, root_dst: Path, *, is_exe: bool):
    lib_dir = root_dst / 'lib'
    if is_exe:
        # For executable files (e.g., /abs/exe/gdb), replace absolute library paths with paths relative to the executable.
        # Example: replace /abs/lib/libLLVM.dylib with @executable_path/../lib/libLLVM.dylib
        # This makes the executable locate libraries in its own relative directory structure at runtime.
        prefix_lib = '@executable_path/'
    else:
        # For shared libraries (e.g., /abs/lib/python3.12/capstone/foo.dylib), replace absolute library paths with paths relative to the library.
        # Example: replace /abs/lib/libiconv.2.dylib with @loader_path/../../libiconv.2.dylib
        # This allows libraries to locate dependencies in a relative directory structure without absolute paths.
        prefix_lib = '@loader_path/'

    # When `binary_path` is already patched. `iter_deps` should return empty list
    for src_lib_path in iter_deps(binary_path):
        dst_lib_path = lib_dir / src_lib_path.name

        rel_path = os.path.relpath(dst_lib_path, binary_path.parent)
        print(f'Patching {binary_path.name}: {src_lib_path.name}->{rel_path}')
        run(["install_name_tool", "-change", str(src_lib_path), prefix_lib + rel_path, str(binary_path)])

    cleanup_nixrefs(binary_path)

def patch_library_elf(binary_path: Path, root_dst: Path, *, is_exe: bool):
    # Ensure that $ORIGIN resolves relative to the actual binary's resolved location,
    # not the symlink's location.
    #
    # Using symlinks can cause issues, for example:
    # lib/python3.12/site-packages/lldb/_lldb.cpython-312-aarch64-linux-gnu.so -> ../../../liblldb.so.19.1.1
    #
    # On Linux, $ORIGIN is resolved based on the location of the symlink itself,
    # not the resolved target location of the binary. This behavior can lead to
    # runtime errors if the symlink points to a path outside the expected structure.
    #
    # On macOS, the equivalent mechanism `@loader_path` correctly (sic!) resolves relative
    # to the binary's actual location, even when symlinks are involved.
    #
    # To maintain compatibility and avoid such issues, symlinks should be avoided
    # in scenarios where $ORIGIN is used.

    prefix_lib = '$ORIGIN/'
    rel_path = Path(os.path.relpath(root_dst, binary_path.parent)) / 'lib'
    rpath = prefix_lib + str(rel_path)

    print(f'Patching {binary_path.name}')

    if ANDROID_NDK:
        existing = parse_rpaths(run(["patchelf", "--print-rpath", str(binary_path)]))
        local = [p for p in existing if p.partition('/')[0] in ('$ORIGIN', '${ORIGIN}')]
        rpath = ':'.join(dict.fromkeys([*local, rpath]))

    if ANDROID_NDK or next(iter_deps(binary_path), None) is not None:
        if is_exe and not ANDROID_NDK:
            interpreter_path = Path(run(["patchelf", "--print-interpreter", str(binary_path)]).strip())
            run(["patchelf", "--set-interpreter", interpreter_path.name, "--set-rpath", rpath, str(binary_path)])
        else:
            run(["patchelf", "--set-rpath", rpath, str(binary_path)])

    cleanup_nixrefs(binary_path)


def is_elf_exe(path: Path) -> bool:
    return check_file_type(path) == "ELF" and bool(path.stat().st_mode & stat.S_IXUSR)


def patch_venv_exe_rpath_elf(binary_path: Path, root_dst: Path):
    # Executables shipped inside the venv, e.g.
    # site-packages/lldb_for_pwndbg/_vendor/bin/lldb, come from prebuilt PyPI
    # wheels rather than from the Nix store. `bundle_library` has nothing to do
    # for them, since none of their dependencies live in /nix/store, so they
    # would otherwise keep resolving libc/libm/... against the *host* instead of
    # against the glibc we bundle. That breaks as soon as the host is different
    # from what the wheel was built against.
    # See https://github.com/pwndbg/pwndbg/issues/4081.
    #
    # The rpath is extended, never replaced: lldb ships RUNPATH=$ORIGIN/../lib,
    # which is how it finds its own libpython_loader_lldb.so and liblldb_stub.so.
    bundle_lib = '$ORIGIN/' + str(Path(os.path.relpath(root_dst, binary_path.parent)) / 'lib')

    raw_rpath = try_run(["patchelf", "--print-rpath", str(binary_path)])
    if raw_rpath is None:
        # Statically linked, e.g. ziglang/zig, so there is no .dynamic section.
        print(f'SkippingRpath {binary_path.name}, not dynamically linked')
        return

    rpaths = parse_rpaths(raw_rpath)
    if bundle_lib in (path.replace('${ORIGIN}', '$ORIGIN') for path in rpaths):
        # Some wheels, e.g. gdb_for_pwndbg, already ship the right RUNPATH.
        print(f'SkippingRpath {binary_path.name}, already points at {bundle_lib}')
        return

    print(f'PatchingRpath {binary_path.name}: {rpaths}+[{bundle_lib}]')
    run(["patchelf", "--set-rpath", ":".join([*rpaths, bundle_lib]), str(binary_path)])


if sys.platform == 'darwin':
    patch_library = patch_library_macho
else:
    patch_library = patch_library_elf


def copy_with_chmod(src: Path, dst: Path):
    if os.path.isdir(dst):
        raise ValueError('only coping file supported ;)')

    if not dst.parent.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)

    shutil.copy(src, dst)
    # add writable
    dst.lchmod(dst.stat().st_mode | stat.S_IWUSR)


def symlink(target: Path | str, dst: Path):
    if os.path.isdir(dst):
        raise ValueError('only coping file supported ;)')

    if not dst.parent.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)

    dst.symlink_to(str(target))


def copy_with_symlink_normal(src_file_path: Path, root_dir_src: Path, root_dst_dir: Path, is_so: bool=False) -> Path | None:
    dst_file_path = root_dst_dir / src_file_path.relative_to(root_dir_src)
    if dst_file_path.exists():
        return dst_file_path

    if src_file_path.is_symlink():
        file_resolved = src_file_path.resolve()
        is_allowed_symlink = file_resolved.is_relative_to(root_dir_src)

        if is_so and is_allowed_symlink and sys.platform != 'darwin':
            # For .so files, symlinks are only allowed within the same directory.
            # This is because $ORIGIN in the runpath cannot resolve symlinks.
            # This issue was specifically encountered with the file:
            # lib/python3.12/site-packages/lldb/_lldb.cpython-312-aarch64-linux-gnu.so -> ../../../liblldb.so.19.1.1
            # To avoid such issues, we check if the resolved file's parent directory
            # matches the parent directory of the source file.
            if file_resolved.parent != src_file_path.parent:
                is_allowed_symlink = False

        if is_allowed_symlink:
            # symlinked-file.txt should points to relative ../../original-file.txt
            # Allowed to create symlink, because they are under same root

            rel_path = os.path.relpath(file_resolved, src_file_path.parent)
            print(f'CopyingSym {dst_file_path}->{rel_path}')
            symlink(target=rel_path, dst=dst_file_path)

            new_real_dst = root_dst_dir / file_resolved.relative_to(root_dir_src)
            if new_real_dst.exists():
                return new_real_dst

            print(f'Copying {src_file_path.name} to {new_real_dst.parent}')
            copy_with_chmod(src_file_path, new_real_dst)
            return new_real_dst
        else:
            # hard copy file without symlink, because they are in different root
            pass

    print(f'Copying {src_file_path.name} to {dst_file_path.parent}')
    copy_with_chmod(src_file_path, dst_file_path)
    return dst_file_path


def copy_with_symlink_lib(src_path: Path, dst_dir: Path) -> Path | None:
    new_file = dst_dir / src_path.name
    if new_file.exists():
        return new_file

    if src_path.is_symlink():
        src_resolved_lib_path = src_path.resolve()
        is_weird_symlink = src_resolved_lib_path.name == src_path.name
        if is_weird_symlink:
            eprint(f'WARNING: Shouldn\'t happen? {src_path}->{src_resolved_lib_path}, coping file')

            print(f'Bundling {src_path.name} to {new_file.parent}')
            copy_with_chmod(src_path, new_file)
            return new_file

        symlink_path = dst_dir / src_path.name
        print(f'BundlingSym {symlink_path.name}->{src_resolved_lib_path.name} to {symlink_path.parent}')
        symlink(target=src_resolved_lib_path.name, dst=symlink_path)

        new_file = dst_dir / src_resolved_lib_path.name
        if new_file.exists():
            return new_file

        print(f'Bundling {src_resolved_lib_path.name} to {new_file.parent}')
        copy_with_chmod(src_resolved_lib_path, new_file)
        return new_file
    else:
        print(f'Bundling {src_path.name} to {new_file.parent}')
        copy_with_chmod(src_path, new_file)
        return new_file


def bundle_library(binary_path: Path, root_dst: Path, *, is_exe: bool, dst_path: Path=None):
    lib_dir = root_dst / 'lib'
    exe_dir = root_dst / 'exe'

    if not binary_path.is_relative_to(root_dst):
        # coping required, because src-binary and dst-binary are in different roots
        binary_path = copy_with_symlink_lib(binary_path, exe_dir if is_exe else lib_dir)

        # Move file to another place
        if is_exe and dst_path:
            shutil.move(binary_path, dst_path)
            binary_path = dst_path

    # Store all needed libs into {root}/lib/*
    for src_lib_path in iter_deps_recursive(binary_path):
        if ANDROID_NDK and src_lib_path.is_relative_to(root_dst):
            continue
        real_file = copy_with_symlink_lib(src_lib_path, lib_dir)
        if real_file is None:
            continue
        patch_library(real_file, root_dst, is_exe=False)

    # fix main
    patch_library(binary_path, root_dst, is_exe=is_exe)


def bundle_python_venv(src_lib_dir: Path, out_lib_dir: Path, root_dst: Path):
    bundle_libs = set()
    bundle_exes = set()
    for _, files in iter_dir_recursive(src_lib_dir):
        for src_file_path in files:
            # search for so files:
            # - /libpython3.12.so.1.0
            # - /libpython3.12.so
            # - /libpython3.12.dylib
            is_so = any(suffix in src_file_path.suffixes for suffix in (
                '.so',
                '.dylib',
            ))

            # search for executables shipped by wheels, they have no suffix:
            # - /gdb_for_pwndbg/_vendor/bin/gdb
            # - /lldb_for_pwndbg/_vendor/bin/lldb
            is_exe = not is_so and sys.platform != 'darwin' and is_elf_exe(src_file_path)

            # Both are $ORIGIN-sensitive, so they get the same symlink restriction.
            real_file = copy_with_symlink_normal(src_file_path, src_lib_dir, out_lib_dir, is_so=is_so or is_exe)
            if real_file is None:
                continue

            if is_so:
                bundle_libs.add(real_file)
            elif is_exe:
                bundle_exes.add(real_file)

    for file in bundle_libs:
        bundle_library(file, root_dst, is_exe=False)

    for file in bundle_exes:
        patch_venv_exe_rpath_elf(file, root_dst)


def main():
    out = Path(sys.argv[1])
    rest_argv = sys.argv[2:]

    for src_path, dst_part in zip(rest_argv[::2], rest_argv[1::2]):
        is_dir = str(dst_part).endswith('/')
        src_path = Path(src_path)
        dst_part = Path(dst_part)
        dst_path = out / dst_part

        if is_dir:
            bundle_python_venv(src_path, dst_path, out)
        else:
            if check_file_type(src_path):
                bundle_library(src_path, out, is_exe=True, dst_path=dst_path)
            else:
                copy_with_chmod(src_path, dst_path)


main()
