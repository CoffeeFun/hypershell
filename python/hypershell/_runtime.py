"""Validate a trusted native runtime for Linux or macOS.

This module uses only the standard library and is also loaded directly by the
build backend, without running package initialization. It authenticates local
file ownership/modes and compatibility, not a publisher signature. A malicious
process with the same uid or root remains outside the sandbox threat model.
"""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import platform
import re
import selectors
import stat
import struct
import subprocess
import sys
import time
from typing import Iterator


class RuntimeValidationError(RuntimeError):
    """The fixed runtime file is unavailable, unsafe, or incompatible."""


class RuntimeMissingError(RuntimeValidationError):
    """The runtime file is absent."""


class RuntimePermissionError(RuntimeValidationError):
    """The runtime path or file permissions prevent trusted execution."""


def expected_runtime_version(sdk_version: str) -> str:
    match = re.fullmatch(r"(\d+\.\d+\.\d+)(?:(a|b|rc)(\d+))?", sdk_version)
    if match is None:
        raise RuntimeValidationError(f"unsupported SDK version: {sdk_version!r}")
    base, kind, serial = match.groups()
    label = {"a": "alpha", "b": "beta", "rc": "rc"}.get(kind)
    return base if kind is None else f"{base}-{label}.{serial}"


# `hypershell --version` appends the source revision when the binary was built
# with git metadata available: `hypershell 0.2.0 (git 8c4c95f6d2a1-dirty)`.
# Only the version component is pinned; the revision suffix is diagnostic and
# must still be exactly this well-formed shape or the line is rejected.
_GIT_REVISION_SUFFIX = r"(?: \(git [0-9a-f]{4,40}(?:-dirty)?\))?"


def runtime_version_matches(output: bytes, expected: str) -> bool:
    """True when a `--version` line pins exactly `expected`, optionally
    extended with a `(git <revision>)` build stamp."""
    line = output.decode("ascii", "replace").strip()
    pattern = re.escape(f"hypershell {expected}") + _GIT_REVISION_SUFFIX
    return re.fullmatch(pattern, line) is not None


def _trusted_mode(
    info: os.stat_result, label: str, *, directory: bool = False, require_root: bool = False,
) -> None:
    label = _mode_label(info, label)
    if require_root and info.st_uid != 0:
        raise RuntimePermissionError(f"{label} must be owned by root")
    if info.st_uid not in (0, os.geteuid()):
        raise RuntimePermissionError(f"{label} must be owned by root or the current uid {os.geteuid()}")
    # Root-owned sticky directories such as /tmp cannot be used by another uid
    # to replace an existing child owned by this uid. Other writable ancestors
    # would allow pathname substitution and are rejected.
    sticky_root = not require_root and directory and info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
    if info.st_mode & 0o022 and not sticky_root:
        error = RuntimePermissionError if require_root else RuntimeValidationError
        raise error(
            f"{label} must not be group/other-writable (mode & 0022 must be zero); "
            "fix the directory with `chmod g-w` (see docs/deployment.md on umask 0022)")


def _mode_label(info: os.stat_result, label: str) -> str:
    return f"{label} (mode={stat.S_IMODE(info.st_mode):04o}, uid={info.st_uid})"


def _component_problem(info: os.stat_result, *, directory: bool) -> str | None:
    if stat.S_ISLNK(info.st_mode):
        return "symbolic links are not allowed"
    if directory and not stat.S_ISDIR(info.st_mode):
        return "must be a directory"
    return None


def _probe_runtime_path(path: Path) -> None:
    """Diagnose missing files before mode checks, without masking invalid ancestors."""
    try:
        path.lstat()
    except OSError as exc:
        # lstat does not follow the final link, but still resolves its parents.
        # This walk is diagnostic only; opening still requires the full fd walk.
        for parent in reversed(path.parents):
            try:
                info = parent.lstat()
            except FileNotFoundError:
                break
            problem = _component_problem(info, directory=True)
            if problem:
                label = _mode_label(info, f"runtime path component {parent}")
                raise RuntimeValidationError(f"{label}: {problem}") from None
        if isinstance(exc, FileNotFoundError):
            raise RuntimeMissingError(f"native runtime {path} is missing") from exc
        raise


def _open_component(path: Path, flags: int, *, directory: int | None = None) -> int:
    name = path.name if directory is not None else str(path)
    try:
        return os.open(name, flags, dir_fd=directory)
    except OSError as exc:
        label = f"runtime path component {path}"
        reason = str(exc)
        try:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except OSError:
            pass  # Metadata is unavailable; retain the path and original errno.
        else:
            label = _mode_label(info, label)
            problem = _component_problem(info, directory=bool(flags & os.O_DIRECTORY))
            if problem:
                reason = f"{problem}; {exc}"
        raise RuntimeValidationError(f"{label}: {reason}") from exc


def _native_elf_machine() -> int:
    """Select one native Linux ABI, never a caller-selected ELF architecture."""
    machines = {"x86_64": 62, "amd64": 62, "aarch64": 183, "arm64": 183}
    machine = machines.get(platform.machine().lower())
    if (sys.platform != "linux" or sys.byteorder != "little"
            or struct.calcsize("P") != 8 or struct.calcsize("l") != 8
            or machine is None):
        raise RuntimeValidationError(
            "this runtime requires native little-endian LP64 Linux x86_64 or AArch64")
    return machine


def _open_windows_runtime(path: Path) -> int:
    if (not path.is_absolute() or ".." in path.parts or len(path.drive) != 2
            or path.suffix.lower() != ".exe" or struct.calcsize("P") != 8
            or platform.machine().lower() not in {"amd64", "x86_64"}):
        raise RuntimeValidationError("runtime requires native little-endian LP64 Linux x86_64/AArch64, macOS arm64, or a local Windows x64 .exe")
    import ctypes
    from ctypes import wintypes
    import msvcrt
    for component in (*reversed(path.parents), path):
        info = component.lstat()
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise RuntimeValidationError(f"runtime path contains a reparse point: {component}")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                          wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    open_file.restype = wintypes.HANDLE
    # Allow the loader to read the image while denying write and delete sharing.
    handle = open_file(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel.CloseHandle(handle)
        raise
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode)
                or _identity(info) != _identity(path.lstat())):
            raise RuntimeValidationError("runtime pathname changed while opening")
        return fd
    except BaseException:
        os.close(fd)
        raise


def validate_pe(fd: int) -> None:
    """Check the AMD64 PE32+ executable headers without executing the image."""
    header = os.read(fd, 64)
    if len(header) != 64 or header[:2] != b"MZ":
        raise RuntimeValidationError("runtime must be a Windows PE executable")
    offset = struct.unpack_from("<I", header, 60)[0]
    if offset < 64:
        raise RuntimeValidationError("invalid PE header offset")
    os.lseek(fd, offset, os.SEEK_SET)
    pe = os.read(fd, 26)
    os.lseek(fd, 0, os.SEEK_SET)
    if (len(pe) != 26 or pe[:6] != b"PE\0\0\x64\x86"
            or pe[24:26] != b"\x0b\x02"):
        raise RuntimeValidationError("runtime must be an AMD64 PE32+ executable")
    flags = struct.unpack_from("<H", pe, 22)[0]
    if not flags & 2 or flags & 0x2000:
        raise RuntimeValidationError("runtime PE image must be an executable, not a DLL")


def _open_runtime(path: Path, *, require_root: bool = False) -> int:
    if sys.platform == "win32":
        return _open_windows_runtime(path)
    if sys.platform == "linux":
        _native_elf_machine()
    elif not (sys.platform == "darwin" and platform.machine().lower() == "arm64"
              and sys.byteorder == "little" and struct.calcsize("P") == 8
              and struct.calcsize("l") == 8):
        raise RuntimeValidationError("runtime requires native little-endian LP64 Linux x86_64/AArch64 or macOS arm64")
    if not path.is_absolute() or ".." in path.parts:
        raise RuntimeValidationError("runtime path must be absolute; PATH lookup is disabled")
    _probe_runtime_path(path)
    ancestor = Path("/")
    directory = _open_component(ancestor, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        _trusted_mode(os.fstat(directory), f"runtime ancestor {ancestor}",
                      directory=True, require_root=require_root)
        for part in path.parts[1:-1]:
            ancestor /= part
            child = _open_component(ancestor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                    directory=directory)
            os.close(directory)
            directory = child
            _trusted_mode(os.fstat(directory), f"runtime ancestor {ancestor}",
                          directory=True, require_root=require_root)
        try:
            fd = _open_component(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY,
                                 directory=directory)
        except RuntimeValidationError as exc:
            if isinstance(exc.__cause__, FileNotFoundError):
                raise RuntimeMissingError(str(exc)) from exc
            raise
        try:
            info = os.fstat(fd)
            label = _mode_label(info, f"runtime {path}")
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeValidationError(f"{label} must be a regular file, not a symlink/device/pipe")
            _trusted_mode(info, f"runtime {path}", require_root=require_root)
            if not info.st_mode & 0o111 or not os.access(path if sys.platform == "darwin" else f"/proc/self/fd/{fd}", os.X_OK):
                raise RuntimePermissionError(f"{label} is not executable")
            return fd
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(directory)


def validate_elf(fd: int, *, machine: int | None = None) -> None:
    """Require a native static ELF64 executable, including no DT_NEEDED entries."""
    expected_machine = _native_elf_machine() if machine is None else machine
    size = os.fstat(fd).st_size
    header = os.pread(fd, 64, 0)
    if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
        raise RuntimeValidationError("runtime must be a little-endian ELF64 executable")
    fields = struct.unpack("<16sHHIQQQIHHHHHH", header)
    _, kind, actual_machine, version, entry, offset, _, _, ehsize, entsize, count, _, _, _ = fields
    if kind not in (2, 3) or actual_machine != expected_machine or version != 1 or not entry or ehsize != 64:
        raise RuntimeValidationError("runtime must be an ELF executable for the native architecture")
    if entsize != 56 or not 0 < count <= 4096 or offset < 64 or offset + count * 56 > size:
        raise RuntimeValidationError("runtime has an invalid ELF program-header table")
    loaded = False
    for index in range(count):
        entry = os.pread(fd, 56, offset + index * 56)
        if len(entry) != 56:
            raise RuntimeValidationError("runtime has a truncated ELF program header")
        segment, _, file_offset, _, _, file_size, _, _ = struct.unpack("<IIQQQQQQ", entry)
        if file_offset + file_size > size:
            raise RuntimeValidationError("runtime has an out-of-range ELF segment")
        if segment == 3:
            raise RuntimeValidationError("runtime must be static: PT_INTERP is forbidden")
        if segment == 1:
            loaded = True
        if segment == 2:
            if file_size > 1_048_576 or file_size % 16:
                raise RuntimeValidationError("runtime has an invalid dynamic segment")
            dynamic = os.pread(fd, file_size, file_offset)
            if len(dynamic) != file_size:
                raise RuntimeValidationError("runtime has a truncated dynamic segment")
            for cursor in range(0, len(dynamic), 16):
                tag, _ = struct.unpack_from("<qQ", dynamic, cursor)
                if tag == 0:
                    break
                if tag == 1:
                    raise RuntimeValidationError("runtime must be static: DT_NEEDED is forbidden")
    if not loaded:
        raise RuntimeValidationError("runtime has no loadable ELF segment")


def _version(fd: int, expected: str, path: Path) -> None:
    if sys.platform == "win32":
        # A temporary file avoids pipe backpressure if startup emits diagnostics.
        import tempfile
        with tempfile.TemporaryFile() as output:
            process = subprocess.run([str(path), "--version"], stdin=subprocess.DEVNULL,
                                     stdout=output, stderr=subprocess.DEVNULL, timeout=3)
            output.seek(0)
            if process.returncode or not runtime_version_matches(output.read(257).strip(), expected):
                raise RuntimeValidationError(f"runtime version does not match SDK: expected {expected!r}")
        return
    # Passing the already checked fd prevents a pathname replacement between
    # inspection and exec. A second check below detects in-place file changes.
    process = subprocess.Popen([str(path), "--version"], executable=str(path) if sys.platform == "darwin" else f"/proc/self/fd/{fd}",
                               pass_fds=(fd,), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               close_fds=True)
    assert process.stdout is not None
    output = bytearray()
    deadline = time.monotonic() + 3.0
    try:
        os.set_blocking(process.stdout.fileno(), False)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeValidationError("runtime --version timed out")
                if not selector.select(min(remaining, 0.05)):
                    continue
                try:
                    chunk = os.read(process.stdout.fileno(), 257 - len(output))
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > 256:
                    raise RuntimeValidationError("runtime --version output exceeds 256 bytes")
        process.wait(timeout=max(0.001, deadline - time.monotonic()))
        if process.returncode != 0 or not runtime_version_matches(bytes(output).strip(), expected):
            raise RuntimeValidationError(f"runtime version does not match SDK: expected {expected!r}")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()


def _identity(info: os.stat_result) -> tuple[int, ...]:
    if sys.platform == "win32":
        # Windows path and descriptor stats can disagree on execute bits and
        # ctime. Change time can also settle after creation as NTFS flushes
        # metadata. Compare file ID, size and modification time instead.
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


# One successful signature per process/file identity; never cache path safety.
_signature_cache: tuple[int, str, tuple[int, ...]] | None = None


@contextmanager
def verified_runtime(
    path: Path, sdk_version: str, *, check_version: bool = True, require_root: bool = False,
) -> Iterator[int]:
    """Yield a validated fd; Linux executes through /proc, macOS uses the checked path."""
    global _signature_cache
    fd = None
    try:
        fd = _open_runtime(path, require_root=require_root)
        opened_info = os.fstat(fd)
        before = _identity(opened_info)
        if sys.platform == "darwin":
            signature_key = (os.getpid(), str(path), before)
            validate_macho(fd, path, check_signature=signature_key != _signature_cache)
        elif sys.platform == "win32":
            validate_pe(fd)
        else:
            validate_elf(fd)
        if check_version:
            _version(fd, expected_runtime_version(sdk_version), path)
        if _identity(os.fstat(fd)) != before:
            raise RuntimeValidationError("runtime changed during validation")
        if sys.platform in {"darwin", "win32"}:
            path_info = path.lstat()
            if _identity(path_info) != _identity(opened_info):
                raise RuntimeValidationError("runtime pathname changed during validation")
        if sys.platform == "darwin":
            _signature_cache = signature_key
        yield fd
        # Unlinking/replacing the pathname changes ctime but not the pinned
        # executable contents. Continue to reject content/mode/owner changes.
        current = _identity(os.fstat(fd))
        if (current != before if sys.platform == "win32" else current[:-1] != before[:-1]):
            raise RuntimeValidationError("runtime changed while its descriptor was in use")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeValidationError(f"cannot validate runtime {path}: {exc}") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _macho_dependencies(fd: int) -> list[str]:
    """Read bounded arm64 load commands from the pinned runtime descriptor."""
    header = os.pread(fd, 32, 0)
    if len(header) != 32 or struct.unpack_from("<II", header) != (0xFEEDFACF, 0x0100000C):
        raise RuntimeValidationError("runtime must be native arm64 Mach-O")
    if struct.unpack_from("<I", header, 12)[0] != 2:
        raise RuntimeValidationError("runtime must be a Mach-O executable")
    count, size = struct.unpack_from("<II", header, 16)
    if not 0 < count <= size // 8 or size > 1_048_576 or 32 + size > os.fstat(fd).st_size:
        raise RuntimeValidationError("invalid Mach-O load-command table")
    commands = os.pread(fd, size, 32)
    if len(commands) != size:
        raise RuntimeValidationError("truncated Mach-O load-command table")
    offset, dependencies = 0, []
    for _ in range(count):
        if offset + 8 > size:
            raise RuntimeValidationError("truncated Mach-O load command")
        kind, length = struct.unpack_from("<II", commands, offset)
        if length < 8 or length % 8 or offset + length > size:
            raise RuntimeValidationError("invalid Mach-O load-command size")
        # Same dylib commands listed by otool -L, including identification.
        if kind in (0xC, 0xD, 0x80000018, 0x8000001F, 0x20, 0x80000023):
            if length < 24:
                raise RuntimeValidationError("truncated Mach-O dylib command")
            name = struct.unpack_from("<I", commands, offset + 8)[0]
            if not 24 <= name < length:
                raise RuntimeValidationError("invalid Mach-O dylib name offset")
            raw = commands[offset + name:offset + length]
            end = raw.find(b"\0")
            if end <= 0:
                raise RuntimeValidationError("unterminated or empty Mach-O dylib name")
            dependencies.append(os.fsdecode(raw[:end]))
        offset += length
    if offset != size:
        raise RuntimeValidationError("inconsistent Mach-O load-command table")
    return dependencies


def validate_macho(fd: int, path: Path, *, check_signature: bool = True) -> None:
    """Native arm64 executable; only Apple system dylibs may be loaded."""
    dependencies = _macho_dependencies(fd)
    if check_signature:
        result = subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(path)], capture_output=True, timeout=5)
        if result.returncode:
            raise RuntimeValidationError("runtime code signature verification failed")
    for dependency in dependencies:
        if not dependency.startswith(("/usr/lib/", "/System/Library/")):
            raise RuntimeValidationError("runtime has a non-system dynamic dependency")
