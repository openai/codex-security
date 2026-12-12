"""Secure scan-local file operations for Windows.

Windows does not implement Python's descriptor-relative ``dir_fd`` APIs or
``O_NOFOLLOW``.  This module provides the three operations needed by the scan
finalizer without falling back to check-then-use path validation.

Scan-local reads, writes, and deletes open every directory with
``FILE_FLAG_OPEN_REPARSE_POINT`` and reject all reparse points, including junctions.
Directory handles remain open without ``FILE_SHARE_DELETE`` for the full
operation, which prevents an
already-validated ancestor from being renamed or replaced during a read,
write, or delete.  Writes rename the exact temporary-file handle into place so
an attacker cannot substitute another file at the temporary name.

The snapshot helper copies junction metadata without opening the link target.

Importing this module and comparing streams work on every platform. Filesystem
operations raise ``WindowsScanLocalFileError`` outside Windows.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import ctypes.wintypes as wintypes
import errno
import importlib
import ntpath
import os
import re
import secrets
from collections.abc import Callable, Iterator
from pathlib import Path, PurePosixPath
from typing import BinaryIO

_msvcrt = importlib.import_module("msvcrt") if os.name == "nt" else None


class WindowsScanLocalFileError(OSError):
    """Raised when a scan-local operation cannot be completed securely."""


class WindowsScanLocalPathError(WindowsScanLocalFileError):
    """Raised when a scan-local path fails an integrity check."""


# CreateFile access and sharing flags.
_DRIVE_FIXED = 3
_DELETE = 0x00010000
_FILE_TRAVERSE = 0x00000020
_FILE_READ_ATTRIBUTES = 0x00000080
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004

# CreateFile dispositions, attributes, and flags.
_CREATE_NEW = 1
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_REPARSE_TAG_NAME_SURROGATE = 0x20000000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000

# GetFileInformationByHandleEx / SetFileInformationByHandle classes.
_FILE_RENAME_INFO_CLASS = 3
_FILE_DISPOSITION_INFO_CLASS = 4
_FILE_ATTRIBUTE_TAG_INFO_CLASS = 9
_FILE_ID_INFO_CLASS = 18

_FILE_TYPE_DISK = 0x0001
_FILE_NAME_OPENED = 0x00000008
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3
_ERROR_ACCESS_DENIED = 5
_ERROR_SHARING_VIOLATION = 32
_ERROR_LOCK_VIOLATION = 33
_ERROR_FILE_EXISTS = 80
_ERROR_ALREADY_EXISTS = 183
_ERROR_DIRECTORY = 267
_MISSING_ERRORS = {_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND}
_COLLISION_ERRORS = {_ERROR_FILE_EXISTS, _ERROR_ALREADY_EXISTS}
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_MAX_COMPARE_CHUNK = 64 * 1024
_MAX_WRITE_CHUNK = 1024 * 1024

_INVALID_COMPONENT_CHARACTERS = frozenset('<>:"|?*')
_RESERVED_DEVICE_NAMES = {
    "AUX",
    "CON",
    "CONIN$",
    "CONOUT$",
    "NUL",
    "PRN",
    *(f"COM{number}" for number in range(1, 10)),
    *(f"LPT{number}" for number in range(1, 10)),
    *(f"COM{number}" for number in "¹²³"),
    *(f"LPT{number}" for number in "¹²³"),
}


class _FileBasicInfo(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
        ("LastWriteTime", ctypes.c_int64),
        ("ChangeTime", ctypes.c_int64),
        ("FileAttributes", wintypes.DWORD),
    ]


class _FileAttributeTagInfo(ctypes.Structure):
    _fields_ = [
        ("FileAttributes", wintypes.DWORD),
        ("ReparseTag", wintypes.DWORD),
    ]


class _FileIdInfo(ctypes.Structure):
    _fields_ = [("VolumeSerialNumber", ctypes.c_uint64), ("FileId", ctypes.c_ubyte * 16)]


class _ByHandleFileInformation(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


class _FileDispositionInfo(ctypes.Structure):
    _fields_ = [("DeleteFile", wintypes.BOOLEAN)]


class _FileRenameInfo(ctypes.Structure):
    # The first field is a union.  FileRenameInfo interprets its low byte as
    # ReplaceIfExists; representing the union as DWORD also provides the
    # correct alignment for RootDirectory on 32-bit and 64-bit Windows.
    _fields_ = [
        ("FlagsOrReplaceIfExists", wintypes.DWORD),
        ("RootDirectory", wintypes.HANDLE),
        ("FileNameLength", wintypes.DWORD),
        ("FileName", wintypes.WCHAR * 1),
    ]


class _OwnedHandle:
    """Own a Win32 HANDLE and close it exactly once."""

    def __init__(self, value: int) -> None:
        self.value: int | None = value

    def close(self) -> None:
        if self.value is not None:
            _close_handle(self.value)
            self.value = None

    def detach(self) -> int:
        if self.value is None:
            raise RuntimeError("handle is already closed")
        value = self.value
        self.value = None
        return value

    def __enter__(self) -> _OwnedHandle:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")

    _GetDriveTypeW = _kernel32.GetDriveTypeW
    _GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _GetDriveTypeW.restype = wintypes.UINT

    _CreateFileW = _kernel32.CreateFileW
    _CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _CreateFileW.restype = wintypes.HANDLE

    _ReOpenFile = _kernel32.ReOpenFile
    _ReOpenFile.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
    _ReOpenFile.restype = wintypes.HANDLE

    _CreateDirectoryW = _kernel32.CreateDirectoryW
    _CreateDirectoryW.argtypes = [wintypes.LPCWSTR, wintypes.LPVOID]
    _CreateDirectoryW.restype = wintypes.BOOL

    _CloseHandle = _kernel32.CloseHandle
    _CloseHandle.argtypes = [wintypes.HANDLE]
    _CloseHandle.restype = wintypes.BOOL

    _GetFileInformationByHandleEx = _kernel32.GetFileInformationByHandleEx
    _GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _GetFileInformationByHandleEx.restype = wintypes.BOOL
    _GetFileInformationByHandle = _kernel32.GetFileInformationByHandle
    _GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_ByHandleFileInformation),
    ]
    _GetFileInformationByHandle.restype = wintypes.BOOL

    _GetFileType = _kernel32.GetFileType
    _GetFileType.argtypes = [wintypes.HANDLE]
    _GetFileType.restype = wintypes.DWORD

    _GetFinalPathNameByHandleW = _kernel32.GetFinalPathNameByHandleW
    _GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _GetFinalPathNameByHandleW.restype = wintypes.DWORD

    _SetFileInformationByHandle = _kernel32.SetFileInformationByHandle
    _SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _SetFileInformationByHandle.restype = wintypes.BOOL

    _WriteFile = _kernel32.WriteFile
    _WriteFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    _WriteFile.restype = wintypes.BOOL

    _DeviceIoControl = _kernel32.DeviceIoControl
    _DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    _DeviceIoControl.restype = wintypes.BOOL

    _FlushFileBuffers = _kernel32.FlushFileBuffers
    _FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _FlushFileBuffers.restype = wintypes.BOOL
else:
    _kernel32 = None


def _require_windows() -> None:
    if _kernel32 is None:
        raise WindowsScanLocalFileError(
            errno.ENOSYS,
            "secure Windows scan-local file operations require Windows",
        )


def _raise_last_error(operation: str, path: Path | None = None) -> None:
    error = ctypes.get_last_error()
    detail = ctypes.FormatError(error).strip()
    target = f" for {path}" if path is not None else ""
    raise WindowsScanLocalFileError(error, f"{operation}{target}: {detail}", str(path or ""))


def _invalid_path(path: Path | str, reason: str) -> WindowsScanLocalPathError:
    return WindowsScanLocalPathError(errno.EINVAL, reason, str(path))


def _validated_parts(relative_path: str) -> tuple[str, ...]:
    """Validate a POSIX contract path against Windows filesystem aliases."""

    path = PurePosixPath(relative_path)
    normalized = path.as_posix()
    if (
        not relative_path
        or normalized == "."
        or path.is_absolute()
        or ".." in path.parts
        or "\\" in relative_path
        or "\0" in relative_path
    ):
        raise _invalid_path(relative_path, "expected a safe scan-relative POSIX path")

    for component in path.parts:
        if (
            any(character in _INVALID_COMPONENT_CHARACTERS for character in component)
            or any(ord(character) < 32 for character in component)
            or component.endswith((" ", "."))
        ):
            raise _invalid_path(relative_path, "path contains a Windows-unsafe component")
        device_name = component.split(".", 1)[0].upper()
        if device_name in _RESERVED_DEVICE_NAMES:
            raise _invalid_path(relative_path, "path contains a reserved Windows device name")
    return path.parts


def _extended_path(path: Path) -> str:
    """Return a Win32 extended-length path so long scan paths remain usable."""

    value = str(path)
    if value.startswith("\\\\?\\"):
        return value
    if value.startswith("\\\\"):
        return "\\\\?\\UNC\\" + value[2:]
    return "\\\\?\\" + value


def ordinary_windows_name(name: str) -> bool:
    """Whether a component can pass between DOS and verbatim namespaces unchanged."""
    return bool(name) and not (
        name.endswith((" ", "."))
        or any(ord(c) < 32 or c in _INVALID_COMPONENT_CHARACTERS for c in name)
        or name.partition(".")[0].rstrip(" ").upper() in _RESERVED_DEVICE_NAMES
    )


def windows_path_spellings(path: Path) -> tuple[Path, Path, tuple[str, ...]] | None:
    """Return ordinary and extended drive or UNC names, and the components subject to DOS aliases."""
    if not path.is_absolute():
        return None
    value = str(path)
    if value[:8].upper() == "\\\\?\\UNC\\":
        ordinary = type(path)("\\\\" + value[8:])
        native = path
    elif re.fullmatch(r"\\\\\?\\[A-Za-z]:", path.drive):
        ordinary = type(path)(value[4:])
        native = path
    elif value.startswith(("\\\\?\\", "\\\\.\\")):
        return None
    else:
        ordinary = path
        native = type(path)(_extended_path(path))
    components = ordinary.parts[1:]
    if ordinary.drive.startswith("\\\\"):
        server, share = ordinary.drive[2:].split("\\", 1)
        if server in {".", "?"}:
            return None
        components = (server, share, *components)
    return ordinary, native, components


def workbench_sqlite_paths(path: Path) -> tuple[Path, Path]:
    """Choose equivalent filenames for Win32 file access and the default SQLite pager."""
    if os.name != "nt":
        return path, path
    value = str(path)
    # SQLite also opens a sibling with the eight-character "-journal" suffix.
    if (
        not path.is_absolute()
        or len(value.encode("utf-16-le", errors="surrogatepass")) // 2 + 8 < 260
    ):
        return path, path
    spellings = windows_path_spellings(path)
    if spellings is None:
        return path, path
    ordinary, native, components = spellings
    # The verbatim namespace bypasses DOS aliases such as trailing dots and device names.
    if not all(ordinary_windows_name(name) for name in components):
        return path, path
    # Win32's default VFS allows 1,040 UTF-8 bytes; the pager reserves eight for "-journal".
    limit = 260 * 4 - 8
    if (
        len(str(ordinary).encode("utf-8", errors="surrogatepass"))
        <= limit
        < len(str(native).encode("utf-8", errors="surrogatepass"))
    ):
        return native, ordinary
    return native, native


def _normalized_windows_path(path: Path | str) -> str:
    value = str(path)
    if value.startswith("\\\\?\\UNC\\"):
        value = "\\\\" + value[8:]
    elif value.startswith("\\\\?\\"):
        value = value[4:]
    return ntpath.normcase(ntpath.normpath(value))


def _close_handle(handle: int) -> None:
    _require_windows()
    if not _CloseHandle(handle):
        _raise_last_error("CloseHandle")


def _create_file(
    path: Path,
    *,
    access: int,
    share: int,
    disposition: int,
    flags: int,
    missing_ok: bool = False,
) -> _OwnedHandle | None:
    _require_windows()
    handle = _CreateFileW(
        _extended_path(path),
        access,
        share,
        None,
        disposition,
        flags,
        None,
    )
    if handle == _INVALID_HANDLE_VALUE:
        error = ctypes.get_last_error()
        if missing_ok and error in _MISSING_ERRORS:
            return None
        _raise_last_error("CreateFileW", path)
    return _OwnedHandle(int(handle))


def copy_directory_junction(source: Path, destination: Path) -> None:
    """Copy raw junction data to an empty directory without opening the link target."""
    # MAXIMUM_REPARSE_DATA_BUFFER_SIZE, including the reparse data header.
    data = ctypes.create_string_buffer(16 * 1024)
    size = wintypes.DWORD()
    for path, write in ((source, False), (destination, True)):
        handle = _create_file(
            path,
            access=_GENERIC_WRITE if write else _FILE_READ_ATTRIBUTES,
            share=_FILE_SHARE_READ | _FILE_SHARE_WRITE,
            disposition=_OPEN_EXISTING,
            flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        )
        assert handle is not None
        with handle:
            if not _DeviceIoControl(
                handle.value,
                0x000900A4 if write else 0x000900A8,  # FSCTL_SET/GET_REPARSE_POINT.
                data if write else None,
                size.value if write else 0,
                None if write else data,
                0 if write else len(data),
                ctypes.byref(size),
                None,
            ):
                _raise_last_error("Copy directory junction", path)


def _attributes(handle: int) -> _FileAttributeTagInfo:
    info = _FileAttributeTagInfo()
    if not _GetFileInformationByHandleEx(
        handle,
        _FILE_ATTRIBUTE_TAG_INFO_CLASS,
        ctypes.byref(info),
        ctypes.sizeof(info),
    ):
        _raise_last_error("GetFileInformationByHandleEx")
    return info


def _final_path(handle: int, *, opened_name: bool = False) -> str:
    flags = _FILE_NAME_OPENED if opened_name else 0
    size = _GetFinalPathNameByHandleW(handle, None, 0, flags)
    if size == 0:
        _raise_last_error("GetFinalPathNameByHandleW")
    buffer = ctypes.create_unicode_buffer(size + 1)
    written = _GetFinalPathNameByHandleW(handle, buffer, len(buffer), flags)
    if written == 0 or written >= len(buffer):
        _raise_last_error("GetFinalPathNameByHandleW")
    return buffer.value


def _verify_handle_path(handle: int, expected_path: Path, *, opened_name: bool = False) -> None:
    actual = _normalized_windows_path(_final_path(handle, opened_name=opened_name))
    expected = _normalized_windows_path(expected_path)
    if actual != expected:
        raise _invalid_path(expected_path, "opened file resolved outside its verified scan path")


def _verify_directory(handle: int, expected_path: Path, checkout: bool = False) -> None:
    info = _attributes(handle)
    if info.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT and (
        not checkout or not info.ReparseTag or info.ReparseTag & _REPARSE_TAG_NAME_SURROGATE
    ):
        raise _invalid_path(expected_path, "scan-local directories must not be reparse points")
    if not info.FileAttributes & _FILE_ATTRIBUTE_DIRECTORY:
        raise _invalid_path(expected_path, "expected a scan-local directory")
    _verify_handle_path(handle, expected_path)


def _verify_regular_file(handle: int, expected_path: Path) -> None:
    info = _attributes(handle)
    if info.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise _invalid_path(expected_path, "scan-local files must not be reparse points")
    if info.FileAttributes & _FILE_ATTRIBUTE_DIRECTORY or _GetFileType(handle) != _FILE_TYPE_DISK:
        raise _invalid_path(expected_path, "expected a regular scan-local file")
    _verify_handle_path(handle, expected_path)


def _canonical_scan_directory(scan_dir: Path) -> tuple[Path, tuple[int, int]]:
    absolute = Path(scan_dir).absolute()
    try:
        expected = absolute.lstat()
        canonical = absolute.resolve(strict=True)
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}:
            raise
        raise _invalid_path(scan_dir, "expected an existing scan directory") from exc
    if _normalized_windows_path(absolute) != _normalized_windows_path(canonical):
        raise _invalid_path(scan_dir, "scan directory must be canonical and non-reparse")
    return canonical, (expected.st_dev, expected.st_ino)


def _open_directory(
    path: Path,
    *,
    missing_ok: bool = False,
    missing_is_path_error: bool = True,
    movable: bool = False,
    checkout: bool = False,
) -> _OwnedHandle | None:
    try:
        handle = _create_file(
            path,
            # Attribute-only handles do not participate in Win32 sharing checks.
            access=_FILE_READ_ATTRIBUTES | (0 if movable else _FILE_TRAVERSE),
            share=_FILE_SHARE_READ | _FILE_SHARE_WRITE | (_FILE_SHARE_DELETE if movable else 0),
            disposition=_OPEN_EXISTING,
            flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
            missing_ok=missing_ok,
        )
    except WindowsScanLocalFileError as exc:
        if exc.errno != _ERROR_DIRECTORY and not (
            missing_is_path_error and exc.errno in _MISSING_ERRORS
        ):
            raise
        raise _invalid_path(path, f"could not open scan-local directory: {exc}") from exc
    if handle is not None:
        try:
            assert handle.value is not None
            _verify_directory(handle.value, path, checkout)
        except BaseException:
            handle.close()
            raise
    return handle


def _create_directory(path: Path) -> None:
    if _CreateDirectoryW(_extended_path(path), None):
        return
    error = ctypes.get_last_error()
    if error not in _COLLISION_ERRORS:
        _raise_last_error("CreateDirectoryW", path)


# NtCreateFile dispositions.
_FILE_OPEN = 1
_FILE_CREATE = 2
_FILE_OPEN_IF = 3


@contextlib.contextmanager
def _checked_output_directory(path: Path) -> Iterator[tuple[int | None, int]]:
    """Pin every directory in the path and yield the parent and final handles."""
    _require_windows()
    parent = None
    with contextlib.ExitStack() as pins:
        for directory in (*reversed(path.parents), path):
            if parent is None:
                handle = _create_file(
                    directory,
                    access=_FILE_TRAVERSE | _FILE_READ_ATTRIBUTES,
                    share=_FILE_SHARE_READ | _FILE_SHARE_WRITE,
                    disposition=_OPEN_EXISTING,
                    flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
                )
                assert handle is not None
            else:
                handle = _relative_output_directory(parent, directory, _FILE_OPEN)
            pins.enter_context(handle)
            assert handle.value is not None
            _verify_directory(handle.value, directory)
            containing, parent = parent, handle.value
        yield containing, parent


def require_windows_output_path(path: Path) -> None:
    with _checked_output_directory(path):
        pass


DEEP_RESUME_DIRECTORY = ".codex-security-resume"


def deep_resume_output_identity(scan_dir: Path) -> list[int]:
    """Bind the output and its retained child while every directory is pinned."""
    retained = scan_dir / DEEP_RESUME_DIRECTORY
    with _checked_output_directory(retained) as (parent, child):
        assert parent is not None
        return _pinned_resume_identity(parent, child, retained)


def _full_directory_id(handle: int, path: Path) -> tuple[int, int] | None:
    info = _FileIdInfo()
    if not _GetFileInformationByHandleEx(
        handle, _FILE_ID_INFO_CLASS, ctypes.byref(info), ctypes.sizeof(info)
    ):
        if ctypes.get_last_error() in {50, 87}:  # ERROR_NOT_SUPPORTED or ERROR_INVALID_PARAMETER.
            return None
        _raise_last_error("GetFileInformationByHandleEx(FileIdInfo)", path)
    file_id = int.from_bytes(info.FileId, "little")
    if not file_id:
        raise _invalid_path(path, "The resume directory has no stable file identity.")
    return info.VolumeSerialNumber, file_id


def _resume_directory_id(handle: int, path: Path) -> tuple[int, int]:
    if (identity := _full_directory_id(handle, path)) is not None:
        return identity
    # Some filesystems expose only the legacy 64-bit file index.
    legacy = _ByHandleFileInformation()
    if not _GetFileInformationByHandle(handle, ctypes.byref(legacy)):
        _raise_last_error("GetFileInformationByHandle", path)
    file_id = (legacy.nFileIndexHigh << 32) | legacy.nFileIndexLow
    if not file_id:
        raise _invalid_path(path, "The resume directory has no stable file identity.")
    return legacy.dwVolumeSerialNumber, file_id


@contextlib.contextmanager
def pinned_resume_checkout(target: Path) -> Iterator[tuple[int, int] | None]:
    """Keep the canonical checkout fixed while reading its full native identity and snapshot."""
    with contextlib.ExitStack() as pins:
        for directory in (*reversed(target.parents), target):
            # A source provider directory may carry a reparse tag without redirecting its name.
            handle = _open_directory(directory, checkout=True)
            assert handle is not None
            pins.enter_context(handle)
        assert handle.value is not None
        yield _full_directory_id(handle.value, target)


def _pinned_resume_identity(parent: int, child: int, retained: Path) -> list[int]:
    return [*_resume_directory_id(parent, retained.parent), *_resume_directory_id(child, retained)]


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.USHORT),
        ("capacity", wintypes.USHORT),
        ("text", wintypes.LPWSTR),
    ]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.ULONG),
        ("root", wintypes.HANDLE),
        ("name", ctypes.POINTER(_UnicodeString)),
        ("attributes", wintypes.ULONG),
        ("security", wintypes.LPVOID),
        ("qos", wintypes.LPVOID),
    ]


def _output_directory_error(path: Path, code: int) -> OSError:
    return OSError(None, ctypes.FormatError(code).strip(), str(path), code)


def _relative_output_directory(
    parent: int, path: Path, disposition: int, *, rollback_handle: bool = False
) -> _OwnedHandle:
    """Open or create one component relative to its checked parent without reparsing it."""
    basename = path.name
    size = len(basename.encode("utf-16-le", errors="surrogatepass"))
    if size >= 1 << 16:  # UNICODE_STRING.Length is a byte count in a USHORT.
        raise _output_directory_error(path, 206)
    name = _UnicodeString(size, size, basename)
    attributes = _ObjectAttributes(
        ctypes.sizeof(_ObjectAttributes),
        parent,
        ctypes.pointer(name),
        0x40 | 0x1000,  # OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE
        None,
        None,
    )
    handle = wintypes.HANDLE()
    io_status = (ctypes.c_void_p * 2)()  # IO_STATUS_BLOCK
    status = _ntdll.NtCreateFile(
        ctypes.byref(handle),
        _FILE_TRAVERSE | _FILE_READ_ATTRIBUTES | 0x100000 | (_DELETE if rollback_handle else 0),
        ctypes.byref(attributes),
        ctypes.byref(io_status),
        None,
        _FILE_ATTRIBUTE_NORMAL,
        0 if rollback_handle else _FILE_SHARE_READ | _FILE_SHARE_WRITE,
        disposition,
        0x200021,  # FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE
        None,
        0,
    )
    if status < 0:
        raise _output_directory_error(path, _ntdll.RtlNtStatusToDosError(status))
    return _OwnedHandle(handle.value)


def create_windows_output_directory(path: Path, *, exist_ok: bool = False) -> Path:
    """Create a directory with inherited permissions under its pinned parent."""
    with (
        _checked_output_directory(path.parent) as (_, parent),
        _relative_output_directory(
            parent, path, _FILE_OPEN_IF if exist_ok else _FILE_CREATE
        ) as child,
    ):
        assert child.value is not None
        _verify_directory(child.value, path)
        return path.resolve(strict=True)


@contextlib.contextmanager
def create_deep_resume_output(scan_dir: Path, committed: Callable[[], bool]) -> Iterator[list[int]]:
    """Retain the exact creation handle through verification and database commit."""
    retained = scan_dir / DEEP_RESUME_DIRECTORY
    with (
        _checked_output_directory(scan_dir) as (_, parent),
        _relative_output_directory(parent, retained, _FILE_CREATE, rollback_handle=True) as child,
    ):
        assert child.value is not None
        try:
            _verify_directory(child.value, retained)
            yield _pinned_resume_identity(parent, child.value, retained)
        except BaseException:
            if not committed():
                _mark_handle_for_deletion(child.value)
            raise


@contextlib.contextmanager
def _locked_parent(
    scan_dir: Path,
    relative_path: str,
    *,
    create: bool,
    missing_is_path_error: bool = True,
    expected_root_identity: tuple[int, int] | None = None,
) -> Iterator[tuple[Path, str]]:
    """Hold non-deletable handles for every directory in the absolute target path."""

    _require_windows()
    parts = _validated_parts(relative_path)
    root_path, observed_root_identity = _canonical_scan_directory(scan_dir)
    if expected_root_identity is not None and observed_root_identity != expected_root_identity:
        raise _invalid_path(scan_dir, "scan directory changed after artifact restoration setup")
    handles: list[_OwnedHandle] = []
    try:
        # Absolute-path Win32 calls remain safe only while every ancestor is
        # fixed in place. Otherwise an attacker could rename an ancestor of the
        # scan root and substitute a different tree at the stored path.
        for directory_path in (*reversed(root_path.parents), root_path):
            directory_handle = _open_directory(directory_path)
            assert directory_handle is not None
            handles.append(directory_handle)
        try:
            current_root = root_path.lstat()
        except OSError as exc:
            if exc.errno not in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}:
                raise
            raise _invalid_path(
                scan_dir, f"scan directory changed while it was being opened: {exc}"
            ) from exc
        current_root_identity = (current_root.st_dev, current_root.st_ino)
        if current_root_identity != observed_root_identity or (
            expected_root_identity is not None and current_root_identity != expected_root_identity
        ):
            raise _invalid_path(scan_dir, "scan directory changed while it was being opened")
        current_path = root_path
        for component in parts[:-1]:
            current_path /= component
            child_handle = _open_directory(
                current_path, missing_ok=create, missing_is_path_error=missing_is_path_error
            )
            if child_handle is None:
                _create_directory(current_path)
                child_handle = _open_directory(current_path)
                assert child_handle is not None
            handles.append(child_handle)
        yield current_path, parts[-1]
    finally:
        for handle in reversed(handles):
            handle.close()


def scan_root_identity(scan_dir: Path) -> tuple[Path, tuple[int, int]]:
    """Return a canonical scan root and its identity while holding it fixed."""

    with _locked_parent(scan_dir, ".identity", create=False) as (root_path, _):
        metadata = root_path.lstat()
        return root_path, (metadata.st_dev, metadata.st_ino)


@contextlib.contextmanager
def pinned_root_git_marker(
    cwd: Path, metadata: Path, *, work_tree: Path | None = None
) -> Iterator[Path | None]:
    """Return a short explicit worktree marker while its cwd and Git metadata are pinned."""
    if work_tree is None:
        work_tree = cwd
    if (
        not cwd.is_absolute()
        or not metadata.is_absolute()
        or len(cwd.drive) != 2
        or len(metadata.drive) != 2
        or len(work_tree.parts) < 2
        or cwd.parts[: len(work_tree.parts)] != work_tree.parts
        or len(metadata.parts) < 2
        or _GetDriveTypeW(cwd.anchor) != _DRIVE_FIXED
        or _GetDriveTypeW(metadata.anchor) != _DRIVE_FIXED
    ):
        yield None
        return
    marker = None
    with contextlib.ExitStack() as pins:
        try:
            for path in (cwd, metadata):
                _validated_parts(PurePosixPath(*path.parts[1:]).as_posix())
                # Pin each literal ancestor before opening the next component. Never resolve
                # a repository-controlled reparse point to find the directory to be pinned.
                for directory in (*reversed(path.parents), path):
                    handle = _open_directory(directory)
                    assert handle is not None
                    pins.enter_context(handle)
                assert handle.value is not None
                if _final_path(handle.value) != _extended_path(path):
                    raise ValueError("the selected Git directory spelling is not canonical")
            root_marker = work_tree / ".git"
            reference = Path(os.path.relpath(root_marker, cwd))
            if str(root_marker) != str(metadata):
                # The literal canonical root is already pinned before opening its regular file.
                fd, leaf = open_read_fd_with_path(work_tree, ".git", "Git metadata pointer")
                pointer = pins.enter_context(os.fdopen(fd, "rb"))
                if leaf != ".git":
                    raise ValueError("the root marker name does not match .git")
                expected = f"gitdir: {metadata}".encode("utf-8")
                value = pointer.read(len(expected) + 3).removesuffix(b"\n").removesuffix(b"\r")
                if value.replace(b"/", b"\\") != expected:
                    raise ValueError("the root marker does not name the selected Git directory")
                # A deep scope can make the relative spelling longer than the gitfile itself.
                if len(os.fsencode(root_marker)) < len(os.fsencode(reference)):
                    reference = root_marker
            marker = reference
        except (OSError, ValueError):
            pins.close()
        yield marker


def pin_replay_metadata(
    pins: contextlib.ExitStack, metadata: Path | None, scratch: Path
) -> Path | None:
    """Bind the selected metadata and fresh Windows scratch before copying into it."""
    if os.name != "nt" or metadata is None:
        return None
    try:
        with contextlib.ExitStack() as checked:
            checked.enter_context(_locked_parent(metadata, "HEAD", create=False))
            checked.enter_context(_checked_output_directory(scratch))
            pins.enter_context(checked.pop_all())
    except (OSError, ValueError):
        return None
    return metadata


@contextlib.contextmanager
def pinned_replay_gitfile(checkout: Path, metadata: Path) -> Iterator[Path]:
    """Keep Git's short metadata pointer outside the replay and immutable while Git uses it."""
    with _locked_parent(checkout, ".git", create=False):
        # Git reads this path relative to its unchanged worktree cwd. Both volumes'
        # literal ancestors are pinned, including the temporary directory above checkout.
        marker = checkout.parent / "reviewed.git"
        handle = _create_file(
            marker,
            access=_GENERIC_WRITE | _FILE_READ_ATTRIBUTES,
            share=_FILE_SHARE_READ,
            disposition=_CREATE_NEW,
            flags=_FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
        )
        assert handle is not None and handle.value is not None
        with handle:
            _verify_regular_file(handle.value, marker)
            _write_all(handle.value, f"gitdir: {metadata.as_posix()}\n".encode("utf-8"))
            yield Path("..") / marker.name


def open_read_fd(scan_dir: Path, relative_path: str, context: str) -> int:
    """Open a verified regular file and return an owned binary read descriptor."""

    return open_read_fd_with_path(scan_dir, relative_path, context)[0]


def open_read_fd_with_path(scan_dir: Path, relative_path: str, context: str) -> tuple[int, str]:
    """Return an owned read descriptor and the scan-relative path with the file's actual leaf name.

    Verify the regular file while holding its parent directories. The caller must
    close the returned descriptor.
    """

    try:
        with _locked_parent(scan_dir, relative_path, create=False, missing_is_path_error=False) as (
            parent_path,
            leaf_name,
        ):
            path = parent_path / leaf_name
            handle = _create_file(
                path,
                access=_GENERIC_READ | _FILE_READ_ATTRIBUTES,
                # Denying write/delete sharing keeps the opened contents stable.
                share=_FILE_SHARE_READ,
                disposition=_OPEN_EXISTING,
                flags=_FILE_FLAG_OPEN_REPARSE_POINT,
            )
            assert handle is not None and handle.value is not None
            with handle:
                _verify_regular_file(handle.value, path)
                filename = Path(_final_path(handle.value)).name
                resolved_path = PurePosixPath(relative_path).with_name(filename).as_posix()
                raw_handle = handle.detach()
                try:
                    assert _msvcrt is not None
                    descriptor = _msvcrt.open_osfhandle(raw_handle, os.O_RDONLY | os.O_BINARY)
                    return descriptor, resolved_path
                except BaseException:
                    _close_handle(raw_handle)
                    raise
    except WindowsScanLocalFileError as exc:
        raise WindowsScanLocalFileError(
            exc.errno,
            f"{context}: {exc.strerror}",
            exc.filename,
        ) from exc


def file_change_time(descriptor: int) -> int:
    """Return the filesystem change time. Python's Windows st_ctime is creation time."""
    assert _msvcrt is not None
    info = _FileBasicInfo()
    if not _GetFileInformationByHandleEx(
        _msvcrt.get_osfhandle(descriptor), 0, ctypes.byref(info), ctypes.sizeof(info)
    ):
        _raise_last_error("GetFileInformationByHandleEx(FileBasicInfo)")
    return info.ChangeTime


def stream_matches_payload(stream: BinaryIO, payload: bytes) -> bool:
    """Compare bytes from the current stream position to payload, requiring EOF after the final byte."""
    offset = 0
    while offset < len(payload):
        chunk = stream.read(min(_MAX_COMPARE_CHUNK, len(payload) - offset))
        if not chunk or chunk != payload[offset : offset + len(chunk)]:
            return False
        offset += len(chunk)
    return stream.read(1) == b""


def _write_all(handle: int, payload: bytes) -> None:
    view = memoryview(payload)
    offset = 0
    while offset < len(view):
        chunk = bytes(view[offset : offset + _MAX_WRITE_CHUNK])
        buffer = ctypes.create_string_buffer(chunk, len(chunk))
        written = wintypes.DWORD()
        if not _WriteFile(handle, buffer, len(chunk), ctypes.byref(written), None):
            _raise_last_error("WriteFile")
        if written.value == 0:
            raise WindowsScanLocalFileError(errno.EIO, "WriteFile made no progress")
        offset += written.value
    if not _FlushFileBuffers(handle):
        _raise_last_error("FlushFileBuffers")


def _rename_handle(handle: int, destination_path: Path, replace_existing: bool) -> None:
    encoded_name = _extended_path(destination_path).encode("utf-16-le")
    file_name_offset = _FileRenameInfo.FileName.offset
    buffer_size = max(
        ctypes.sizeof(_FileRenameInfo),
        file_name_offset + len(encoded_name) + ctypes.sizeof(wintypes.WCHAR),
    )
    buffer = ctypes.create_string_buffer(buffer_size)
    info = ctypes.cast(buffer, ctypes.POINTER(_FileRenameInfo)).contents
    info.FlagsOrReplaceIfExists = int(replace_existing)
    # The fully qualified destination uses a null RootDirectory. Verified
    # directory handles remain open to prevent ancestor replacement.
    info.RootDirectory = None
    info.FileNameLength = len(encoded_name)
    ctypes.memmove(ctypes.addressof(buffer) + file_name_offset, encoded_name, len(encoded_name))
    if not _SetFileInformationByHandle(
        handle,
        _FILE_RENAME_INFO_CLASS,
        buffer,
        buffer_size,
    ):
        if not replace_existing and ctypes.get_last_error() in _COLLISION_ERRORS:
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(destination_path))
        _raise_last_error("SetFileInformationByHandle(FileRenameInfo)")


def _mark_handle_for_deletion(handle: int) -> None:
    info = _FileDispositionInfo(True)
    if not _SetFileInformationByHandle(
        handle,
        _FILE_DISPOSITION_INFO_CLASS,
        ctypes.byref(info),
        ctypes.sizeof(info),
    ):
        _raise_last_error("SetFileInformationByHandle(FileDispositionInfo)")


def _validate_existing_output(path: Path) -> bool:
    handle = _create_file(
        path,
        access=_FILE_READ_ATTRIBUTES,
        share=_FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        disposition=_OPEN_EXISTING,
        flags=_FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS,
        missing_ok=True,
    )
    if handle is None:
        return False
    with handle:
        assert handle.value is not None
        _verify_regular_file(handle.value, path)
    return True


def _existing_output_matches(path: Path, payload: bytes) -> bool:
    try:
        handle = _create_file(
            path,
            access=_GENERIC_READ | _FILE_READ_ATTRIBUTES,
            # Deny write and delete sharing while comparing the opened contents.
            share=_FILE_SHARE_READ,
            disposition=_OPEN_EXISTING,
            flags=_FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS,
            missing_ok=True,
        )
    except WindowsScanLocalFileError as exc:
        if exc.errno in {
            _ERROR_ACCESS_DENIED,
            _ERROR_SHARING_VIOLATION,
            _ERROR_LOCK_VIOLATION,
        }:
            return False
        raise
    if handle is None:
        return False
    with handle:
        assert handle.value is not None
        _verify_regular_file(handle.value, path)
        raw_handle = handle.detach()
        try:
            assert _msvcrt is not None
            descriptor = _msvcrt.open_osfhandle(raw_handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _close_handle(raw_handle)
            raise
        try:
            with os.fdopen(descriptor, "rb") as stream:
                if os.fstat(stream.fileno()).st_size != len(payload):
                    return False
                return stream_matches_payload(stream, payload)
        except OSError:
            return False


@contextlib.contextmanager
def _written_temp(destination: Path, payload: bytes) -> Iterator[tuple[Path, _OwnedHandle]]:
    # A different extension also distinguishes the staging file's DOS short name.
    suffix = ".stg" if destination.suffix.lower() == ".tmp" else ".tmp"
    for _ in range(16):
        path = destination.with_name(f".{secrets.token_hex(8)}{suffix}")
        try:
            handle = _create_file(
                path,
                access=_GENERIC_WRITE | _DELETE | _FILE_READ_ATTRIBUTES,
                share=0,
                disposition=_CREATE_NEW,
                flags=_FILE_ATTRIBUTE_NORMAL,
            )
        except WindowsScanLocalFileError as exc:
            if exc.errno in _COLLISION_ERRORS:
                continue
            raise
        assert handle is not None and handle.value is not None
        with handle:
            try:
                _verify_regular_file(handle.value, path)
                _write_all(handle.value, payload)
                yield path, handle
            except BaseException:
                if handle.value is not None:
                    with contextlib.suppress(OSError):
                        _mark_handle_for_deletion(handle.value)
                raise
        return
    raise WindowsScanLocalFileError(errno.EEXIST, "could not allocate a unique temp file")


def _stage_metadata(
    handle: _OwnedHandle, *, close_writer: bool = False
) -> tuple[os.stat_result, int]:
    # Windows can update LastWriteTime on last writer close. Observe the same
    # file across that close, independently of whatever is now at the name.
    assert handle.value is not None and _msvcrt is not None
    raw = _ReOpenFile(
        handle.value,
        _FILE_READ_ATTRIBUTES,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        0,
    )
    if raw is None or raw == _INVALID_HANDLE_VALUE:
        _raise_last_error("ReOpenFile")
    with _OwnedHandle(raw) as observer:
        descriptor = _msvcrt.open_osfhandle(raw, os.O_RDONLY | os.O_BINARY)
        observer.detach()
        try:
            if close_writer:
                handle.close()
            try:
                return os.fstat(descriptor), file_change_time(descriptor)
            except BaseException:
                if close_writer:
                    # The observer still identifies the staged file after the writer closed.
                    cleanup = _ReOpenFile(
                        raw, _DELETE, _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE, 0
                    )
                    if cleanup and cleanup != _INVALID_HANDLE_VALUE:
                        with _OwnedHandle(cleanup), contextlib.suppress(OSError):
                            _mark_handle_for_deletion(cleanup)
                raise
        finally:
            os.close(descriptor)


@contextlib.contextmanager
def stage_write(
    scan_dir: Path,
    relative_path: str,
    payload: bytes,
    *,
    expected_root_identity: tuple[int, int] | None = None,
    replace_existing: bool = False,
) -> Iterator[Callable[..., tuple[os.stat_result, int]]]:
    """Flush a patch and keep only a movable handle to its root across admission."""
    if expected_root_identity is None:
        root = scan_dir.lstat()
        expected_root_identity = (root.st_dev, root.st_ino)
    with _locked_parent(
        scan_dir, relative_path, create=True, expected_root_identity=expected_root_identity
    ) as (parent, leaf):
        destination = parent / leaf
        if _validate_existing_output(destination) and not replace_existing:
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(destination))
        root_handle = _open_directory(scan_dir, movable=True)
        assert root_handle is not None
        try:
            with _written_temp(destination, payload) as (temp, writer):
                staged, change_time = _stage_metadata(writer, close_writer=True)
        except BaseException:
            root_handle.close()
            raise

    location = scan_dir
    published = False

    @contextlib.contextmanager
    def open_stage() -> Iterator[tuple[_OwnedHandle, Path]]:
        with _locked_parent(
            location, relative_path, create=False, expected_root_identity=expected_root_identity
        ) as (parent, leaf):
            path = parent / temp.name
            handle = _create_file(
                path,
                access=_DELETE | _FILE_READ_ATTRIBUTES,
                share=0,
                disposition=_OPEN_EXISTING,
                flags=_FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS,
            )
            assert handle is not None and handle.value is not None
            with handle:
                _verify_regular_file(handle.value, path)
                current, changed = _stage_metadata(handle)
                if not (
                    os.path.samestat(staged, current)
                    and staged.st_size == current.st_size
                    and staged.st_mtime_ns == current.st_mtime_ns
                    and change_time == changed
                ):
                    raise _invalid_path(path, "staged patch changed before publication")
                yield handle, parent / leaf

    def publish(directory: Path | None = None) -> tuple[os.stat_result, int]:
        nonlocal location, published
        if directory is not None:
            location = directory
        with open_stage() as (handle, destination):
            assert handle.value is not None
            _rename_handle(handle.value, destination, replace_existing)
            published = True
            _verify_regular_file(handle.value, destination)
            return _stage_metadata(handle)

    with root_handle:
        try:
            yield publish
        finally:
            if not published:
                # A different workbench database may own the archive move.
                assert root_handle.value is not None
                with contextlib.suppress(OSError):
                    location = Path(_final_path(root_handle.value))
                    while True:
                        try:
                            with open_stage() as (handle, _):
                                assert handle.value is not None
                                _mark_handle_for_deletion(handle.value)
                            break
                        except OSError:
                            # A move can land between locating the root and fixing its parents.
                            moved_to = Path(_final_path(root_handle.value))
                            if moved_to == location:
                                break
                            location = moved_to


def atomic_write(
    scan_dir: Path,
    relative_path: str,
    payload: bytes,
    *,
    expected_root_identity: tuple[int, int] | None = None,
    replace_existing: bool = True,
) -> None:
    """Atomically publish ``payload`` to a scan-local regular file."""
    with _locked_parent(
        scan_dir, relative_path, create=True, expected_root_identity=expected_root_identity
    ) as (parent, leaf):
        destination = parent / leaf
        if _validate_existing_output(destination) and not replace_existing:
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(destination))
        if (
            replace_existing
            and expected_root_identity is not None
            and _existing_output_matches(destination, payload)
        ):
            return
        with _written_temp(destination, payload) as (_, handle):
            assert handle.value is not None
            _rename_handle(handle.value, destination, replace_existing)
            _verify_regular_file(handle.value, destination)


def unlink_if_exists(scan_dir: Path, relative_path: str) -> None:
    """Delete a scan-local regular file or reparse-point leaf without following it."""

    with _locked_parent(scan_dir, relative_path, create=False) as (parent_path, leaf_name):
        path = parent_path / leaf_name
        handle = _create_file(
            path,
            access=_DELETE | _FILE_READ_ATTRIBUTES,
            # Deny delete sharing so an existing delete-capable handle makes
            # cleanup fail instead of moving the verified object before delete.
            share=_FILE_SHARE_READ | _FILE_SHARE_WRITE,
            disposition=_OPEN_EXISTING,
            flags=_FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS,
            missing_ok=True,
        )
        if handle is None:
            return
        with handle:
            assert handle.value is not None
            info = _attributes(handle.value)
            is_reparse_point = bool(info.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT)
            is_directory = bool(info.FileAttributes & _FILE_ATTRIBUTE_DIRECTORY)
            if is_directory and not is_reparse_point:
                raise _invalid_path(path, "scan-local cleanup target must not be a directory")
            _verify_handle_path(handle.value, path, opened_name=is_reparse_point)
            _mark_handle_for_deletion(handle.value)


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
