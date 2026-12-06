"""Platform filesystem identities for the scan workbench."""

from __future__ import annotations

import argparse
import ctypes
import os
import struct
import sys
from pathlib import Path


def volume_identity(path: Path) -> tuple[str, int] | None:
    """Read the UUID and creation time in nanoseconds of the macOS volume containing path."""
    if sys.platform != "darwin":
        return None
    # With ATTR_VOL_INFO, ATTR_CMN_CRTIME requests the volume's own creation time.
    creation_time = 0x00000200
    volume_attrs = 0x80000000 | 0x00040000  # ATTR_VOL_INFO | ATTR_VOL_UUID
    # struct attrlist in <sys/attr.h> has a bitmap count, a reserved field,
    # then common, volume, directory, file and fork attribute masks.
    attrs = struct.pack("=HH5I", 5, 0, creation_time, volume_attrs, 0, 0, 0)
    reply = struct.Struct("=Iqq16s")  # byte count, timespec, uuid_t
    buffer = ctypes.create_string_buffer(reply.size)
    try:
        status = ctypes.CDLL(None).getattrlist(
            os.fsencode(path), attrs, buffer, ctypes.c_size_t(reply.size), ctypes.c_ulong(0)
        )
    except (AttributeError, OSError):
        return None
    length, seconds, nanos, uuid = reply.unpack(buffer)
    if status != 0 or length != reply.size or not any(uuid):
        return None
    if seconds <= 0 or not 0 <= nanos < 1_000_000_000:
        return None
    return uuid.hex(), seconds * 1_000_000_000 + nanos


def volume_uuid(path: Path) -> str | None:
    identity = volume_identity(path)
    return identity[0] if identity is not None else None


def serialize_filesystem_identity(value: int) -> int | str:
    """Preserve filesystem IDs that can exceed SQLite's signed 64-bit range.

    Python 3.12 can expose 64-bit device IDs and 128-bit inode IDs on Windows.
    Values that already fit remain integers for compatibility with older plugin
    versions. The prefix prevents SQLite from coercing larger hexadecimal values
    through the INTEGER affinity of the existing columns.
    """
    if -(1 << 63) <= value < (1 << 63):
        return value
    return f"stat:{value:x}"


def stored_filesystem_identity_matches(stored: object, current: int) -> bool:
    """Compare a stored SQLite value with the platform file ID in its database representation."""
    return stored == serialize_filesystem_identity(current)


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
