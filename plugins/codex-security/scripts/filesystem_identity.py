"""Platform filesystem identities for the scan workbench."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

if sys.platform == "darwin":
    import struct
    from ctypes import CDLL, c_char_p, c_size_t, c_ulong, c_void_p, create_string_buffer

    _getattrlist = CDLL(None).getattrlist
    _getattrlist.argtypes = (c_char_p, c_char_p, c_void_p, c_size_t, c_ulong)
    # <sys/attr.h>: five bitmaps. ATTR_VOL_INFO makes ATTR_CMN_CRTIME refer
    # to the volume's creation time. Also request ATTR_VOL_UUID.
    _volume_attrs = struct.pack("=HH5I", 5, 0, 0x00000200, 0x80000000 | 0x00040000, 0, 0, 0)
    _volume_reply = struct.Struct("=Iqq16s")  # byte count, timespec, uuid_t
else:
    _getattrlist = None


def volume_identity(path: Path) -> tuple[str, int] | None:
    """Read the UUID and creation time in nanoseconds of the macOS volume containing path."""
    if _getattrlist is None:
        return None
    buffer = create_string_buffer(_volume_reply.size)
    status = _getattrlist(os.fsencode(path), _volume_attrs, buffer, _volume_reply.size, 0)
    length, seconds, nanos, uuid = _volume_reply.unpack(buffer)
    if status != 0 or length != _volume_reply.size or not any(uuid):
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
