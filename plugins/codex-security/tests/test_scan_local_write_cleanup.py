"""Exercise cleanup and file-identity checks when scan-local writes race or fail partway."""

from __future__ import annotations

import ctypes
import errno
import os
import secrets
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

import pytest
from workbench_test_support import load_script

FINALIZER = load_script("finalize_scan_contract")
pytestmark = [
    pytest.mark.native_macos,
    pytest.mark.skipif(
        not FINALIZER._descriptor_relative_writes_available(),
        reason="requires descriptor-relative file operations",
    ),
]


def assert_closed(fd):
    with pytest.raises(OSError) as failure:
        os.fstat(fd)
    assert failure.value.errno == errno.EBADF


def test_scan_directory_closes_descriptor_when_metadata_read_fails(tmp_path):
    error = OSError(errno.EIO, "directory metadata")
    with mock.patch.object(os, "fstat", side_effect=error) as stats:
        with pytest.raises(OSError, match="directory metadata"):
            FINALIZER._open_verified_scan_directory(tmp_path)
    assert_closed(stats.call_args.args[0])


def test_directory_walk_closes_child_when_closing_parent_fails(tmp_path, monkeypatch):
    child = tmp_path / "child"
    child.mkdir()
    root = os.open(tmp_path, os.O_RDONLY)
    original_close = os.close
    opened = os.open
    children = []

    def open_child(*args, **kwargs):
        fd = opened(*args, **kwargs)
        children.append(fd)
        return fd

    def fail_close(fd):
        original_close(fd)
        if fd not in children:
            raise OSError(errno.EIO, "directory close")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "open", open_child)
            patch.setattr(os, "close", fail_close)
            with pytest.raises(OSError, match="directory close"):
                FINALIZER._open_scan_local_directory(root, ("child",), create=False)
        (child_fd,) = children
        assert_closed(child_fd)
    finally:
        original_close(root)


def test_write_retries_after_umask_denies_owner_write(tmp_path: Path) -> None:
    relative_path = "remediation/request/generated.patch"
    patch = b"generated patch"
    previous_umask = os.umask(0o200)
    try:
        with pytest.raises(FINALIZER.ScanLocalIOError):
            FINALIZER.write_scan_local_bytes(tmp_path, relative_path, patch, owner_read_write=True)
        assert not (tmp_path / "remediation").exists()

        os.umask(0o022)
        FINALIZER.write_scan_local_bytes(tmp_path, relative_path, patch, owner_read_write=True)
    finally:
        os.umask(previous_umask)
    assert (tmp_path / relative_path).read_bytes() == patch


@pytest.mark.parametrize("failure", ["write", "unlink", "close"])
def test_atomic_write_closes_directories_after_cleanup_failures(tmp_path, monkeypatch, failure):
    destination = tmp_path / "report.md"
    destination.write_bytes(b"original")
    descriptors = []

    def tracked(open_directory):
        def open_and_track(*args, **kwargs):
            fd = open_directory(*args, **kwargs)
            descriptors.append(fd)
            return fd

        return open_and_track

    def fail_write(fd):
        raise OSError(errno.ENOSPC, "write failed")

    def fail_unlink(path, **kwargs):
        raise OSError(errno.EIO, "unlink failed")

    close = os.close

    def fail_close(fd):
        close(fd)
        if fd == descriptors[-1]:
            raise OSError(errno.EIO, "close failed")

    with monkeypatch.context() as patch:
        for name in ("_open_verified_scan_directory", "_open_scan_local_directory"):
            patch.setattr(FINALIZER, name, tracked(getattr(FINALIZER, name)))
        if failure == "close":
            patch.setattr(os, "close", fail_close)
        else:
            patch.setattr(os, "fsync", fail_write)
            if failure == "unlink":
                patch.setattr(os, "unlink", fail_unlink)
                patch.setattr(os, "supports_dir_fd", os.supports_dir_fd | {fail_unlink})
        with pytest.raises(OSError, match=f"{failure} failed") as error:
            FINALIZER.write_scan_local_bytes(tmp_path, destination.name, b"replacement")
    if failure == "unlink":
        assert error.value.__context__.errno == errno.ENOSPC
    assert len(descriptors) == 2
    for fd in descriptors:
        assert_closed(fd)
    assert destination.read_bytes() == (b"replacement" if failure == "close" else b"original")
    assert len(list(tmp_path.glob(".*.tmp"))) == int(failure == "unlink")


@pytest.mark.parametrize("outcome", ["saved", "collision", "no-rename", "link-out-of-space"])
def test_new_patch_on_a_filesystem_without_hardlinks(tmp_path, monkeypatch, outcome):
    destination = tmp_path / "generated.patch"
    patch = b"generated patch"
    winner = b"concurrent patch"
    with ExitStack() as files:
        staged = None

        def unavailable(source, _destination, *, src_dir_fd, **_kwargs):
            nonlocal staged
            # Hold the flushed inode so a direct copy cannot reuse its inode number.
            staged = files.enter_context(
                open(
                    source, "rb", opener=lambda name, flags: os.open(name, flags, dir_fd=src_dir_fd)
                )
            )
            if outcome == "link-out-of-space":
                raise OSError(errno.ENOSPC, "hardlink failed for a storage error")
            if outcome == "collision":
                destination.write_bytes(winner)
            raise OSError(errno.ENOTSUP, "hardlink unavailable")

        monkeypatch.setattr(os, "link", unavailable)
        if outcome == "no-rename":
            monkeypatch.setattr(ctypes, "CDLL", lambda *args, **kwargs: object())
        if outcome == "saved":
            FINALIZER.write_scan_local_bytes(
                tmp_path, destination.name, patch, replace_existing=False
            )
            assert os.path.samestat(os.fstat(staged.fileno()), destination.stat())
            assert destination.read_bytes() == patch
        else:
            with pytest.raises(OSError) as failed:
                FINALIZER.write_scan_local_bytes(
                    tmp_path, destination.name, patch, replace_existing=False
                )
            if outcome == "collision":
                assert isinstance(failed.value, FileExistsError)
                assert destination.read_bytes() == winner
            else:
                assert not destination.exists()
                if outcome == "no-rename":
                    assert "exclusive rename" in str(failed.value)
                else:
                    assert failed.value.errno == errno.ENOSPC
    assert not list(tmp_path.glob(".*.tmp"))


@pytest.mark.parametrize("moved", ["parent", "scan"])
def test_new_patch_rejects_directory_moved_outside_the_admitted_scan(tmp_path, moved):
    scan = tmp_path / "scan"
    scan.mkdir()
    path = "artifacts/remediation/request/generated.patch"
    destination = scan / path
    outside = tmp_path / "outside"
    with FINALIZER.stage_scan_local_bytes(scan, path, b"patch") as publish:
        directory = destination.parent if moved == "parent" else scan
        directory.rename(outside)
        directory.mkdir()
        with pytest.raises(FINALIZER.ContractError, match="changed"):
            publish(scan)
    assert not destination.exists()
    assert not list(outside.rglob("*.patch"))
    assert not list(outside.rglob("*.tmp"))


def test_new_patch_rejects_same_size_edit_during_publication(tmp_path, monkeypatch):
    destination = tmp_path / "generated.patch"
    link = os.link

    def edit_after_publication(*args, **kwargs):
        link(*args, **kwargs)
        before = destination.stat()
        destination.write_bytes(b"other")
        # Make the modification visible even on filesystems with coarse timestamps.
        os.utime(destination, ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000))

    monkeypatch.setattr(os, "link", edit_after_publication)
    with pytest.raises(FINALIZER.ContractError, match="staged contents changed during publication"):
        FINALIZER.write_scan_local_bytes(
            tmp_path, destination.name, b"first", replace_existing=False
        )
    assert destination.read_bytes() == b"other"
    assert list(tmp_path.iterdir()) == [destination]


def test_existing_temporary_file_survives_a_name_collision(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets, "token_hex", lambda _: "collision")
    existing = tmp_path / ".collision.tmp"
    existing.write_bytes(b"another writer")
    with pytest.raises(FileExistsError):
        FINALIZER.write_scan_local_bytes(
            tmp_path, "generated.patch", b"new", replace_existing=False
        )
    assert existing.read_bytes() == b"another writer"
    assert not (tmp_path / "generated.patch").exists()


@pytest.mark.parametrize("name", ["a" * 251 + ".txt", "é" * 125 + "x.txt", ".0123456789abcdef.tmp"])
def test_stage_and_privately_replace_valid_artifact_names(tmp_path, monkeypatch, name):
    monkeypatch.setattr(secrets, "token_hex", lambda _: "0123456789abcdef")
    destination = tmp_path / name
    with FINALIZER.stage_scan_local_bytes(tmp_path, name, b"first") as publish:
        assert not destination.exists()
        publish()
    assert destination.read_bytes() == b"first"
    destination.chmod(0o644)
    before = destination.stat()
    FINALIZER.write_scan_local_bytes(tmp_path, name, b"first")
    after = destination.stat()
    assert after.st_mode & 0o777 == 0o600
    assert after.st_ino != before.st_ino
    assert destination.read_bytes() == b"first"
    FINALIZER.write_scan_local_bytes(tmp_path, name, b"updated")
    assert destination.read_bytes() == b"updated"
    assert list(tmp_path.iterdir()) == [destination]


def test_restoration_renames_within_the_admitted_parent_after_a_directory_swap(
    tmp_path, monkeypatch
):
    scan = tmp_path / "scan"
    parent = scan / "artifacts"
    parent.mkdir(parents=True)
    canonical, identity = FINALIZER.scan_root_identity(scan)
    moved = tmp_path / "moved"
    outside = tmp_path / "outside"
    outside.mkdir()
    (parent / "worker.bin").write_bytes(b"original")
    (outside / "worker.bin").write_bytes(b"untouched")
    replace = os.replace

    def swap_parent(*args, **kwargs):
        parent.rename(moved)
        parent.symlink_to(outside, target_is_directory=True)
        replace(*args, **kwargs)

    monkeypatch.setattr(os, "replace", swap_parent)
    FINALIZER.write_scan_local_bytes(
        canonical, "artifacts/worker.bin", b"replacement", expected_root_identity=identity
    )
    assert (outside / "worker.bin").read_bytes() == b"untouched"
    assert (moved / "worker.bin").read_bytes() == b"replacement"
