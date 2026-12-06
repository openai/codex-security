"""Exercise Git and filesystem evidence that distinguishes a checkout from its replacement."""

from __future__ import annotations

import ctypes
import os
import plistlib
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest
from workbench_test_support import add_detached_worktree, git_in, initialize_git_repository

pytestmark = pytest.mark.cross_platform


@pytest.fixture
def old_git(workbench_api, monkeypatch):
    import workbench_target_state as state

    git_bytes = state.git_bytes

    def without_nul_list(target, *args):
        if args == ("worktree", "list", "--porcelain", "-z"):
            return None  # unsupported before Git 2.36
        return git_bytes(target, *args)

    monkeypatch.setattr(state, "git_bytes", without_nul_list)
    return state


def test_old_git_linked_checkouts_require_the_admin_backlink(tmp_path, old_git):
    repo = tmp_path / "repo"
    linked = tmp_path / "linked"
    initialize_git_repository(repo)
    add_detached_worktree(repo, linked)
    generation = old_git.repository_identity(repo)
    assert generation
    assert old_git.repository_identity(linked) == generation
    backlink = repo / ".git" / "worktrees" / "linked" / "gitdir"
    backlink.write_bytes(os.fsencode(repo / ".git") + b"\n")
    assert old_git.repository_identity(linked) is None


def test_old_git_separate_directory_requires_a_local_core_worktree(tmp_path, old_git):
    common = tmp_path / "metadata"
    source = tmp_path / "src"
    git_in(tmp_path, "init", "-q", "--separate-git-dir", str(common), str(source))
    assert old_git.repository_identity(source) is None
    config = tmp_path / "included"
    git_in(source, "config", "--file", str(config), "core.worktree", str(source))
    git_in(source, "config", "include.path", str(config))
    assert old_git.repository_identity(source) is None
    git_in(source, "config", "--unset", "include.path")
    git_in(source, "config", "core.worktree", str(source))
    generation = old_git.repository_identity(source)
    assert generation
    git_in(source, "config", "--unset", "core.worktree")
    git_in(source, "config", "extensions.worktreeConfig", "true")
    git_in(source, "config", "--worktree", "core.worktree", "../src")
    assert old_git.repository_identity(source) == generation
    forged = tmp_path / "foreign"
    forged.mkdir()
    (forged / ".git").write_bytes((source / ".git").read_bytes())
    assert old_git.repository_identity(forged) is None


def test_old_git_validates_the_config_scope_and_preserves_path_bytes(
    tmp_path, old_git, monkeypatch
):
    # Simulate records spanning older Git versions, including a literal ~ and newline.
    common = tmp_path.resolve()
    name = "src" if os.name == "nt" else "src \n"
    checkout = common / "~literal" / name
    checkout.mkdir(parents=True)
    dotgit = checkout / ".git"
    dotgit.write_bytes(b"gitdir: ../..\n")
    monkeypatch.setattr(old_git, "_git_path", lambda *_: common)
    path = os.fsencode(checkout.relative_to(common))
    local = b"local\0" + path + b"\0"
    response = local

    def config(target, command, *args):
        return response if command == "config" else None

    monkeypatch.setattr(old_git, "git_bytes", config)
    verify = old_git._registered_worktree
    assert verify(checkout, checkout, common)
    for response in (
        b"global\0" + path + b"\0",
        local[:-1],
        local + b"extra\0",
        b"local\0\0",
        b"local\0wrong\0",
    ):
        assert not verify(checkout, checkout, common), response
    response = local
    dotgit.write_bytes(b"gitdir: ..\n")
    assert not verify(checkout, checkout, common)


def test_recycled_common_directory_inode_changes_generation(tmp_path, workbench_api, monkeypatch):
    import workbench_target_state as state

    target = tmp_path.resolve()
    git_in(target, "init", "-q", "--template=")
    birth = 41
    monkeypatch.setattr(
        state,
        "_repository_birth_time_ns",
        lambda path, _: birth if Path(path).name == ".git" else 1,
    )
    generation = state.repository_identity(target)
    assert generation
    birth += 1
    assert state.repository_identity(target) != generation


@pytest.mark.native_macos
@pytest.mark.skipif(sys.platform != "darwin", reason="Darwin getattrlist")
def test_darwin_volume_uuid_matches_diskutil_for_nested_path(workbench_api, tmp_path):
    import workbench_target_state as state

    volume = Path("/System/Volumes/Data")
    if not volume.is_dir():
        pytest.skip("requires the macOS Data volume")
    info = plistlib.loads(subprocess.check_output(["/usr/sbin/diskutil", "info", "-plist", volume]))
    assert state._darwin_volume_uuid(volume / "Users") == UUID(info["VolumeUUID"]).hex
    assert state._darwin_volume_uuid(tmp_path / "missing") is None


def test_windows_birth_time_supports_legacy_and_modern_stat(workbench_api, monkeypatch):
    import workbench_target_state as state

    monkeypatch.setattr(state, "os", SimpleNamespace(name="nt"))
    metadata = SimpleNamespace(st_ctime_ns=41)
    assert state._repository_birth_time_ns("repo", metadata) == 41
    metadata.st_birthtime_ns = 43
    assert state._repository_birth_time_ns("repo", metadata) == 43


def write_statx(buffer, mask, seconds, nanos):
    # The kernel's ABI places the mask at byte 0 and btime at 80 in a 256-byte struct.
    response = bytearray(256)
    struct.pack_into("=I", response, 0, mask)
    struct.pack_into("=qI", response, 80, seconds, nanos)
    assert ctypes.sizeof(buffer._obj) == len(response)
    ctypes.memmove(buffer, bytes(response), len(response))


@pytest.mark.parametrize(
    ("status", "mask", "seconds", "nanos", "expected"),
    [
        (0, 0x801, 42, 123, 42_000_000_123),
        (-1, 0x800, 42, 123, None),
        (0, 0x001, 42, 123, None),
        (0, 0x800, 42, 1_000_000_000, None),
        (0, 0x800, 0, 0, None),
        (0, 0x800, -1, 999_999_999, None),
    ],
)
def test_statx_reports_only_valid_birth_times(
    workbench_api, monkeypatch, status, mask, seconds, nanos, expected
):
    import workbench_target_state as state

    def statx(directory, path, flags, fields, output):
        assert (directory, path, flags) == (-100, b"/repo/.git", 0)
        assert fields & 0x800
        write_statx(output, mask, seconds, nanos)
        return status

    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: SimpleNamespace(statx=statx))
    assert state._linux_repository_birth_time_ns("/repo/.git") == expected


@pytest.mark.parametrize(
    ("arch", "pointer", "long", "number"),
    [
        ("aarch64", 8, 8, 291),
        ("x86_64", 8, 8, 332),
        ("other", 8, 8, None),
        ("x86_64", 4, 8, None),
        ("x86_64", 8, 4, None),
    ],
)
def test_musl_syscall_only_uses_known_abis(workbench_api, monkeypatch, arch, pointer, long, number):
    import workbench_target_state as state

    def syscall(actual, directory, path, flags, fields, output):
        assert number is not None and actual == number
        assert (directory, path, flags, fields) == (-100, b"/repo", 0, 0x800)
        write_statx(output, 0x800, 42, 123)
        return 0

    sizeof = ctypes.sizeof

    def machine_size(kind):
        if kind is ctypes.c_long:
            return long
        if kind is ctypes.c_void_p:
            return pointer
        return sizeof(kind)

    monkeypatch.setattr(state.platform, "machine", lambda: arch)
    monkeypatch.setattr(ctypes, "sizeof", machine_size)
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: SimpleNamespace(syscall=syscall))
    assert state._linux_repository_birth_time_ns("/repo") == (42_000_000_123 if number else None)


@pytest.fixture
def preview(tmp_path, workbench_api):
    from filesystem_identity import serialize_filesystem_identity
    from test_workbench_setup_and_migrations import (
        apply_migrations,
        historical_database,
        insert_historical_row,
        insert_legacy_scan,
        record_migration,
    )

    now = "2026-08-01T00:00:00Z"
    with historical_database(29) as db:
        db.execute("ALTER TABLE security_targets ADD COLUMN repository_identity TEXT")
        record_migration(db, 30, "persist repository identities", now)
        insert_historical_row(db, "workspaces", now, id="legacy-workspace")

        def save(name, binding, *, started=now, recorded=True, completed=None):
            path = tmp_path / name
            path.mkdir()
            stat = path.stat()
            insert_historical_row(
                db,
                "security_targets",
                now,
                id=name,
                current_path=str(path),
                display_name=name,
                repository_identity=binding,
            )
            insert_legacy_scan(
                db,
                started,
                id=name,
                target_path=str(path),
                target_id=name,
                status="complete",
                scan_dir=str(tmp_path / f"output-{name}"),
                target_device=serialize_filesystem_identity(stat.st_dev) if recorded else None,
                target_inode=serialize_filesystem_identity(stat.st_ino) if recorded else None,
                completed_at=completed,
            )
            return path

        yield db, save, apply_migrations


def test_legacy_hash_upgrade_distinguishes_scopes_and_preserves_unbound_scans(preview, monkeypatch):
    import workbench_target_state as state

    db, save, migrate = preview
    # Historical digests for common directory "saved", device/inode 11:22, scope "service".
    # The second preview included the description's device/inode/ctime (44:55:66).
    basic = "repository_sha256_07926b23a0158c72082e3bc2d5dfabe8cff61cecb7fd4becc6bedd5ee4fd8d49"
    with_description = (
        "repository_sha256_2bd919f612debc4fc6e42ec28e413cace3d247c92d87bf92f4baafefd2bac840"
    )
    capitalized = (
        "repository_sha256_215119c51b3f8b5354200aa5d8ed5ca64fbc1547803c44654ddfaec35a65457b"
    )
    save("lower", basic)
    save("description", with_description)
    upper = save("upper", basic if os.name == "nt" else capitalized)
    save("unverified", basic, recorded=False)
    replaced = save("replaced", basic)
    replaced.rename(replaced.with_name("old-inode"))
    replaced.mkdir()

    def details(target):
        scope = "Service" if target == upper else "service"
        return state.GitRepositoryIdentity(scope, scope, "saved", 11, 22, 100, 200)

    old_stat = Path.lstat

    def stat(path, *args, **kwargs):
        if path == Path("saved") / "description":
            return SimpleNamespace(st_mode=0o100644, st_dev=44, st_ino=55, st_ctime_ns=66)
        return old_stat(path, *args, **kwargs)

    monkeypatch.setattr(state, "_repository_identity_details", details)
    monkeypatch.setattr(Path, "lstat", stat)
    migrate(db)
    lower = "repository_sha256_e9ac6654dfeffcd60b0aaa905cba987d29360483bd8d05fa5b7c35b5e43355ad"
    assert dict(db.execute("SELECT id, repository_identity FROM security_targets")) == {
        "lower": lower,
        "description": lower,
        "unverified": None,
        "replaced": None,
        "upper": "repository_sha256_6fe5982eacfd05ac457537e00d4cedbbabec9535e142f5e781582f29c888c723",
    }
    assert dict(db.execute("SELECT id,repository_generation FROM scans")) == dict.fromkeys(
        ["lower", "upper", "description", "unverified", "replaced"]
    )


def test_preview_anchor_only_authenticates_checkouts_predating_their_scans(preview, monkeypatch):
    import workbench_target_state as state
    from test_workbench_scan_history_queries import add_occurrence

    db, save, migrate = preview

    def details(target):
        return state.GitRepositoryIdentity("shared", ".", "saved", 1, 2, 100, 5_000_000_000)

    monkeypatch.setattr(state, "_repository_identity_details", details)
    save("current", "shared")
    save("removed", "shared").rmdir()
    save("opaque", "unanchored").rmdir()
    old = save("older", "shared", started="1970-01-01T00:00:04.999999999Z")
    save("removed-old", "shared", started="1970-01-01T00:00:00Z").rmdir()
    save("unreadable", "shared", started="invalid")
    add_occurrence(db, "older", "historical")
    db.execute(
        "INSERT INTO finding_triage VALUES ('historical','closed','false_positive','proof','then')"
    )
    db.execute("INSERT INTO scan_artifacts VALUES ('older','findings','report.json','then')")
    migrate(db)
    assert dict(db.execute("SELECT id,repository_identity FROM security_targets")) == {
        "current": "shared",
        "removed": "shared",
        "opaque": None,
        "older": None,
        "removed-old": None,
        "unreadable": None,
    }
    with pytest.raises(SystemExit, match="refusing to reuse its target"):
        state.ensure_security_target(db, str(old))
    retained = db.execute(
        "SELECT s.id, s.repository_generation, f.id, t.status, t.note, a.path "
        "FROM scans s JOIN scan_artifacts a ON a.scan_id=s.id "
        "JOIN finding_occurrences o ON o.scan_id=s.id JOIN findings f ON f.id=o.finding_id "
        "JOIN finding_triage t ON t.occurrence_id=o.id"
    )
    assert [tuple(r) for r in retained] == [
        ("older", None, "historical", "closed", "proof", "report.json")
    ]


def test_preview_completion_order_respects_precise_times_before_id_ties(preview):
    db, save, migrate = preview
    earlier = "2026-08-01T05:00:00.0000000001+01:00"
    later = "2026-08-01t04:00:00.0000000002z"
    save("a", None, completed=later)
    save("c", None, completed=earlier)
    save("b", None, completed="2026-08-01T04:00:00.0000000001Z")
    save("missing", None)
    migrate(db)
    assert [row[0] for row in db.execute("SELECT id FROM scans ORDER BY completion_sequence")] == [
        "missing",
        "b",
        "c",
        "a",
    ]
    assert db.execute("SELECT completed_at FROM scans WHERE id='a'").fetchone()[0] == later
    db.execute("UPDATE scans SET status='complete' WHERE id='c'")
    db.execute("UPDATE scans SET status='failed' WHERE id='c'")
    migrate(db)
    assert db.execute("SELECT completion_sequence FROM scans WHERE id='c'").fetchone()[0] == 3
