"""Exercise workbench state setup and migration across historical schemas and conflicting histories."""

from __future__ import annotations

import errno
import json
import os
import runpy
import shutil
import sqlite3
import subprocess
import sys
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Timer

import pytest
from workbench_test_support import (
    SCRIPT,
    SNAPSHOT_SCRIPT,
    call_workbench,
    configure_git_command,
    create_saved_workspace,
    create_workspace,
    empty_target_paths,
    empty_target_scan,
    fail_scan,
    get_scan,
    git_head,
    git_in,
    initialize_git_repository,
    mark_deep_coordinator_succeeded,
    run_workbench,
    save_workspace,
    scan_command,
    start_delivered_scan,
    start_scan_command,
    start_workspace_scan,
    update_progress,
    workspace_command,
    write_completed_contract,
)

sys.path.insert(0, str(SCRIPT.parent))
import workbench_db as workbench
import workbench_schema as SCHEMA
from workbench_db import apply_migrations

EXPECTED_MIGRATIONS = [(v, name) for v, name, _ in SCHEMA.MIGRATIONS]


@pytest.mark.parametrize(
    ("failure", "exception"),
    [
        ("directory", FileExistsError),
        ("open", sqlite3.OperationalError),
        ("migration", sqlite3.OperationalError),
    ],
)
def test_connect_guidance_identifies_the_failing_database(
    workbench_api, tmp_path, monkeypatch, capsys, failure, exception
):
    state = tmp_path / "state"
    path = state / "workbench.sqlite3"
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state))
    if failure == "directory":
        state.write_text("occupied")
    elif failure == "open":
        path.mkdir(parents=True)
    else:
        state.mkdir()
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE schema_migrations(invalid TEXT)")
    with pytest.raises(exception):
        workbench_api["connect"]()
    diagnostic = capsys.readouterr().err
    assert str(path) in diagnostic
    assert "SQLite journal files" in diagnostic
    assert "CODEX_SECURITY_STATE_DIR" in diagnostic


@contextmanager
def historical_database(before_version, extra=(), *, path=":memory:"):
    migrations = tuple(m for m in SCHEMA.MIGRATIONS if m[0] < before_version) + extra
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        workbench.apply_schema_migrations(
            db, migrations, workbench.now, workbench.backfill_security_targets
        )
        with db:
            yield db


def historical_state(state, before_version):
    state.mkdir(mode=0o700)
    return historical_database(
        before_version or SCHEMA.MIGRATIONS[-1][0] + 1, path=state / "workbench.sqlite3"
    )


def install_git_shim(monkeypatch, tools, pin=None):
    host = shutil.which("git")
    assert host
    tools.mkdir(exist_ok=True)
    shim = tools / "git"
    shim.write_text('#!/bin/sh\nprintf invoked > "$0.ran"\nexec "$HOST_GIT" "$@"\n')
    shim.chmod(0o700)
    monkeypatch.setenv("HOST_GIT", host)
    monkeypatch.setenv("PATH", str(tools), prepend=os.pathsep)
    monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
    if pin:
        shutil.copy(shim, pin)
        monkeypatch.setenv("CODEX_SECURITY_GIT", str(pin))
    return tools / "git.ran"


@pytest.mark.parametrize("reopened", [False, True])
def test_repository_previews_52_and_53_preserve_classification_and_import_schema(reopened) -> None:
    with historical_database(52) as connection:
        for preview, (canonical, name, sql) in zip((52, 53), SCHEMA.MIGRATIONS[66:68], strict=True):
            apply_historical_migrations(connection, ((preview, name, sql),), "preview-time")
            if reopened:
                record_migration(connection, canonical, name, "later-open")

        for _ in range(2):
            apply_migrations(connection)
            assert [
                tuple(row)
                for row in connection.execute(
                    "SELECT version, name FROM schema_migrations ORDER BY version"
                )
            ] == [(version, name) for version, name, _ in SCHEMA.MIGRATIONS]
            for table in (
                "finding_severity_assessments",
                "scan_severity_assessments",
                "scan_severity_classifications",
            ):
                assert "classification_runs" in {
                    row["name"] for row in connection.execute(f"PRAGMA table_info({table})")
                }
            assert (
                connection.execute("SELECT COUNT(*) FROM external_source_reports").fetchone()[0]
                == 0
            )
            assert {
                row[0]
                for row in connection.execute(
                    "SELECT applied_at FROM schema_migrations WHERE version IN (67, 68)"
                )
            } == {"preview-time"}


@pytest.mark.parametrize(
    ("prefix_version", "reopened"),
    [
        (54, False),
        (54, True),
        (58, False),
        (58, True),
        (61, False),
        (61, True),
        (63, False),
        (64, False),
        (67, False),
    ],
)
def test_scan_git_preview_upgrades_to_released_repository_identity(prefix_version, reopened):
    with historical_database(prefix_version) as connection:
        for offset, (name, column) in enumerate(
            (
                ("save scan target Git positions", "target_git_prefix"),
                ("save scan Git repository identities", "target_git_identity_json"),
            )
        ):
            version = prefix_version + offset
            migration = (version, name, f"ALTER TABLE scans ADD COLUMN {column} TEXT;")
            apply_historical_migrations(connection, (migration,), "preview")
            if reopened and version in (54, 55, 58, 59, 61):
                for statement in SCHEMA.sql_statements(SCHEMA.MIGRATIONS[version - 1][2]):
                    connection.execute(statement)
        insert_historical_row(connection, "workspaces", "preview", id="legacy-workspace")
        insert_legacy_scan(
            connection, "preview", target_git_prefix="src", target_git_identity_json="{}"
        )

        apply_migrations(connection)
        apply_migrations(connection)
        assert [
            tuple(row)
            for row in connection.execute(
                "SELECT version, name FROM schema_migrations ORDER BY version"
            )
        ] == EXPECTED_MIGRATIONS
        assert tuple(
            connection.execute(
                "SELECT target_git_prefix, target_git_identity_json FROM scans WHERE id = 'legacy-scan'"
            ).fetchone()
        ) == ("src", "{}")
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []


def test_repository_preview_history_keeps_original_application_times_after_budget_upgrade():
    with historical_database(63) as db:
        for version, name, sql in SCHEMA.MIGRATIONS[66:71]:
            slot = version - 4
            apply_historical_migrations(db, [(slot, name, sql)], f"preview-{slot}")
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        insert_legacy_scan(db, "then", mode="deep")
        insert_deep_run(db, "then")
        apply_migrations(db)
        apply_migrations(db)
        times = db.execute(
            "SELECT applied_at FROM schema_migrations WHERE version BETWEEN 67 AND 71 ORDER BY version"
        )
        assert [r[0] for r in times] == [
            "preview-63",
            "preview-64",
            "preview-65",
            "preview-66",
            "preview-67",
        ]
        assert migration_name_row(db, 63)[0] == "retain unverified Deep Scan worker attempts"
        assert db.execute("SELECT worker_usage_gap FROM deep_scan_runs").fetchone()[0] == 0


def insert_historical_row(
    connection: sqlite3.Connection, table: str, timestamp: str, **columns: object
) -> None:
    columns.update(created_at=timestamp, updated_at=timestamp)
    names = ", ".join(columns)
    parameters = ", ".join("?" for _ in columns)
    connection.execute(
        f"INSERT INTO {table} ({names}) VALUES ({parameters})", tuple(columns.values())
    )


def insert_legacy_scan(connection: sqlite3.Connection, timestamp: str, **overrides: object) -> None:
    columns = {
        "id": "legacy-scan",
        "workspace_id": "legacy-workspace",
        "target_path": "/legacy/target",
        "target_revision": "legacy-revision",
        "scope": ".",
        "mode": "standard",
        "scan_dir": "/legacy/scan",
        "status": "running",
        "phase": "discovery",
        "started_at": timestamp,
    }
    insert_historical_row(connection, "scans", timestamp, **(columns | overrides))


def rename_migration(connection: sqlite3.Connection, version: int, name: str) -> None:
    connection.execute("UPDATE schema_migrations SET name = ? WHERE version = ?", (name, version))


def record_migration(
    connection: sqlite3.Connection, version: int, name: str, timestamp: str
) -> None:
    connection.execute(
        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
        (version, name, timestamp),
    )


def migration_name_row(connection: sqlite3.Connection, version: int):
    return connection.execute(
        "SELECT name FROM schema_migrations WHERE version = ?", (version,)
    ).fetchone()


def apply_historical_migrations(
    connection: sqlite3.Connection,
    migrations: Iterable[tuple[int, str, str]],
    timestamp: str,
) -> None:
    for version, name, sql in migrations:
        for statement in SCHEMA.sql_statements(sql):
            connection.execute(statement)
        record_migration(connection, version, name, timestamp)


def add_legacy_profile_columns(connection: sqlite3.Connection, *, dynamic: bool) -> tuple[str, str]:
    if dynamic:
        profile = ("codex-next/security-pro", "adaptive_depth")
        model = (
            "execution_model = trim(execution_model) AND length(execution_model) BETWEEN 1 AND 128"
        )
        effort = "reasoning_effort = trim(reasoning_effort) AND length(reasoning_effort) BETWEEN 1 AND 64"
    else:
        profile = ("gpt-5.5", "high")
        model = "execution_model IN ('gpt-5.4-mini', 'gpt-5.4', 'gpt-5.5')"
        effort = "reasoning_effort IN ('low', 'medium', 'high', 'xhigh')"
    for table in ("workspaces", "scans"):
        connection.execute(
            f"ALTER TABLE {table} ADD COLUMN execution_model TEXT CHECK (execution_model IS NULL OR {model})"
        )
        connection.execute(
            f"ALTER TABLE {table} ADD COLUMN reasoning_effort TEXT "
            f"CHECK ((reasoning_effort IS NULL OR {effort}) AND "
            "((execution_model IS NULL) = (reasoning_effort IS NULL)))"
        )
    return profile


def assert_new_scan_model_is_independent(state_dir: Path, target: Path, scan_root: Path) -> None:
    current_workspace = create_saved_workspace(state_dir, target)
    current_scan = start_delivered_scan(
        state_dir,
        str(current_workspace["id"]),
        "--scan-root",
        str(scan_root),
        "--model",
        "gpt-5.6-sol",
    )
    current_scan_id = str(current_scan["scanId"])
    assert current_scan["reasoningEffort"] is None
    update_progress(state_dir, current_scan_id, "--reasoning-effort", "high")
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            """
            SELECT legacy_execution_model, legacy_reasoning_effort, model, reasoning_effort
            FROM scans WHERE id = ?
            """,
            (current_scan_id,),
        ).fetchone() == (None, None, "gpt-5.6-sol", "high")


@pytest.mark.parametrize(
    ("source", "destination", "name"),
    [
        (83, 89, "retain fixed revisions for finding triage decisions"),
        (84, 90, "keep triage revisions consistent with recorded decisions"),
        (83, 91, "stabilize macOS repository generations"),
    ],
)
def test_overlapping_preview_receipts_survive_deep_scan_upgrade(source, destination, name):
    with historical_database(1, SCHEMA.MIGRATIONS) as db:
        db.execute("DELETE FROM schema_migrations WHERE version = ? OR name = ?", (source, name))
        record_migration(db, source, name, "preview")
        for _ in range(2):
            apply_migrations(db)
            saved = db.execute(
                "SELECT version, name FROM schema_migrations WHERE applied_at = 'preview'"
            )
            assert dict(saved) == {destination: name}
            assert migration_name_row(db, source)[0] == dict(EXPECTED_MIGRATIONS)[source]


@pytest.mark.parametrize(
    "source_name",
    [
        b"source.sqlite3",
        pytest.param(
            b"source-\xff?#%.sqlite3",
            marks=pytest.mark.skipif(
                sys.platform != "linux", reason="requires Linux filename bytes"
            ),
            id="linux-filename-bytes",
        ),
    ],
)
def test_sqlite_snapshot_includes_uncheckpointed_wal_rows(
    tmp_path: Path, source_name: bytes
) -> None:
    source = tmp_path / os.fsdecode(source_name)
    snapshot = tmp_path / "snapshot.sqlite3"
    with sqlite3.connect(source) as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA wal_autocheckpoint = 0")
        connection.execute("CREATE TABLE records (value TEXT NOT NULL)")
        connection.execute("INSERT INTO records VALUES ('sealed')")
        connection.commit()
        subprocess.run(
            [sys.executable, str(SNAPSHOT_SCRIPT), str(source), str(snapshot)],
            check=True,
        )
    with sqlite3.connect(snapshot) as connection:
        assert connection.execute("SELECT value FROM records").fetchone() == ("sealed",)


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX permissions")
@pytest.mark.parametrize(
    ("alias", "exists", "umask"),
    [
        ("regular", False, 0o022),
        ("chain", False, 0o777),
        ("regular", True, 0o022),
        ("symlink", True, 0o022),
        ("hardlink", True, 0o022),
    ],
)
def test_sqlite_snapshot_permissions_and_identity_during_failure_and_retry(
    tmp_path, alias, exists, umask, monkeypatch
):
    destination = tmp_path / "target.db"
    source = tmp_path / "source.db"
    source.write_text("corrupt")
    if exists:
        with sqlite3.connect(destination) as db:
            db.execute("CREATE TABLE original(x)")
        destination.chmod(0o644)
    original = destination.read_bytes() if exists else b""
    files = [destination]
    if alias != "regular":
        snapshot = tmp_path / "alias.db"
        if alias == "hardlink":
            snapshot.hardlink_to(destination)
        else:
            snapshot.symlink_to(destination.name)
        files.append(snapshot)
    if alias == "chain":
        second = tmp_path / "second.db"
        second.symlink_to(snapshot.name)
        files.append(second)
    snapshot = files[-1]
    identities = {path: path.lstat().st_ino for path in files if path.is_symlink() or path.exists()}
    monkeypatch.setattr(sys, "argv", [str(SNAPSHOT_SCRIPT), str(source), str(snapshot)])
    backup = runpy.run_path(str(SNAPSHOT_SCRIPT))["main"]
    connect = sqlite3.connect
    before_mode = 0o644 if exists else 0o600

    def inspect(database, *args, **kw):
        if database == snapshot:
            assert destination.stat().st_mode & 0o777 == before_mode
        return connect(database, *args, **kw)

    monkeypatch.setattr(sqlite3, "connect", inspect)
    previous = os.umask(umask)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="not a database"):
            backup()
    finally:
        os.umask(previous)
    assert destination.read_bytes() == original
    assert destination.stat().st_mode & 0o777 == before_mode
    source.unlink()
    with connect(source) as db:
        db.execute("CREATE TABLE records(value)")
        db.execute("INSERT INTO records VALUES ('sealed')")
    backup()
    assert destination.stat().st_mode & 0o777 == 0o600
    with connect(destination) as db:
        assert db.execute("SELECT value FROM records").fetchone() == ("sealed",)
    assert {p: p.lstat().st_ino for p in identities} == identities


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Win32 extended-length paths")
def test_sqlite_snapshot_reads_windows_extended_length_source(tmp_path: Path) -> None:
    source = tmp_path / "source.sqlite3"
    snapshot = tmp_path / "snapshot.sqlite3"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE records (value TEXT NOT NULL)")
        connection.execute("INSERT INTO records VALUES ('sealed')")
    subprocess.run(
        [sys.executable, str(SNAPSHOT_SCRIPT), "\\\\?\\" + str(source), str(snapshot)],
        check=True,
    )
    with sqlite3.connect(snapshot) as connection:
        assert connection.execute("SELECT value FROM records").fetchone() == ("sealed",)


@pytest.mark.parametrize("alias_kind", ["same", "symlink", "hardlink"])
def test_sqlite_snapshot_rejects_destination_aliasing_source(
    tmp_path: Path, alias_kind: str
) -> None:
    source = tmp_path / "source.sqlite3"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE records (value TEXT NOT NULL)")
        connection.execute("INSERT INTO records VALUES ('sealed')")
        connection.commit()
    destination = source
    if alias_kind != "same":
        destination = tmp_path / "alias.sqlite3"
        if alias_kind == "symlink":
            try:
                destination.symlink_to(source)
            except OSError as error:
                pytest.skip(f"creating a symbolic link requires host support: {error}")
        else:
            destination.hardlink_to(source)
    completed = subprocess.run(
        [sys.executable, str(SNAPSHOT_SCRIPT), str(source), str(destination)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 2
    assert "same file as source" in completed.stderr
    with sqlite3.connect(source) as connection:
        assert connection.execute("SELECT value FROM records").fetchone() == ("sealed",)


def test_windows_completion_lock_retries_contention_and_unlocks_on_exception(
    tmp_path, monkeypatch, workbench_api
):
    lock = workbench_api["scan_completion_lock"]
    writes = iter([False, True])
    write = os.write

    def contended_write(descriptor, data):
        if not next(writes):
            raise PermissionError(errno.EACCES, "seed busy")
        return write(descriptor, data)

    calls = []

    def locking(fd, mode, count):
        assert os.fstat(fd).st_size >= count
        calls.append((mode, count, os.lseek(fd, 0, os.SEEK_CUR)))
        if len(calls) == 1:
            raise PermissionError(errno.EACCES, "lock busy")

    from types import SimpleNamespace

    windows = SimpleNamespace(LK_NBLCK="lock", LK_UNLCK="unlock", locking=locking)
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(os, "write", contended_write)
    monkeypatch.setitem(lock.__wrapped__.__globals__, "posix_file_lock", None)
    monkeypatch.setitem(lock.__wrapped__.__globals__, "windows_file_lock", windows)
    with pytest.raises(KeyboardInterrupt), lock(str(uuid.uuid4())):
        raise KeyboardInterrupt
    assert calls == [("lock", 1, 0), ("lock", 1, 0), ("unlock", 1, 0)]


def test_diff_setup_and_scan_start_do_not_run_repository_git_helpers(tmp_path):
    state = tmp_path / "state"
    target = tmp_path / "target"
    initialize_git_repository(target)
    (target / ".gitattributes").write_text("README.md diff=fixture\n")
    git_in(target, "add", ".gitattributes")
    git_in(target, "commit", "-qm", "Use a diff helper")
    (target / "README.md").write_text("changed fixture\n")
    markers = []
    for key in ["diff.fixture.textconv", "core.fsmonitor"]:
        helper = tmp_path / f"{key}.py"
        helper.write_text(
            "from pathlib import Path\nPath(__file__).with_suffix('.ran').touch()\nprint()\n"
        )
        configure_git_command(target, key, helper)
        markers.append(helper.with_suffix(".ran"))

    # Both helpers must be reachable via ordinary Git.
    git_in(target, "diff", "--binary", "--full-index", "--no-ext-diff", "HEAD", "--")
    git_in(target, "ls-files", "--others", "--exclude-standard", "-z")
    for marker in markers:
        marker.unlink()
    run_workbench(
        state,
        "inspect-setup",
        "--target-path",
        str(target),
        "--scope",
        ".",
        "--mode",
        "diff",
        "--diff-target-kind",
        "working_tree",
    )
    workspace = create_saved_workspace(state, target)
    start_scan_command(state, workspace["id"])
    assert not any(marker.exists() for marker in markers)


def test_workbench_fingerprints_before_taking_sqlite_writer_lock(tmp_path, monkeypatch):
    state, target = empty_target_paths(tmp_path)
    (target / "source.py").write_text("print('fixture')\n")
    workspace = create_saved_workspace(state, target)
    fingerprint = workbench.scan_target_identity
    observed = []

    def fingerprint_without_writer_lock(path, *args, **kwargs):
        with closing(sqlite3.connect(state / "workbench.sqlite3", timeout=0)) as writer:
            writer.execute("BEGIN IMMEDIATE")
            observed.append(path)
        return fingerprint(path, *args, **kwargs)

    monkeypatch.setattr(workbench, "scan_target_identity", fingerprint_without_writer_lock)
    call_workbench(state, "start-scan", "--workspace-id", workspace["id"])
    assert target in observed


def test_scan_start_requires_initialized_submodule_to_match_recorded_revision(tmp_path):
    state = tmp_path / "state"
    dep = tmp_path / "dependency"
    old = initialize_git_repository(dep)
    git_in(dep, "commit", "-qm", "new revision", "--allow-empty")
    target = tmp_path / "target"
    initialize_git_repository(target)
    git_in(
        target,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        str(dep),
        "vendor/dependency",
    )
    git_in(target, "commit", "-qam", "Add dependency")
    saved = create_saved_workspace(state, target)
    sub = target / "vendor/dependency"
    (sub / "README.md").write_text("dirty")
    result = start_scan_command(state, saved["id"], check=False)
    assert result["returncode"] != 0 and "Dirty Git submodules" in result["stderr"]
    git_in(sub, "checkout", "-fq", old)
    git_in(target, "config", "submodule.vendor/dependency.ignore", "all")
    result = start_scan_command(state, saved["id"], check=False)
    assert (
        result["returncode"] != 0
        and "revision recorded by the parent repository" in result["stderr"]
    )
    git_in(target, "submodule", "deinit", "-f", "--", "vendor/dependency")
    assert not (sub / ".git").exists()
    assert start_scan_command(state, saved["id"])["results"]["progress"]["status"] == "running"


@pytest.mark.parametrize(
    ("target_name", "outside_name"),
    [
        pytest.param(":(top,glob)**", "outside.py", id="top-glob", marks=pytest.mark.native_macos),
        pytest.param(
            "selected[ab]", "selecteda", id="bracket-glob", marks=pytest.mark.cross_platform
        ),
    ],
)
def test_nested_target_name_is_a_literal_git_pathspec(
    tmp_path: Path, target_name: str, outside_name: str
) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    target = repository / target_name
    try:
        target.mkdir()
    except OSError as error:
        if target_name == ":(top,glob)**" and error.errno == errno.EINVAL:
            pytest.skip("The filesystem cannot create a directory with Git top/glob magic.")
        raise
    outside = repository / outside_name
    (target / "source.py").write_text("selected = True\n")
    outside.write_text("outside = 1\n")
    git_in(repository, "add", ".")
    git_in(repository, "commit", "-qm", "Add selected target")
    revision = git_head(repository)
    workspace_id = str(create_saved_workspace(state_dir, target)["id"])
    scan_id, scan_dir = start_workspace_scan(state_dir, workspace_id, tmp_path / "scans")
    outside.write_text("outside = 2\n")
    assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id
    write_completed_contract(
        scan_dir,
        scan_id,
        target,
        relative_path="source.py",
        target_kind="git_revision",
        target_revision=revision,
    )

    completed = scan_command(state_dir, "complete-scan", scan_id)
    assert completed["scan"]["progress"]["status"] == "complete"


def test_workbench_defaults_to_persistent_codex_home_state(tmp_path: Path) -> None:
    codex_home = tmp_path / "codex-home"
    environment = {"CODEX_HOME": str(codex_home), "CODEX_SECURITY_STATE_DIR": ""}
    info = run_workbench(tmp_path, "database-info", environment=environment)
    assert (
        Path(info["databasePath"]) == codex_home / "state/plugins/codex-security/workbench.sqlite3"
    )


@pytest.mark.parametrize("installed", [0, 2, 32])
def test_workbench_serializes_concurrent_migrations(tmp_path, installed):
    state = tmp_path / "state"
    database = state / "workbench.sqlite3"
    if installed:
        with historical_state(state, installed + 1) as db:
            insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
            insert_legacy_scan(db, "then")
        with closing(sqlite3.connect(database)) as db:
            db.execute("PRAGMA journal_mode=WAL")

    def observe(_):
        return run_workbench(state, "database-info")["databasePath"]

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert list(executor.map(observe, range(2))) == [str(database)] * 2
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM scans").fetchall() == (
            [("legacy-scan",)] if installed else []
        )
        assert (
            db.execute("SELECT version,name FROM schema_migrations ORDER BY version").fetchall()
            == EXPECTED_MIGRATIONS
        )


def test_workbench_retries_writer_admission_and_legacy_backfill(tmp_path: Path) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    scan_command(state_dir, "complete-scan", scan_id)
    database = state_dir / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE finding_occurrences SET details_json = '{}' WHERE scan_id = ?", (scan_id,)
        )

    # Hold admission beyond one busy timeout, as a large registration hash can.
    connection = sqlite3.connect(database, check_same_thread=False)
    connection.execute("BEGIN IMMEDIATE")
    release = Timer(7, connection.rollback)
    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            release.start()
            started = pool.submit(
                run_workbench,
                state_dir,
                "start-prompt-only-scan",
                "--thread-id",
                "concurrent-thread",
                "--target-path",
                str(target),
                "--scope",
                ".",
                "--mode",
                "standard",
                "--target-summary",
                "Fixture",
                "--scan-root",
                str(tmp_path / "scans"),
            )
            updated = pool.submit(
                run_workbench,
                state_dir,
                "set-scan-thread",
                "--scan-id",
                scan_id,
                "--thread-id",
                "updated-thread",
            )
            backfilled = pool.submit(run_workbench, state_dir, "get-scan", "--scan-id", scan_id)
            assert started.result(timeout=15)["startDisposition"] == "created"
            assert updated.result(timeout=15)["threadId"] == "updated-thread"
            assert (
                backfilled.result(timeout=15)["scan"]["findings"][0]["attackPath"]["impact"][
                    "level"
                ]
                == "high"
            )
    finally:
        release.cancel()
        release.join()
        connection.close()
    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "SELECT details_json != '{}' FROM finding_occurrences WHERE scan_id = ?", (scan_id,)
        ).fetchone() == (1,)


def classify_scan(db, scan_id, selected):
    insert_legacy_scan(
        db, "then", id=scan_id, scan_dir=f"/scans/{scan_id}", status="complete", phase="reporting"
    )
    db.execute(
        "INSERT INTO scan_severity_classifications(scan_id, finding_ids_json, assessed_at) "
        "VALUES (?, ?, 'then')",
        (scan_id, json.dumps(selected)),
    )


def assess_finding(db, scan_id, finding_id):
    from test_workbench_scan_history_queries import add_occurrence

    occurrence = f"{scan_id}-{finding_id}"
    add_occurrence(db, scan_id, occurrence, finding_id=finding_id)
    db.execute(
        """INSERT INTO finding_severity_assessments(
               finding_id, occurrence_id, input_sha256, assessed_at, source, decision, level, rationale)
           VALUES (?, ?, 'digest', 'then', 'existing-severity', 'assessed', 'high', 'Saved severity')""",
        (finding_id, occurrence),
    )


def test_severity_migration_requires_a_selected_finding_occurrence_and_both_digests():
    with historical_database(43) as db:
        db.execute("PRAGMA foreign_keys = ON")
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        selected = ["shared", "deleted", "other-rubric", "other-knowledge"]
        classify_scan(db, "first", ["shared"])
        classify_scan(db, "second", selected)
        for finding in [*selected, "unclassified"]:
            assess_finding(db, "second", finding)
        db.execute("DELETE FROM finding_occurrences WHERE finding_id='deleted'")
        db.execute(
            "UPDATE finding_severity_assessments SET rubric_sha256='changed' WHERE finding_id='other-rubric'"
        )
        db.execute(
            "UPDATE finding_severity_assessments SET knowledge_base_sha256='changed' WHERE finding_id='other-knowledge'"
        )
        apply_migrations(db)
        apply_migrations(db)
        [row] = db.execute(
            "SELECT scan_id,occurrence_id,level,rationale FROM scan_severity_assessments"
        )
        assert tuple(row) == ("second", "second-shared", "high", "Saved severity")
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_severity_migration_scales_with_classified_scans() -> None:
    def instruction_count(scale: int) -> int:
        with historical_database(43) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            insert_historical_row(connection, "workspaces", "then", id="legacy-workspace")
            for scan in range(scale):
                scan_id = f"scan-{scan}"
                finding_ids = [f"finding-{scan}-{item}" for item in range(10)]
                classify_scan(connection, scan_id, finding_ids)
                for finding_id in finding_ids:
                    assess_finding(connection, scan_id, finding_id)
            connection.commit()
            instructions = 0

            def progress() -> int:
                nonlocal instructions
                instructions += 100
                return 0

            connection.set_progress_handler(progress, 100)
            try:
                apply_migrations(connection)
            finally:
                connection.set_progress_handler(None, 0)
            assert (
                connection.execute("SELECT COUNT(*) FROM scan_severity_assessments").fetchone()[0]
                == scale * 10
            )
            assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
            return instructions

    small, large = instruction_count(20), instruction_count(200)
    # Ten times the selected work must not become a quadratic scan of the assessment cache.
    assert large < small * 20, (small, large)


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("broken", "target_id"),
    [("workspace", None), ("workspace", "dangling"), ("scan", None), ("scan", "dangling")],
)
def test_current_schema_repairs_independent_target_references(
    workbench_api, workbench_db, tmp_path, broken, target_id
):
    db = workbench_db
    missing = str(tmp_path / "deleted")
    known = str(tmp_path / "known")
    db.execute("PRAGMA foreign_keys = OFF")
    insert_historical_row(
        db, "security_targets", "then", id="saved", current_path=known, display_name="Known"
    )
    insert_historical_row(db, "workspaces", "then", id="empty")
    insert_historical_row(
        db,
        "workspaces",
        "then",
        id="legacy-workspace",
        target_path=missing if broken == "workspace" else known,
        target_id=target_id if broken == "workspace" else "saved",
    )
    insert_legacy_scan(
        db, "then", target_path=known, target_id=target_id if broken == "scan" else "saved"
    )
    db.commit()
    db.execute("PRAGMA foreign_keys = ON")

    workbench_api["apply_migrations"](db)
    workbench_api["apply_migrations"](db)
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    assert db.execute("SELECT target_id FROM scans").fetchone()[0] == "saved"
    assert db.execute("SELECT target_id FROM workspaces WHERE id='empty'").fetchone()[0] is None
    assert db.execute(
        "SELECT t.current_path FROM workspaces w JOIN security_targets t ON w.target_id=t.id"
    ).fetchone()[0] == (missing if broken == "workspace" else known)


@pytest.mark.cross_platform
def test_registration_retains_the_widest_observed_checkout(tmp_path: Path) -> None:
    with historical_database(70) as connection:
        apply_migrations(connection)
        target = tmp_path / "checkout" / "nested" / "target"
        target.mkdir(parents=True)
        register = workbench.ensure_security_target

        def registered_root() -> str | None:
            target_id = register(connection, str(target))
            return connection.execute(
                "SELECT git_checkout_root FROM security_targets WHERE id = ?", (target_id,)
            ).fetchone()[0]

        assert registered_root() == str(target)
        subprocess.run(["git", "init", "-q", str(target.parent)], check=True)
        assert registered_root() == str(target.parent)
        outer = target.parents[1]
        subprocess.run(["git", "init", "-q", str(outer)], check=True)
        assert registered_root() == str(outer)
        (outer / ".git").rename(tmp_path / "retired-git-dir")
        assert registered_root() == str(outer)


@pytest.mark.cross_platform
@pytest.mark.parametrize("existing", [True, False])
def test_checkout_root_is_not_inferred_from_legacy_paths(tmp_path, existing):
    target = tmp_path / "nested" / "target"
    initialize_git_repository(target.parent)
    target.mkdir()
    with historical_database(70) as db:
        if existing:
            insert_historical_row(
                db,
                "security_targets",
                "then",
                id="old",
                current_path=str(target),
                display_name="Old",
            )
        else:
            insert_historical_row(db, "workspaces", "then", id="old", target_path=str(target))
        apply_migrations(db)
        assert db.execute("SELECT git_checkout_root FROM security_targets").fetchone()[0] is None
        workbench.ensure_security_target(db, str(target))
        assert db.execute("SELECT git_checkout_root FROM security_targets").fetchone()[0] is None


@pytest.mark.cross_platform
def test_unvalidated_target_migration_preserves_bound_and_repairs_missing_legacy_targets(tmp_path):
    with historical_database(69) as db:
        paths = {key: str(tmp_path / key) for key in ("bound", "unbound", "dangling")}
        insert_historical_row(
            db,
            "security_targets",
            "then",
            id="original",
            current_path=paths["bound"],
            display_name="Old",
        )
        for key, target in [("bound", "original"), ("unbound", None), ("dangling", "lost")]:
            insert_historical_row(
                db, "workspaces", "then", id=key, target_id=target, target_path=paths[key]
            )
        for _ in range(2):
            apply_migrations(db)
            rows = db.execute(
                "SELECT w.id, w.target_id, w.target_path, t.current_path, target_path_unvalidated, rejected_checkout_roots_json "
                "FROM workspaces w JOIN security_targets t ON w.target_id=t.id"
            ).fetchall()
            assert len(rows) == 3
            assert {row["id"]: row["current_path"] for row in rows} == paths
            for row in rows:
                if row["id"] == "bound":
                    assert row["target_id"] == "original"
                assert row["target_path"] == paths[row["id"]]
                assert row["target_path_unvalidated"] == 0
                assert row["rejected_checkout_roots_json"] is None


@pytest.mark.cross_platform
@pytest.mark.parametrize("public_preview", [False, True])
def test_model_fields_and_lifecycle_backfill_preserve_scan_state_and_warnings(public_preview):
    timestamp = "2026-07-01T00:00:00Z"
    finished = "2026-07-01T01:00:00Z"
    with historical_database(25) as db:
        if public_preview:
            # The public CLI shipped warnings in the slot reserved for model settings.
            apply_historical_migrations(db, [(25, *SCHEMA.MIGRATIONS[25][1:])], timestamp)
        insert_historical_row(db, "workspaces", timestamp, id="legacy-workspace")
        insert_legacy_scan(db, timestamp, id="active")
        insert_legacy_scan(
            db,
            timestamp,
            id="done",
            status="complete",
            phase="reporting",
            completed_at=finished,
            scan_dir="/legacy/done",
        )
        if public_preview:
            db.execute(
                """UPDATE scans SET completion_warnings_json='["saved warning"]' WHERE id='done'"""
            )
        apply_migrations(db)
        apply_migrations(db)
        assert migration_name_row(db, 25)[0] == "persist scan model settings"
        assert migration_name_row(db, 26)[0] == "persist scan completion warnings"
        rows = db.execute(
            "SELECT id, status, model, reasoning_effort, completion_warnings_json, snapshot "
            "FROM scans JOIN scan_lifecycles ON scan_id=id ORDER BY id"
        ).fetchall()
        assert [tuple(row)[:2] for row in rows] == [("active", "running"), ("done", "complete")]
        for row in rows:
            done = row["id"] == "done"
            assert row["model"] is row["reasoning_effort"] is None
            assert json.loads(row["completion_warnings_json"]) == (
                ["saved warning"] if public_preview and done else []
            )
            assert json.loads(row["snapshot"]) == {
                "scanId": row["id"],
                "mode": "standard",
                "startedAt": timestamp,
                "status": "completed" if done else "running",
                "finishedAt": finished if done else None,
                "hasReportableFindings": None,
                "surface": None,
                "packageVersion": None,
                "pluginVersion": None,
                "mock": None,
            }


@pytest.mark.parametrize("preview_version", [48, 50, 63])
def test_log_boundary_preview_preserves_saved_boundary_and_repairs_history(preview_version):
    name = "persist scan log completion boundaries"
    with historical_database(
        preview_version,
        ((preview_version, name, "ALTER TABLE scans ADD COLUMN log_completed_at TEXT;"),),
    ) as connection:
        insert_historical_row(connection, "workspaces", "created", id="workspace")
        insert_legacy_scan(
            connection,
            "created",
            id="preview",
            workspace_id="workspace",
            log_completed_at="boundary",
        )

        apply_migrations(connection)
        apply_migrations(connection)

        assert (
            connection.execute(
                "SELECT log_completed_at FROM scans WHERE id = 'preview'"
            ).fetchone()[0]
            == "boundary"
        )
        assert [
            tuple(row)
            for row in connection.execute(
                "SELECT version, name FROM schema_migrations WHERE version IN (63,64) ORDER BY version"
            )
        ] == [(63, "retain unverified Deep Scan worker attempts"), (64, name)]
        assert "worker_usage_gap" in {
            row["name"] for row in connection.execute("PRAGMA table_info(deep_scan_runs)")
        }


def test_log_completion_migration_preserves_unknown_legacy_boundaries():
    with historical_database(64) as db:
        columns = "id,status,completed_at,canceled_at,updated_at"
        insert_historical_row(db, "workspaces", "created", id="legacy-workspace")
        for case in ("running", "complete", "failed", "canceled"):
            insert_legacy_scan(
                db,
                "later-edit",
                id=case,
                scan_dir=f"/legacy/{case}",
                status="failed" if case == "canceled" else case,
                completed_at=None if case == "running" else "artifact-time",
                canceled_at="cancel-time" if case == "canceled" else None,
            )
        before = db.execute(f"SELECT {columns} FROM scans ORDER BY id").fetchall()
        apply_migrations(db)
        after = db.execute(f"SELECT {columns},log_completed_at FROM scans ORDER BY id")
        assert [tuple(r) for r in after] == [(*r, None) for r in before]


@pytest.mark.parametrize("after_upgrade", [False, True], ids=["backfill", "trigger"])
def test_scan_lifecycle_uses_declared_version_and_recognizes_recipe_format(after_upgrade):
    with historical_database(65) as db:
        if after_upgrade:
            apply_migrations(db)
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        recipes = {
            "mock": '{"mock":true,"pluginVersion":"0.4.0"}',
            "import": '{"import":{},"pluginVersion":"0.5.0"}',
            "standard": '{"mode":"standard","pluginVersion":"0.6.0"}',
            "registered": '{"pluginVersion":"0.6.0"}',
            "blank": '{"pluginVersion":"  "}',
            "number": '{"pluginVersion":42}',
            "missing": "{}",
            "truncated": '{"pluginVersion":',
        }
        for key, recipe in recipes.items():
            registered = "0.7.0" if key == "registered" else None
            insert_legacy_scan(
                db,
                "then",
                id=key,
                scan_dir=f"/output/{key}",
                status="complete",
                launch_plugin_version=registered,
            )
            db.execute("UPDATE scans SET recipe_json=? WHERE id=?", (recipe, key))
        if not after_upgrade:
            apply_migrations(db)
        snapshots = {}
        for key, kind, source in db.execute(
            "SELECT id,launch_kind,snapshot FROM scans JOIN scan_lifecycles ON scan_id=id"
        ):
            row = json.loads(source)
            snapshots[key] = (kind, row["mode"], row["mock"], row["pluginVersion"])
            assert row["surface"] is row["packageVersion"] is None
        unknown = (None, "standard", None, None)
        assert snapshots == {
            "mock": ("mock", "standard", True, "0.4.0"),
            "import": ("import", "import", False, "0.5.0"),
            "standard": (None, "standard", None, "0.6.0"),
            "registered": (None, "standard", None, "0.7.0"),
            "blank": unknown,
            "number": unknown,
            "missing": unknown,
            "truncated": unknown,
        }


def insert_deep_run(db, timestamp, **fields):
    defaults = {
        "scan_id": "legacy-scan",
        "schema_version": 1,
        "workflow_version": "v1",
        "status": "running",
        "phase": "discovery",
        "workers": 1,
        "subagents": 0,
        "stop_after_no_new": 3,
        "max_discovery_runs": 10,
    }
    insert_historical_row(db, "deep_scan_runs", timestamp, **(defaults | fields))


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    "preview",
    [None, "durable deep scan coordinator ownership", "repair deep scan orchestration state"],
)
def test_deep_scan_thresholds_upgrade_once_from_released_and_shadowed_schemas(preview):
    owner = preview == "durable deep scan coordinator ownership"
    time_limit = "persist deep scan discovery time limit"
    with historical_database(27) as db:
        if preview:
            record_migration(db, 27, preview, "then")
            record_migration(db, 28, time_limit, "then")
        if owner:
            db.execute("ALTER TABLE deep_scan_runs ADD COLUMN coordinator_owner_id TEXT")
            db.execute("ALTER TABLE deep_scan_runs ADD COLUMN coordinator_heartbeat_at TEXT")
        for scan_id, threshold in (("short", 2), ("long", 7)):
            insert_historical_row(db, "workspaces", "then", id=scan_id)
            insert_legacy_scan(
                db, "then", id=scan_id, workspace_id=scan_id, mode="deep", scan_dir=f"/{scan_id}"
            )
            insert_deep_run(db, "then", scan_id=scan_id, stop_after_no_new=threshold)
        if owner:
            db.execute(
                "UPDATE deep_scan_runs SET coordinator_owner_id='saved', coordinator_heartbeat_at='recent'"
            )

        def limits():
            return [
                tuple(row)
                for row in db.execute(
                    "SELECT stop_after_no_new,stop_after_consecutive_errors,consecutive_errors,max_time_hours "
                    "FROM deep_scan_runs ORDER BY stop_after_no_new"
                )
            ]

        apply_migrations(db)
        assert limits() == [(2, 2, 0, 96), (7, 7, 0, 96)]
        db.execute(
            "UPDATE deep_scan_runs SET stop_after_consecutive_errors=9, consecutive_errors=3, max_time_hours=2.5 WHERE scan_id='short'"
        )
        apply_migrations(db)
        assert limits() == [(2, 9, 3, 2.5), (7, 7, 0, 96)]
        assert migration_name_row(db, 27)[0] == (
            preview or "persist deep scan consecutive discovery failures"
        )
        assert migration_name_row(db, 28)[0] == time_limit
        if owner:
            row = db.execute(
                "SELECT coordinator_owner_id,coordinator_heartbeat_at FROM deep_scan_runs WHERE scan_id='short'"
            ).fetchone()
            assert tuple(row) == ("saved", "recent")


def test_workbench_reconciles_monorepo_migration_lineage():
    with historical_database(29) as db:
        apply_historical_migrations(db, [(29, *SCHEMA.MIGRATIONS[30][1:])], "source")
        apply_historical_migrations(db, [(30, *SCHEMA.MIGRATIONS[31][1:])], "error")
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        insert_legacy_scan(
            db, "then", mode="deep", retained_source_digests_json='{"head":"source"}'
        )
        insert_deep_run(db, "then", publication_error_message="offline")
        apply_migrations(db)
        apply_migrations(db)
        assert dict(
            db.execute("SELECT version,applied_at FROM schema_migrations WHERE version IN(31,32)")
        ) == {31: "source", 32: "error"}
        assert (
            db.execute("SELECT retained_source_digests_json FROM scans").fetchone()[0]
            == '{"head":"source"}'
        )
        assert (
            db.execute("SELECT publication_error_message FROM deep_scan_runs").fetchone()[0]
            == "offline"
        )
        assert db.execute("SELECT 1 FROM finding_issue_receipts").fetchall() == []


def test_issue_ownership_upgrade_indexes_existing_receipts():
    with historical_database(49) as db:
        insert_historical_row(
            db,
            "finding_issue_receipts",
            "then",
            scan_id="scan",
            finding_id="owner",
            occurrence_id="occurrence",
            destination_key="destination",
            external_id="ISSUE-129",
            external_url="https://issues.example/129",
            operation="create",
            readback_json='{"status":"verified"}',
        )
        receipt = tuple(db.execute("SELECT * FROM finding_issue_receipts").fetchone())
        apply_migrations(db)
        assert tuple(db.execute("SELECT * FROM finding_issue_receipts").fetchone()) == receipt
        plan = db.execute(
            "EXPLAIN QUERY PLAN SELECT 1 FROM finding_issue_receipts WHERE destination_key = ? AND external_id = ? AND finding_id != ? LIMIT 1",
            ("destination", "ISSUE-129", "other"),
        )
        assert any(
            row[3].startswith("SEARCH ") and "destination_key=? AND external_id=?" in row[3]
            for row in plan
        )


def test_missing_handoff_migrations_reapply_over_newer_history():
    with historical_database(9) as db:
        db.execute("DELETE FROM schema_migrations WHERE version IN (4,5)")
        for table, prefix in [
            ("scans", "handoff"),
            ("finding_remediation_attempts", "pending_action"),
        ]:
            for field in ("claimed_at", "claim_token"):
                db.execute(f"ALTER TABLE {table} DROP COLUMN {prefix}_{field}")
        apply_migrations(db)
        db.execute("SELECT handoff_claimed_at,handoff_claim_token FROM scans")
        db.execute(
            "SELECT pending_action_claimed_at,pending_action_claim_token FROM finding_remediation_attempts"
        )


def test_deep_scan_owner_repair_prefers_the_continuation_over_workspace_thread(workbench_db):
    db = workbench_db
    for name, thread in [("first", None), ("second", "continuation")]:
        insert_historical_row(db, "workspaces", "then", id=name, thread_id=name)
        insert_legacy_scan(
            db,
            "then",
            id=name,
            workspace_id=name,
            mode="deep",
            scan_dir=f"/{name}",
            continuation_thread_id=thread,
        )
    db.execute("DROP INDEX scans_one_running_deep_per_owner_target")
    db.execute("ALTER TABLE scans DROP COLUMN deep_scan_owner_thread_id")
    apply_migrations(db)
    assert dict(
        db.execute("SELECT id,deep_scan_owner_thread_id FROM scans WHERE status='running'")
    ) == {"first": "first", "second": "continuation"}
    with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
        db.execute("UPDATE scans SET deep_scan_owner_thread_id='first' WHERE id='second'")


def test_deep_scan_table_and_index_repair_preserves_current_owner_and_workers(workbench_db):
    db = workbench_db
    insert_historical_row(db, "workspaces", "then", id="legacy-workspace", thread_id="workspace")
    insert_legacy_scan(db, "then", mode="deep", deep_scan_owner_thread_id="owner")
    for table in (
        "deep_scan_attempt_sessions",
        "deep_scan_merge_claims",
        "deep_scan_attempts",
        "deep_scan_dedup_inputs",
        "deep_scan_workers",
        "deep_scan_runs",
    ):
        db.execute(f"DROP TABLE {table}")
    apply_migrations(db)
    assert db.execute("SELECT deep_scan_owner_thread_id FROM scans").fetchone()[0] == "owner"
    insert_deep_run(db, "now", max_time_hours=1.5, terminal_reviewed_surface_count=2)

    def save_worker(worker):
        db.execute(
            "INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,completion_sequence,created_at,updated_at) "
            "VALUES (?,'legacy-scan','discovery','succeeded','prompt','artifacts',1,'now','now')",
            (worker,),
        )

    save_worker("original")
    db.execute("DROP INDEX deep_scan_workers_by_scan_status")
    apply_migrations(db)
    row = db.execute(
        "SELECT id FROM deep_scan_workers INDEXED BY deep_scan_workers_by_scan_status WHERE scan_id='legacy-scan'"
    ).fetchone()
    assert row[0] == "original"
    with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
        save_worker("duplicate")
    db.execute("SELECT 1 FROM deep_scan_dedup_inputs")


def test_workbench_repairs_pre_release_scan_continuation_migration(tmp_path):
    state, target = empty_target_paths(tmp_path)
    workspace, scan, automation = (str(uuid.uuid4()) for _ in range(3))
    timestamp = "2026-06-24T18:57:06Z"
    workers = "background Codex scan workers"
    automations = "managed repositories and local automations"
    legacy_tables = ("scan_workers", "managed_repositories", "local_automations")

    def retained(connection):
        return [
            tuple(connection.execute(f"SELECT * FROM {table}").fetchone())
            for table in legacy_tables
        ]

    with historical_state(state, 11) as db:
        db.execute("PRAGMA foreign_keys = ON")
        # Legacy workers and automations share versions 11 and 12 with Deep scans.
        db.executescript("""
            CREATE TABLE scan_workers(scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
                claim_token TEXT NOT NULL, status TEXT NOT NULL, supervisor_pid INTEGER, codex_pid INTEGER,
                codex_thread_id TEXT, log_path TEXT NOT NULL, started_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE managed_repositories(path TEXT PRIMARY KEY, name TEXT NOT NULL, added_at TEXT NOT NULL,
                updated_at TEXT NOT NULL);
            CREATE TABLE local_automations(id TEXT PRIMARY KEY, name TEXT NOT NULL, repository_path TEXT NOT NULL,
                mode TEXT NOT NULL, trigger_kind TEXT NOT NULL, schedule TEXT, last_scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
                last_observed_revision TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            ALTER TABLE scans ADD COLUMN trigger_kind TEXT NOT NULL DEFAULT 'manual';
            ALTER TABLE scans ADD COLUMN automation_id TEXT REFERENCES local_automations(id) ON DELETE SET NULL;
        """)
        record_migration(db, 11, workers, timestamp)
        record_migration(db, 12, automations, timestamp)
        insert_historical_row(
            db,
            "workspaces",
            timestamp,
            id=workspace,
            target_path=str(target),
            default_mode="deep",
            submitted=1,
            thread_id="owner",
        )
        insert_legacy_scan(
            db,
            timestamp,
            id=scan,
            workspace_id=workspace,
            target_path=str(target),
            target_revision="unversioned",
            mode="deep",
            scan_dir=str(tmp_path / "scans"),
            phase="preflight",
        )
        db.execute("INSERT INTO scan_progress(scan_id,updated_at) VALUES(?,?)", (scan, timestamp))
        db.execute(
            "INSERT INTO managed_repositories VALUES(?,'Legacy target',?,?)",
            (str(target), timestamp, timestamp),
        )
        db.execute(
            "INSERT INTO local_automations VALUES(?,'Legacy daily scan',?,'deep','daily','09:00',?,'legacy-revision',?,?)",
            (automation, str(target), scan, timestamp, timestamp),
        )
        db.execute("UPDATE scans SET trigger_kind='automation',automation_id=?", (automation,))
        db.execute("UPDATE workspaces SET active_scan_id=?", (scan,))
        db.execute(
            "INSERT INTO scan_workers VALUES(?,'claim','running',101,202,'legacy','legacy.log',?,?)",
            (scan, timestamp, timestamp),
        )
        history = retained(db)
    first = read_migrated_workspace_twice(state, workspace)
    assert first["results"]["continuationThreadId"] is None
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert retained(db) == history
        assert dict(
            db.execute("SELECT version,name FROM schema_migrations WHERE version IN (11,12)")
        ) == {11: workers, 12: automations}
        assert db.execute(
            "SELECT deep_scan_owner_thread_id,continuation_thread_id,trigger_kind,automation_id FROM scans"
        ).fetchone() == ("owner", None, "automation", automation)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def read_migrated_workspace_twice(state_dir: Path, workspace_id: str) -> dict[str, object]:
    first = workspace_command(state_dir, "get-workspace", workspace_id)
    second = workspace_command(state_dir, "get-workspace", workspace_id)
    assert first == second
    return first


def test_current_reader_repairs_shadowed_workspace_and_scan_fields(tmp_path):
    state, target = empty_target_paths(tmp_path)
    workspace = create_saved_workspace(state, target)["id"]
    scan = start_scan_command(state, workspace)["results"]["scanId"]
    path = state / "workbench.sqlite3"
    names = {
        2: "thread-scoped workspaces",
        13: "linear scan phase enforcement",
        26: "recoverable scan attention",
    }
    with sqlite3.connect(path) as db:
        for version, name in names.items():
            rename_migration(db, version, name)
        db.execute("DELETE FROM schema_migrations WHERE version=6")
        db.execute("ALTER TABLE workspaces DROP COLUMN capability_preflight_json")
        db.execute("ALTER TABLE scan_progress DROP COLUMN scope_file_count")
        db.execute("ALTER TABLE scans DROP COLUMN completion_warnings_json")
        db.execute("ALTER TABLE scans ADD COLUMN attention_message TEXT")
        db.execute("UPDATE scans SET attention_message='saved message'")

    results = read_migrated_workspace_twice(state, workspace)["results"]
    assert results["scanId"] == scan
    assert results["progress"]["coverage"]["filesTotal"] is None
    assert results["warnings"] == []
    with sqlite3.connect(path) as db:
        for version, name in names.items():
            assert migration_name_row(db, version) == (name,)
        assert migration_name_row(db, 6) == ("thread-scoped workspaces",)
        assert db.execute(
            "SELECT capability_preflight_json FROM workspaces INDEXED BY workspaces_by_thread_and_updated_at"
        ).fetchone() == (None,)
        assert db.execute(
            "SELECT completion_warnings_json, attention_message FROM scans"
        ).fetchone() == ("[]", "saved message")
        assert db.execute("SELECT scope_file_count FROM scan_progress").fetchone() == (None,)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_stable_target_upgrade_replaces_remote_id_with_local_id(tmp_path):
    state, target = empty_target_paths(tmp_path)
    legacy = (11, "stable scan target identities", "ALTER TABLE scans ADD COLUMN target_id TEXT;")
    with historical_state(state, 11) as db:
        apply_historical_migrations(db, [legacy, *SCHEMA.MIGRATIONS[11:15]], "then")
        workspace, scan = str(uuid.uuid4()), str(uuid.uuid4())
        timestamp = "2026-06-30T00:00:00Z"
        insert_historical_row(
            db, "workspaces", timestamp, id=workspace, target_path=str(target), submitted=1
        )
        insert_legacy_scan(
            db,
            timestamp,
            id=scan,
            workspace_id=workspace,
            target_path=str(target),
            target_id="remote",
            scan_dir=str(tmp_path / "scan"),
        )
        db.execute("INSERT INTO scan_progress(scan_id,updated_at) VALUES(?,?)", (scan, timestamp))
        db.execute("UPDATE workspaces SET active_scan_id=?", (scan,))
    assert read_migrated_workspace_twice(state, workspace)["results"]["scanId"] == scan
    (repository,) = run_workbench(state, "list-repositories")["repositories"]
    assert repository["targetId"] != "remote"
    assert repository["scanCount"] == 1 and repository["targetPath"] == str(target)
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        for table in ["workspaces", "scans"]:
            assert db.execute(f"SELECT target_id FROM {table}").fetchone() == (
                repository["targetId"],
            )
        assert migration_name_row(db, 11) == (legacy[1],)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_shadowed_cleanup_removes_stale_delivered_claims_only_once():
    with historical_database(19) as db:
        rename_migration(db, 18, "scan target summaries")
        for status in ["delivered", "pending"]:
            insert_historical_row(db, "workspaces", "then", id=status)
            insert_legacy_scan(
                db,
                "then",
                id=status,
                workspace_id=status,
                scan_dir=f"/{status}",
                handoff_status=status,
                handoff_claimed_at="then",
                handoff_claim_token=f"claim-{status}",
            )

        def claims():
            return [
                tuple(row)
                for row in db.execute(
                    "SELECT handoff_claimed_at, handoff_claim_token FROM scans ORDER BY id"
                )
            ]

        apply_migrations(db)
        assert migration_name_row(db, 18)[0] == "clear legacy delivered handoff claims"
        assert claims() == [(None, None), ("then", "claim-pending")]
        db.execute(
            "UPDATE scans SET handoff_claimed_at='today', handoff_claim_token='current' WHERE id='delivered'"
        )
        apply_migrations(db)
        assert claims() == [("today", "current"), ("then", "claim-pending")]


def test_legacy_delivered_scan_waits_for_its_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    state_dir, target = empty_target_paths(tmp_path)
    workspace = create_saved_workspace(
        state_dir, target, mode="deep", user_context="Review the API."
    )
    previous_id = start_delivered_scan(state_dir, workspace["id"])["scanId"]
    fail_scan(state_dir, previous_id, "Earlier scan failed")
    scan_id = start_delivered_scan(state_dir, workspace["id"])["scanId"]
    begin = ("--thread-id", "fixture-thread", "--workflow-version", "deep-security-scan/v1")

    assert get_scan(state_dir, scan_id)["scan"]["scanId"] == scan_id
    for command, args in (
        ("get-scan", ("--context-claim-token", "")),
        ("update-progress", ("--phase", "threat_model")),
        ("begin-deep-scan", begin),
    ):
        result = scan_command(
            state_dir, command, scan_id, "--model-thread-id", "fixture-thread", *args, check=False
        )
        assert result["returncode"] != 0
        assert "awaiting its owning Codex thread" in result["stderr"]

    scan_command(state_dir, "set-scan-thread", scan_id, "--thread-id", "fixture-thread")
    other = scan_command(
        state_dir,
        "begin-deep-scan",
        scan_id,
        "--thread-id",
        "other",
        "--model-thread-id",
        "other",
        check=False,
    )
    assert "requires its owning Codex thread" in other["stderr"]
    updated = update_progress(
        state_dir, scan_id, "--model-thread-id", "fixture-thread", "--phase", "threat_model"
    )
    assert updated["scan"]["progress"]["phase"] == "threat_model"
    begun = scan_command(
        state_dir, "begin-deep-scan", scan_id, "--model-thread-id", "fixture-thread", *begin
    )
    assert begun["deepScan"]["scanId"] == scan_id
    rejoined = run_workbench(
        state_dir,
        "begin-deep-scan",
        "--target-path",
        str(target),
        "--model-thread-id",
        "fixture-thread",
        *begin,
    )
    assert rejoined["startDisposition"] == "joined"
    assert rejoined["deepScan"]["scanId"] == scan_id
    read_context = ("--model-thread-id", "fixture-thread", "--context-claim-token", "")
    assert get_scan(state_dir, scan_id, *read_context)["scan"]["scanId"] == scan_id
    previous = get_scan(state_dir, previous_id, *read_context, check=False)
    assert "awaiting its owning Codex thread" in previous["stderr"]

    mark_deep_coordinator_succeeded(state_dir, scan_id, Path(begun["deepScan"]["scanDir"]))
    replacement_args = (
        "begin-deep-scan",
        "--target-path",
        str(target),
        "--thread-id",
        "other",
        "--model-thread-id",
        "other",
        "--user-context",
        "Review the API.",
        "--workflow-version",
        "deep-security-scan/v1",
    )
    pending = run_workbench(state_dir, *replacement_args)
    assert pending["confirmationRequired"] is True
    assert [scan["scanId"] for scan in pending["otherRunningDeepScans"]] == [scan_id]
    replacement = run_workbench(
        state_dir, *replacement_args, "--confirmed-concurrent-scan-id", scan_id
    )
    assert replacement["startDisposition"] == "created"
    assert replacement["deepScan"]["scanId"] != scan_id


@pytest.mark.parametrize(
    ("preferences", "phase", "preflight", "installed_phase"),
    [
        (
            "structured scan guidance context",
            "retain superseded scan lifecycle requests",
            "scan progress projection and activity",
            False,
        ),
        (
            "idempotent scan lifecycle requests",
            "threat model publication receipts",
            "deep coordinator manifest receipts",
            True,
        ),
    ],
)
def test_repair_of_shadowed_progress_preserves_previous_phase_counts(
    preferences, phase, preflight, installed_phase
):
    with historical_database(19) as db:
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        insert_legacy_scan(db, "then")
        db.execute("INSERT INTO scan_progress(scan_id,updated_at) VALUES('legacy-scan','then')")
        if installed_phase:
            apply_historical_migrations(db, [SCHEMA.MIGRATIONS[19]], "then")
            db.execute(
                "UPDATE scan_progress SET phase_items_total=8, phase_items_completed=3, phase_progress_unit='checks'"
            )
            db.execute("DELETE FROM schema_migrations WHERE version=20")
        for version, label in enumerate([preferences, phase, preflight], 19):
            record_migration(db, version, label, "then")
        apply_migrations(db)
        db.execute(
            "INSERT INTO setup_preferences(singleton,skip_setup_ui,updated_at) VALUES(1,1,'then')"
        )
        apply_migrations(db)
        assert db.execute("SELECT skip_setup_ui FROM setup_preferences").fetchone()[0] == 1
        assert [migration_name_row(db, v)[0] for v in (19, 20, 21)] == [
            "persist setup workspace preference",
            "phase-specific scan progress",
            "current scan preflight state",
        ]
        counts = db.execute(
            "SELECT phase_items_total,phase_items_completed,phase_progress_unit,preflight_checks_total,preflight_checks_completed,preflight_issues_json FROM scan_progress"
        ).fetchone()
        phase_counts = (8, 3, "checks") if installed_phase else (0, 0, None)
        assert tuple(counts) == (*phase_counts, 0, 0, "[]")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE scan_progress SET phase_progress_unit='invalid'")


def test_parent_reference_detaches_after_recipe_migration_repair():
    with historical_database(22) as db:
        db.execute("PRAGMA foreign_keys=ON")
        record_migration(db, 22, "dynamic scan execution profiles", "then")
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        insert_legacy_scan(db, "then", status="complete")
        apply_migrations(db)
        assert tuple(db.execute("SELECT recipe_json,parent_scan_id FROM scans").fetchone()) == (
            None,
            None,
        )
        assert migration_name_row(db, 22)[0] == "replayable scan launch recipes"
        insert_legacy_scan(db, "now", id="child", scan_dir="/child", parent_scan_id="legacy-scan")
        db.execute("DELETE FROM scans WHERE id='legacy-scan'")
        assert tuple(db.execute("SELECT id,parent_scan_id FROM scans").fetchone()) == (
            "child",
            None,
        )


@pytest.mark.parametrize(
    ("version", "scope_migration"),
    [
        (34, 50),
        (40, 50),
        (41, 50),
        (42, 50),
        (43, 50),
        (44, 50),
        (48, 50),
        (42, 67),
        (42, 42),
    ],
)
def test_colliding_migrations_keep_original_scope_names_and_application_times(
    version, scope_migration
):
    with historical_database(version) as db:
        name = {
            42: "editable scan names",
            50: "persist authorized source excerpt scopes",
            67: "persist repository identities",
        }[scope_migration]
        sql = SCHEMA.MIGRATIONS[scope_migration - 1][2]
        apply_historical_migrations(db, [(version, name, sql)], "original")
        if version == 42:
            # Some readers installed later migrations while one of these names occupied 42.
            missing = {50, 67} if scope_migration == 42 else {scope_migration}
            later = [entry for entry in SCHEMA.MIGRATIONS[42:] if entry[0] not in missing]
            apply_historical_migrations(db, later, "later-reader")
        previous = dict(db.execute("SELECT name,applied_at FROM schema_migrations"))
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        fields = {}
        if scope_migration == 50:
            fields["source_scopes_json"] = '["src/pinned.py"]'
        if version > 42 or scope_migration == 42:
            fields["name"] = "My scan"
        insert_legacy_scan(
            db, "then", status="complete", completed_at="2026-01-01T00:01:00Z", **fields
        )
        for _ in range(2):
            apply_migrations(db)
            assert (
                previous.items()
                <= dict(db.execute("SELECT name, applied_at FROM schema_migrations")).items()
            )
            assert tuple(
                db.execute(
                    "SELECT version,applied_at FROM schema_migrations WHERE name=?", (name,)
                ).fetchone()
            ) == (scope_migration, "original")
            assert tuple(
                db.execute(
                    "SELECT id,name,source_scopes_json,completion_sequence FROM scans"
                ).fetchone()
            ) == ("legacy-scan", fields.get("name"), fields.get("source_scopes_json"), 1)
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
            db.execute("SELECT 1 FROM finding_repositories")
            db.execute("SELECT 1 FROM scan_severity_assessments")


def test_progress_preview_keeps_counts_while_repairing_shadowed_migrations():
    phase, preflight = SCHEMA.MIGRATIONS[19:21]
    with historical_database(12) as db:
        apply_historical_migrations(db, [(12, *phase[1:]), (13, *preflight[1:])], "preview")
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        insert_legacy_scan(db, "then")
        db.execute(
            "INSERT INTO scan_progress(scan_id,phase_items_completed,phase_items_total,phase_progress_unit,preflight_checks_completed,preflight_checks_total,updated_at) VALUES('legacy-scan',2,5,'checks',4,6,'then')"
        )
        apply_migrations(db)
        assert tuple(
            db.execute(
                "SELECT scope_file_count,phase_items_completed,phase_items_total,phase_progress_unit,preflight_checks_completed,preflight_checks_total FROM scan_progress"
            ).fetchone()
        ) == (None, 2, 5, "checks", 4, 6)
        assert db.execute("SELECT continuation_thread_id FROM scans").fetchone()[0] is None
        assert dict(
            db.execute("SELECT version,name FROM schema_migrations WHERE version IN (12,13,20,21)")
        ) == {
            12: "scan continuation threads",
            13: "scan scope file counts",
            20: phase[1],
            21: preflight[1],
        }


def test_normalizing_preview_migration_numbers_keeps_running_git_scan_completable(tmp_path):
    state, target = tmp_path / "state", tmp_path / "target"
    revision = initialize_git_repository(target)
    workspace = create_saved_workspace(state, target)
    scan_id, directory = start_workspace_scan(state, workspace["id"], tmp_path / "scans")
    database = state / "workbench.sqlite3"
    with sqlite3.connect(database) as db:
        db.execute("DELETE FROM schema_migrations WHERE version = 2")
        for version in (3, 4, 5):
            db.execute(
                "UPDATE schema_migrations SET version = version - 1 WHERE version = ?", (version,)
            )
        record_migration(db, 5, "scan target snapshot digests", "then")
        db.execute("ALTER TABLE workspaces DROP COLUMN capability_preflight_json")

    migrated = get_scan(state, scan_id)["scan"]
    assert migrated["contract"]["target"]["allowedKinds"] == ["git_revision"]
    write_completed_contract(
        directory, scan_id, target, target_kind="git_revision", target_revision=revision
    )
    assert scan_command(state, "complete-scan", scan_id)["scan"]["progress"]["status"] == "complete"
    with sqlite3.connect(database) as db:
        assert [migration_name_row(db, version)[0] for version in (2, 3, 4, 5)] == [
            "persist capability preflight summaries",
            "finding management schema",
            "scan handoff delivery claims",
            "finding remediation action claims",
        ]
        db.execute("SELECT capability_preflight_json FROM workspaces")


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("version", "dynamic", "following"),
    [
        (11, False, None),
        pytest.param(11, True, "dynamic", id="mixed-public"),
        (11, False, 12),
        (11, False, 20),
        (12, False, None),
        (12, True, None),
        (13, True, "model"),
        (22, True, None),
        (25, True, None),
        (None, True, "model"),
    ],
)
def test_workbench_upgrades_legacy_execution_profile_migrations(
    tmp_path, version, dynamic, following
):
    state, target = empty_target_paths(tmp_path)
    timestamp = "2026-07-01T00:00:00Z"
    model_name = "scan execution profiles"
    dynamic_name = "dynamic scan execution profiles"
    warnings = '["existing warning"]' if following and version != 13 else "[]"
    with historical_state(state, version or 25) as db:
        model, effort = add_legacy_profile_columns(db, dynamic=dynamic)
        if version:
            record_migration(
                db, version, dynamic_name if dynamic and version != 11 else model_name, timestamp
            )
        if following == "dynamic":
            record_migration(db, 12, dynamic_name, timestamp)
        elif following in (12, 20):
            apply_historical_migrations(
                db, [(12, *SCHEMA.MIGRATIONS[following - 1][1:])], timestamp
            )
        if following == "model":
            db.execute("ALTER TABLE scans ADD COLUMN model TEXT")
            if version is None:
                record_migration(db, 25, "persist scan model settings", timestamp)
        workspace, scan = "legacy-workspace", "legacy-scan"
        profile = {"target_path": str(target), "execution_model": model, "reasoning_effort": effort}
        insert_historical_row(db, "workspaces", timestamp, id=workspace, **profile)
        insert_legacy_scan(db, timestamp, **profile)
        if following == "model":
            db.execute("UPDATE scans SET model='current-model'")
        if warnings != "[]":
            apply_historical_migrations(
                db, [(26 if version is None else 25, *SCHEMA.MIGRATIONS[25][1:])], timestamp
            )
            db.execute("UPDATE scans SET completion_warnings_json=?", (warnings,))
    if following == "dynamic" or following == "model" or version == 11 and not following:
        assert_new_scan_model_is_independent(state, target, tmp_path / "new")
    else:
        run_workbench(state, "database-info")
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        for v in [11, 12, 20, 22, 25, 26]:
            assert migration_name_row(db, v)[0] == EXPECTED_MIGRATIONS[v - 1][1]
        if version == 13:
            assert migration_name_row(db, 13)[0] == dynamic_name
        assert db.execute(
            "SELECT status,legacy_execution_model,legacy_reasoning_effort,model,reasoning_effort,completion_warnings_json FROM scans WHERE id=?",
            (scan,),
        ).fetchone() == (
            "running",
            model,
            effort,
            "current-model" if following == "model" else model,
            effort,
            warnings,
        )
        assert db.execute(
            "SELECT legacy_execution_model,legacy_reasoning_effort FROM workspaces WHERE id=?",
            (workspace,),
        ).fetchone() == (model, effort)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


@pytest.mark.cross_platform
def test_workbench_rejects_unknown_execution_profile_migration_without_mutating_history():
    with historical_database(11) as db:
        add_legacy_profile_columns(db, dynamic=False)
        record_migration(db, 11, "unknown execution profile migration", "then")
        apply_historical_migrations(
            db, [SCHEMA.MIGRATIONS[11], (25, *SCHEMA.MIGRATIONS[25][1:])], "then"
        )
        db.commit()
        before = list(db.iterdump())
        with pytest.raises(SystemExit, match="unsupported execution-profile migration history"):
            apply_migrations(db)
        assert list(db.iterdump()) == before


@pytest.mark.cross_platform
@pytest.mark.parametrize("preview", [30, 31, 33, 40, 67])
def test_repository_identity_preview_collisions_preserve_only_verified_bindings(tmp_path, preview):
    # v30 predated the released publication migrations. v67 also appeared on v28 databases.
    prefix = 29 if preview in (30, 67) else preview
    with historical_database(prefix) as db:
        name = "persist repository identities"
        sql = SCHEMA.MIGRATIONS[66][2]
        if preview in (30, 31):
            sql = (
                "ALTER TABLE security_targets ADD COLUMN repository_identity TEXT;\n"
                "CREATE INDEX security_targets_by_repository_identity ON security_targets(repository_identity);"
            )
        apply_historical_migrations(db, ((preview, name, sql),), "preview")
        insert_historical_row(
            db,
            "security_targets",
            "then",
            id="original",
            current_path=str(tmp_path / "deleted"),
            display_name="Historical checkout",
            repository_identity="generation",
        )
        apply_migrations(db)
        apply_migrations(db)

        history = db.execute("SELECT version, name FROM schema_migrations ORDER BY version")
        assert [tuple(row) for row in history] == EXPECTED_MIGRATIONS
        assert tuple(
            db.execute("SELECT id, repository_identity FROM security_targets").fetchone()
        ) == (
            "original",
            None if preview in (30, 31) else "generation",
        )
        assert db.execute("SELECT details_json FROM findings").fetchall() == []
        assert db.execute("SELECT 1 FROM finding_issue_receipts").fetchall() == []


@pytest.mark.cross_platform
@pytest.mark.parametrize("column_exists", [False, True])
def test_reopens_partially_applied_repository_identity_migration(tmp_path, column_exists):
    with historical_database(67) as db:
        if column_exists:
            db.execute("ALTER TABLE security_targets ADD COLUMN repository_identity TEXT")
        record_migration(db, 67, "persist repository identities", "preview")
        insert_historical_row(
            db,
            "security_targets",
            "then",
            id="original",
            current_path=str(tmp_path),
            display_name="original",
        )

        apply_migrations(db)
        apply_migrations(db)
        assert (
            db.execute(
                "SELECT id FROM security_targets INDEXED BY security_targets_by_repository_identity "
                "WHERE repository_identity IS NULL"
            ).fetchone()[0]
            == "original"
        )
        insert_historical_row(db, "workspaces", "now", id="legacy-workspace")
        insert_legacy_scan(db, "now", status="complete")
        insert_legacy_scan(db, "now", id="second", scan_dir=str(tmp_path / "second"))
        db.execute("UPDATE scans SET status='complete' WHERE id='second'")
        assert dict(db.execute("SELECT id, completion_sequence FROM scans")) == {
            "legacy-scan": 1,
            "second": 2,
        }


def test_correcting_aliased_workspace_setup_retains_target(tmp_path):
    state = tmp_path / "state"
    repository = tmp_path / "repository"
    repository.mkdir()
    canonical = str(repository)
    original = canonical + os.sep + "." + os.sep
    workspace = str(uuid.uuid4())
    create_workspace(state, workspace, "--target-path", original, "--scope", "missing")
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        before = connection.execute("SELECT id, current_path FROM security_targets").fetchall()
        assert len(before) == 1
        assert before[0][1] == original
    save_workspace(state, workspace, canonical, ".", "standard")
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert (
            connection.execute("SELECT id, current_path FROM security_targets").fetchall() == before
        )
        assert connection.execute(
            "SELECT target_id, target_path, submitted FROM workspaces WHERE id = ?", (workspace,)
        ).fetchone() == (before[0][0], canonical, 1)
    scan_id, _ = start_workspace_scan(state, workspace, tmp_path / "scans")
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert (
            connection.execute("SELECT target_id FROM scans WHERE id = ?", (scan_id,)).fetchone()[0]
            == before[0][0]
        )


@pytest.mark.parametrize("before_version", [67, 68])
def test_migrating_a_target_containing_the_configured_git_binary_keeps_its_history(
    tmp_path, monkeypatch, before_version
):
    git = Path(shutil.which("git")).resolve()
    historical = str(git.parent)
    monkeypatch.setenv("CODEX_SECURITY_GIT", str(git))
    old_identity = "repository_sha256_" + "1" * 64 if before_version == 68 else None
    state = tmp_path / "state"
    with historical_state(state, before_version) as db:
        identity = {} if old_identity is None else {"repository_identity": old_identity}
        insert_historical_row(
            db,
            "security_targets",
            "then",
            id="old",
            current_path=historical,
            display_name="Old",
            **identity,
        )
        insert_historical_row(
            db, "workspaces", "then", id="workspace", target_id="old", target_path=historical
        )
        # Version 67 enriches only unscanned targets. Version 68 converts
        # previously stored identities, including those with scan history.
        if before_version == 68:
            insert_legacy_scan(
                db,
                "then",
                workspace_id="workspace",
                status="complete",
                target_id="old",
                target_revision="unversioned",
                target_path=historical,
            )
        apply_migrations(db)
        row = db.execute(
            "SELECT id,current_path,repository_identity FROM security_targets"
        ).fetchone()
        assert tuple(row) == ("old", historical, old_identity)
        assert tuple(db.execute("SELECT target_id,target_path FROM workspaces").fetchone()) == (
            "old",
            historical,
        )
        if before_version == 68:
            assert tuple(db.execute("SELECT id,target_id,target_path FROM scans").fetchone()) == (
                "legacy-scan",
                "old",
                historical,
            )
        with pytest.raises(SystemExit, match="outside the protected repository"):
            workbench.ensure_security_target(db, historical)

    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    workspace = create_saved_workspace(state, unrelated)
    scan_id, _ = start_workspace_scan(state, workspace["id"], tmp_path / "scans")
    assert get_scan(state, scan_id)["scan"]["targetPath"] == str(unrelated)


def test_registration_keeps_a_competing_targets_existing_id(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    with historical_database(68) as connection:
        connection.executescript("""
            CREATE TRIGGER competing_target BEFORE INSERT ON security_targets
            WHEN NEW.id <> 'existing-target'
            BEGIN
                INSERT INTO security_targets(id, current_path, display_name, created_at, updated_at)
                VALUES ('existing-target', NEW.current_path, NEW.display_name, NEW.created_at, NEW.updated_at);
                SELECT RAISE(IGNORE);
            END;
        """)
        target = workbench.ensure_security_target(connection, str(repository))
        assert target == "existing-target"
        assert [
            tuple(row)
            for row in connection.execute("SELECT id, current_path FROM security_targets")
        ] == [(target, str(repository))]


@pytest.mark.skipif(os.name == "nt", reason="requires a POSIX executable shim")
@pytest.mark.parametrize("configured", [True, False])
def test_identity_migration_excludes_all_history_and_caller_git(tmp_path, monkeypatch, configured):
    caller, ordinary, unavailable, old, destination = (
        tmp_path / name for name in ("caller", "ordinary", "unavailable", "old", "destination")
    )
    roots = [caller, ordinary, unavailable, old, destination]
    for root in roots:
        initialize_git_repository(root)
    alias = old / "component"
    alias.symlink_to(destination, target_is_directory=True)
    (unavailable / "replaced").write_text("ordinary file")
    state = tmp_path / "state"
    with historical_state(state, 67) as db:
        for name, path in [
            ("ordinary", ordinary),
            ("missing", unavailable / "replaced" / "child"),
            ("alias", alias),
        ]:
            insert_historical_row(
                db, "security_targets", "then", id=name, current_path=str(path), display_name=name
            )
    host = shutil.which("git")
    # Each path is a possible unsafe fallback for this invocation.
    markers = [install_git_shim(monkeypatch, root) for root in roots]
    monkeypatch.setenv("HOST_GIT", host)
    if configured:
        monkeypatch.setenv("CODEX_SECURITY_GIT", host)
    monkeypatch.chdir(caller)
    assert run_workbench(state, "list-scans")["scans"] == []
    assert [marker for marker in markers if marker.exists()] == []
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        identities = dict(db.execute("SELECT id,repository_identity FROM security_targets"))
        assert (identities["ordinary"] is not None) is configured
        assert (identities["alias"] is not None) is configured
        assert identities["missing"] is None


@pytest.mark.cross_platform
def test_identity_migration_merges_partially_sequenced_completion_history(workbench_api):
    with historical_database(68) as db:
        insert_historical_row(db, "workspaces", "then", id="legacy-workspace")
        recorded = [("first", 20), ("second", 10), ("third", 30)]
        pending = [("latest", 50), ("before", 5), ("between", 25), ("after", 40)]
        for scan, minute in recorded + pending:
            started = "2026-08-01T00:01:00Z" if scan == "before" else "2026-08-01T00:00:00Z"
            insert_legacy_scan(
                db,
                started,
                id=scan,
                scan_dir=f"/out/{scan}",
                status="complete",
                completed_at=f"2026-08-01T00:{minute:02}:00Z",
            )
        # Repair with and without a pending tail, then reopen the fully sequenced history.
        for missing in ([scan for scan, _ in pending], ["before", "between"], []):
            db.executemany(
                "UPDATE scans SET completion_sequence=NULL WHERE id=?",
                [(scan,) for scan in missing],
            )
            apply_migrations(db)
            rows = db.execute("SELECT * FROM scans ORDER BY completion_sequence").fetchall()
            assert [r["id"] for r in rows] == [
                "before",
                "first",
                "second",
                "between",
                "third",
                "after",
                "latest",
            ]
            assert (
                max(rows, key=workbench_api["scan_history"]._scan_completion_order)["id"]
                == "latest"
            )


@pytest.mark.parametrize(
    "migration",
    [
        pytest.param("pre-release", marks=pytest.mark.cross_platform),
        pytest.param(
            "linux-v3",
            marks=pytest.mark.skipif(sys.platform != "linux", reason="Linux generation conversion"),
        ),
    ],
)
@pytest.mark.parametrize("unavailable", ["file-parent", "permission-error", "bounded-missing"])
@pytest.mark.parametrize("configured", [False, True])
def test_identity_migrations_respect_git_availability_for_unavailable_history(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    migration: str,
    unavailable: str,
    configured: bool,
) -> None:
    repository = tmp_path / "healthy"
    initialize_git_repository(repository)
    with historical_database(67 if migration == "pre-release" else 68) as connection:
        import workbench_target as target
        import workbench_target_state as state
        from filesystem_identity import serialize_filesystem_identity

        identity = state._repository_identity_details(repository)
        assert identity is not None
        stored_identity = identity.value if migration == "pre-release" else identity.previous_value
        assert stored_identity is not None
        if migration == "linux-v3":
            assert stored_identity != identity.value
        timestamp = workbench.now()
        if migration == "pre-release":
            connection.execute("ALTER TABLE security_targets ADD COLUMN repository_identity TEXT")
            connection.execute(
                "INSERT INTO schema_migrations VALUES (67, 'persist repository identities', ?)",
                (timestamp,),
            )
        missing = tmp_path / "unavailable" / "old-checkout"
        if unavailable == "file-parent":
            missing.parent.write_text("no longer a directory\n")
        elif unavailable == "bounded-missing":
            initialize_git_repository(missing.parent)
        else:
            original = target._protected_repository_root

            def inaccessible(path: Path) -> Path:
                if path == missing:
                    raise PermissionError("historical checkout is inaccessible")
                return original(path)

            monkeypatch.setattr(target, "_protected_repository_root", inaccessible)
        for key, path, generation in [
            ("healthy", repository, stored_identity),
            ("unavailable", missing, None),
        ]:
            insert_historical_row(
                connection,
                "security_targets",
                timestamp,
                id=key,
                current_path=str(path),
                display_name=key,
                repository_identity=generation,
            )
        insert_historical_row(
            connection,
            "workspaces",
            timestamp,
            id="legacy-workspace",
            target_id="healthy",
            target_path=str(repository),
        )
        metadata = repository.stat()
        insert_legacy_scan(
            connection,
            timestamp,
            target_id="healthy",
            target_path=str(repository),
            status="complete",
            completed_at=timestamp,
            target_device=serialize_filesystem_identity(metadata.st_dev),
            target_inode=serialize_filesystem_identity(metadata.st_ino),
        )
        if migration == "linux-v3":
            connection.execute("UPDATE scans SET repository_generation = ?", (stored_identity,))
        monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
        if configured:
            host_git = shutil.which("git")
            assert host_git is not None
            monkeypatch.setenv("CODEX_SECURITY_GIT", host_git)
        # The healthy legacy target has a saved Git identity but no recorded checkout root.
        expected_identity = (
            identity.value
            if configured
            else None
            if migration == "pre-release"
            else stored_identity
        )
        for _ in range(2):
            apply_migrations(connection)
            assert (
                connection.execute(
                    "SELECT repository_identity FROM security_targets WHERE id = 'healthy'"
                ).fetchone()[0]
                == expected_identity
            )
            if migration == "linux-v3":
                assert (
                    connection.execute("SELECT repository_generation FROM scans").fetchone()[0]
                    == expected_identity
                )


@pytest.mark.cross_platform
def test_current_database_does_not_inspect_historical_git_paths(monkeypatch):
    import workbench_target as target

    with historical_database(68) as db:
        insert_historical_row(
            db,
            "security_targets",
            "then",
            id="bound",
            current_path="/history",
            display_name="Saved",
        )
        insert_historical_row(
            db, "workspaces", "then", id="workspace", target_id="bound", target_path="/history"
        )
        monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
        monkeypatch.setattr(
            target,
            "_protected_repository_root",
            lambda _: pytest.fail("inspected historical checkout"),
        )
        apply_migrations(db)
        db.execute("PRAGMA query_only=ON")
        apply_migrations(db)
        assert db.execute("SELECT target_id FROM workspaces").fetchone()[0] == "bound"
