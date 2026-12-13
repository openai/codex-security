"""Exercise scan directory reuse and protect the active database during archive and restoration."""

from __future__ import annotations

import os
import sqlite3
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest
from workbench_test_support import (
    archive_registration_args,
    call_workbench,
    fail_scan,
    get_scan,
    register_scan,
    reject,
)


@pytest.fixture
def directories(tmp_path):
    target = tmp_path / "repository"
    target.mkdir()
    output = tmp_path / "scan"
    output.mkdir(mode=0o700)
    return tmp_path / "state", target, output


@pytest.fixture
def restore(directories):
    state, _, output = directories

    def invoke(archive, owner=None):
        expected = ["--previous-scan-id", owner] if owner else ["--previous-scan-absent"]
        result = call_workbench(
            state,
            "restore-cli-scan-archive",
            "--scan-dir",
            str(output),
            "--archived-scan-dir",
            str(archive),
            *expected,
            environment={"CODEX_HOME": str(state.parent / "home")},
        )
        assert result["scanDir"] == str(output)
        assert result["archivedScanDir"] == str(archive)
        return result["disposition"]

    return invoke


@pytest.mark.cross_platform
def test_registration_adopts_an_archive_moved_by_an_older_client(directories, restore):
    state, target, output = directories
    output.chmod(0o775)
    owner = register_scan(state, target, output)["scanId"]
    fail_scan(state, owner, "interrupted")
    report = output / "report.md"
    report.write_bytes(b"previous")
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.execute(
            "INSERT INTO scan_artifacts VALUES (?, 'markdownReport', ?, 'before')",
            (owner, str(report)),
        )

    archived = output.rename(output.with_name("scan.previous-client"))
    output.mkdir(mode=0o700)
    output.chmod(0o755)
    reject(
        "archived scan directory is required",
        register_scan,
        state,
        target,
        output,
        "--archive-existing",
    )
    report.write_bytes(b"unclaimed replacement")
    for options in [(), ("--archive-existing", "--archived-scan-dir", str(archived))]:
        reject(
            "must be empty before the scan starts",
            register_scan,
            state,
            target,
            output,
            *options,
            recipe={},
        )
        assert report.read_bytes() == b"unclaimed replacement"
    report.unlink()

    current = register_scan(
        state, target, output, "--archive-existing", "--archived-scan-dir", str(archived)
    )
    assert current["archivedScanDir"] == str(archived)
    assert current["scanId"] != owner
    report.write_bytes(b"replacement")
    assert restore(archived, owner) == "already-recorded"
    assert report.read_bytes() == b"replacement"
    assert (archived / "report.md").read_bytes() == b"previous"
    if os.name != "nt":
        assert stat.S_IMODE(archived.stat().st_mode) == 0o775
        assert stat.S_IMODE(output.stat().st_mode) == 0o755
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert dict(connection.execute("SELECT id, scan_dir FROM scans")) == {
            owner: str(archived),
            current["scanId"]: str(output),
        }
        assert connection.execute(
            "SELECT path FROM scan_artifacts WHERE scan_id = ?", (owner,)
        ).fetchone() == (str(archived / "report.md"),)


@pytest.mark.cross_platform
@pytest.mark.parametrize("registered", [False, True])
def test_archive_restore_requires_the_previous_owner_and_allows_retry(
    directories, restore, monkeypatch, registered
):
    state, target, output = directories
    owner = register_scan(state, target, output)["scanId"] if registered else None
    (output / "report.md").write_bytes(b"previous")
    archived = output.rename(output.with_name("scan.previous-client"))
    output.mkdir(mode=0o700)
    assert restore(archived, "other-owner") == "ownership-changed"
    if registered:
        assert restore(archived) == "ownership-changed"

        def busy(path, destination):
            assert (path, destination) == (archived, output)
            with sqlite3.connect(state / "workbench.sqlite3", timeout=0) as competitor:
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    competitor.execute("BEGIN IMMEDIATE")
            raise PermissionError("archive busy")

        with monkeypatch.context() as patch:
            patch.setattr(Path, "rename", busy)
            with pytest.raises(PermissionError, match="archive busy"):
                restore(archived, owner)
        assert not output.exists()
        assert (archived / "report.md").read_bytes() == b"previous"

    assert restore(archived, owner) == "restored"
    assert (output / "report.md").read_bytes() == b"previous"
    assert not archived.exists()
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert connection.execute("SELECT id, scan_dir FROM scans").fetchall() == (
            [(owner, str(output))] if owner else []
        )


@pytest.mark.cross_platform
def test_archive_restore_requires_a_previous_sibling_and_an_empty_destination(directories, restore):
    _, _, output = directories
    (output / "report.md").write_bytes(b"previous")
    wrong = output.rename(output.with_name("unrelated"))
    output.mkdir(mode=0o700)
    with pytest.raises(SystemExit, match="previous sibling"):
        restore(wrong)
    archived = output.with_name("scan.previous-client")
    archived.touch()
    with pytest.raises(SystemExit, match="canonical"):
        restore(archived)
    archived.unlink()
    wrong.rename(archived)
    (output / "report.md").write_bytes(b"current")
    with pytest.raises(OSError):
        restore(archived)
    assert (output / "report.md").read_bytes() == b"current"
    assert (archived / "report.md").read_bytes() == b"previous"


@pytest.mark.cross_platform
def test_archive_and_restore_preserve_nested_scans_and_completion_locks(directories, restore):
    state, target, output = directories
    archived = output.with_name("scan.previous-client")
    child = archived / "child"
    child.mkdir(mode=0o700, parents=True)
    owner = register_scan(state, target, child)["scanId"]
    (child / "marker").write_text("saved")
    message = "another registered scan"
    reject(message, register_scan, state, target, archived, "--archive-existing")
    reject(
        message,
        register_scan,
        state,
        target,
        output,
        "--archive-existing",
        "--archived-scan-dir",
        str(archived),
    )
    with pytest.raises(SystemExit, match=message):
        restore(archived)

    locks = state / "completion-locks"
    locks.mkdir(mode=0o700, exist_ok=True)
    (locks / "marker").write_text("saved")
    reject("workbench state", register_scan, state, target, locks, "--archive-existing")
    assert (locks / "marker").read_text() == "saved"
    assert list(output.iterdir()) == []
    assert (child / "marker").read_text() == "saved"
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert db.execute("SELECT id, scan_dir FROM scans").fetchall() == [(owner, str(child))]

    (output / "other").write_text("unrelated")
    assert register_scan(state, target, output, "--archive-existing")["archivedScanDir"]


def test_empty_failed_scan_can_be_archived_and_reused(directories):
    state, target, output = directories
    output.chmod(0o775)
    owner = register_scan(state, target, output)["scanId"]
    fail_scan(state, owner, "failed before writing artifacts")
    current = register_scan(state, target, output, "--archive-existing")
    archived = Path(current["archivedScanDir"])
    assert archived.parent == output.parent and archived.name.startswith("scan.previous-")
    assert list(archived.iterdir()) == []
    assert get_scan(state, owner)["scan"]["scanDir"] == str(archived)
    if os.name != "nt":
        assert stat.S_IMODE(archived.stat().st_mode) == 0o775
        assert stat.S_IMODE(output.stat().st_mode) == 0o700


@pytest.mark.skipif(os.name != "posix", reason="uses the filesystem's POSIX component limit")
def test_archive_keeps_output_with_a_full_length_filename(directories):
    state, target, output = directories
    limit = os.pathconf(output, "PC_NAME_MAX")
    if limit < 0:
        pytest.skip("This filesystem does not report a component limit")
    stem = "a" * (limit - 1)
    output = output.rename(output.with_name(stem + "b"))
    owner = register_scan(state, target, output)["scanId"]
    fail_scan(state, owner, "Interrupted")
    (output / "report.md").write_text("original report")
    current = register_scan(state, target, output, "--archive-existing")
    archive = Path(current["archivedScanDir"])
    assert archive.parent == output.parent
    assert (archive / "report.md").read_text() == "original report"
    assert not (output / "report.md").exists()
    assert get_scan(state, owner)["scan"]["scanDir"] == str(archive)
    other = output.with_name(stem + "c")
    other.mkdir(mode=0o700)
    reject(
        "previous sibling",
        register_scan,
        state,
        target,
        other,
        "--archive-existing",
        "--archived-scan-dir",
        str(archive),
    )
    assert (archive / "report.md").read_text() == "original report"


@pytest.mark.parametrize(
    "state_path,links",
    [
        ("scan", {}),
        ("alias/scan/linked/child", {"alias": ".", "scan/linked": "external"}),
        ("alias/../linked", {"alias": "scan/child", "scan/linked": "external"}),
        ("state", {"state/workbench.sqlite3": "scan/data/workbench.sqlite3"}),
    ],
)
def test_archive_cannot_move_the_active_workbench_database(
    tmp_path, directories, state_path, links
):
    _, target, output = directories
    state = tmp_path / state_path
    for path, destination in links.items():
        link = tmp_path / path
        source = tmp_path / destination
        link.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if source.name == "workbench.sqlite3":
            source.parent.mkdir(mode=0o700)
            source.touch()
        else:
            source.mkdir(mode=0o700, exist_ok=True)
        link.symlink_to(source, target_is_directory=source.is_dir())

    previous = tmp_path / "previous"
    previous.mkdir(mode=0o700)
    owner = register_scan(state, target, previous)["scanId"]
    (previous / "report.md").write_text("saved report")
    (output / "before").write_text("keep output")
    reject(
        "workbench state or active database",
        register_scan,
        state,
        target,
        output,
        "--archive-existing",
    )
    assert (output / "before").read_text() == "keep output"
    assert (previous / "report.md").read_text() == "saved report"
    assert not list(tmp_path.glob("scan.previous-*"))
    assert get_scan(state, owner)["scan"]["scanDir"] == str(previous)
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert db.execute("SELECT id FROM scans").fetchall() == [(owner,)]


@pytest.mark.cross_platform
def test_registration_rechecks_empty_output_after_competing_archive_rolls_back(
    directories, workbench_api, workbench_schema
):
    state, target, output = directories
    checkpoint = output / "checkpoint.txt"
    checkpoint.write_bytes(b"preserved")
    register = workbench_api["register_cli_scan"]
    moved, waiting = Event(), Event()

    def compete():
        assert moved.wait(10)
        with sqlite3.connect(state) as second:
            second.row_factory = sqlite3.Row
            second.set_trace_callback(
                lambda sql: waiting.set() if sql == "BEGIN IMMEDIATE" else None
            )
            args = archive_registration_args(target, output)
            args.archive_existing = False
            with pytest.raises(SystemExit, match="must be empty"):
                register(second, args)

    def pause_after_archive():
        moved.set()
        assert waiting.wait(10)

    with sqlite3.connect(state) as first, ThreadPoolExecutor(max_workers=1) as pool:
        workbench_schema.backup(first)
        first.row_factory = sqlite3.Row
        first.create_function("pause_after_archive", 0, pause_after_archive)
        first.execute(
            "CREATE TEMP TRIGGER reject BEFORE INSERT ON scans BEGIN SELECT pause_after_archive(); SELECT RAISE(ABORT, 'archive rejected'); END"
        )
        competing = pool.submit(compete)
        with pytest.raises(sqlite3.IntegrityError, match="archive rejected"):
            register(first, archive_registration_args(target, output))
        competing.result(timeout=10)
        assert first.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
    assert checkpoint.read_bytes() == b"preserved"
    assert not list(output.parent.glob("scan.previous-*"))


@pytest.mark.cross_platform
def test_registration_rejects_output_redirected_while_waiting_for_writer(
    directories, workbench_api, workbench_db
):
    _, target, output = directories
    destination = output.with_name("redirected")

    def redirect(statement):
        if statement == "BEGIN IMMEDIATE":
            output.rename(destination)
            if os.name == "nt":
                import _winapi

                _winapi.CreateJunction(str(destination), str(output))
            else:
                output.symlink_to(destination, target_is_directory=True)

    args = archive_registration_args(target, output)
    args.archive_existing = False
    workbench_db.set_trace_callback(redirect)
    with pytest.raises(SystemExit, match="canonical"):
        workbench_api["register_cli_scan"](workbench_db, args)
    assert output.resolve() == destination
    assert workbench_db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
    assert not workbench_db.in_transaction
