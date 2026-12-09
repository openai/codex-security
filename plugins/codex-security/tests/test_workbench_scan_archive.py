"""Exercise scan directory reuse and protect the active database during archive and restoration."""

from __future__ import annotations

import argparse
import ntpath
import os
import sqlite3
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PureWindowsPath
from threading import Event
from types import SimpleNamespace

import pytest
from workbench_test_support import (
    SCRIPT,
    archive_registration_args,
    call_workbench,
    fail_scan,
    get_scan,
    load_script,
    register_scan,
    reject,
    run_workbench,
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


@pytest.fixture
def windows_directory(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    from workbench import storage

    class Directory(PureWindowsPath):
        def local(self):
            parts = self.parts[1:]
            if not str(self).startswith("\\\\?\\"):
                parts = [part.rstrip(" .") for part in parts]
            parts = ["output" if part == "OUTPUT" else part for part in parts]
            # Encode each component so the case-sensitive sibling fixture works on every host.
            return tmp_path.joinpath(*(part.encode().hex() for part in parts))

        def expanduser(self):
            return self

        def absolute(self):
            return self

        def resolve(self, strict=False):
            if strict:
                self.local().stat()
            return self

        def is_file(self):
            return self.local().is_file()

        def is_dir(self):
            return self.local().is_dir()

        def exists(self):
            return self.local().exists()

        def iterdir(self):
            return self.local().iterdir()

        def samefile(self, other):
            if self.name == "long-state":
                raise OSError(206, "ordinary Windows filename too long")
            return self.local().samefile(other.local())

    monkeypatch.setattr(storage, "Path", Directory)
    monkeypatch.setattr(storage, "os", SimpleNamespace(name="nt"))
    return Directory


@pytest.mark.cross_platform
def test_relative_worker_paths_have_no_namespace_alias(windows_directory):
    from workbench import storage

    for value in ("result.json", "C:result.json"):
        path = windows_directory(value)
        assert storage.scan_directory_spellings(path) == (path,)


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    "root, alias",
    [(r"C:\scans", r"\\?\C:\scans"), (r"\\host\share\scans", r"\\?\UNC\host\share\scans")],
)
def test_archive_owner_distinguishes_aliases_and_literal_directories(
    windows_directory, monkeypatch, root, alias
):
    import workbench_scan_start as start
    from workbench import storage

    Directory = windows_directory
    monkeypatch.setattr(start, "Path", Directory)
    monkeypatch.setattr(start, "os", SimpleNamespace(name="nt", path=ntpath))
    ordinary, extended = Directory(root) / "output", Directory(alias) / "output"
    ordinary.local().mkdir(parents=True)
    extended.with_name("output.").local().mkdir()
    ordinary.with_name("Output").local().mkdir()
    assert start.scan_directory_spellings(extended.with_name("output.")) == (
        extended.with_name("output."),
    )
    assert start.scan_directory_spellings(ordinary.with_name("missing")) == (
        ordinary.with_name("missing"),
        extended.with_name("missing"),
    )
    assert start.scan_directory_spellings(extended.with_name("long-state")) == (
        extended.with_name("long-state"),
        ordinary.with_name("long-state"),
    )
    with sqlite3.connect(":memory:") as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE scans(id, status, scan_dir UNIQUE)")
        same_tree = extended.with_name("OUTPUT") / "checkout"
        sibling_tree = extended.with_name("Output") / "checkout"
        same_tree.local().mkdir()
        sibling_tree.local().mkdir()
        assert not same_tree.local().samefile(sibling_tree.local())
        for selected, overlaps in ((same_tree, True), (sibling_tree, False)):
            assert start.scan_output_overlaps_target(ordinary, selected) is overlaps
            assert start.scan_output_overlaps_target(selected, ordinary) is overlaps

        with monkeypatch.context() as inaccessible:

            def deny(*paths):
                raise PermissionError("case-variant directory is inaccessible")

            inaccessible.setattr(Directory, "samefile", deny)
            assert start.scan_output_overlaps_target(ordinary, same_tree)

        args = argparse.Namespace(archive_existing=True, archived_scan_dir=None)

        def stop_before_move():
            raise InterruptedError("Reached archive move")

        for state_root, error, message in (
            (same_tree, SystemExit, "workbench state or active database"),
            (sibling_tree, InterruptedError, "Reached archive move"),
        ):
            monkeypatch.setattr(start, "state_dir", lambda *, canonical, root=state_root: root)
            with (
                pytest.raises(error, match=message),
                start.archive_scan(
                    connection,
                    args,
                    ordinary,
                    "now",
                    lambda path: path,
                    before_archive=stop_before_move,
                ),
            ):
                pytest.fail("The fixture stops before moving the archive.")
        for sibling in (ordinary, ordinary.with_name("OUTPUT")):
            archive = extended.with_name("Output") / "run.previous-test"
            active = sibling / "run"
            args = argparse.Namespace(
                archive_existing=True,
                archived_scan_dir=str(archive),
                scan_dir=str(active),
                previous_scan_id=None,
            )
            with (
                pytest.raises(SystemExit, match="previous sibling"),
                start.archive_scan(connection, args, active, "now", lambda path: path),
            ):
                pytest.fail("Archive registration must verify its physical parent.")
            with pytest.raises(SystemExit, match="previous sibling"):
                start.restore_cli_scan_archive(connection, args, lambda path: path)
        ordinary.joinpath("run").local().mkdir()
        assert (
            storage.archive_source_directory(
                ordinary / "run.previous-test", ordinary.with_name("OUTPUT") / "run" / "child"
            )
            is not None
        )
        assert (
            storage.archive_source_directory(
                ordinary / "run.previous-test", ordinary.with_name("Output") / "run" / "child"
            )
            is None
        )
        archive = extended.with_name("OUTPUT.previous-test")
        worker = ordinary / "worker.json"
        assert storage.archived_deep_path(archive, str(worker)) == str(
            ordinary.with_name(archive.name) / worker.name
        )
        separate_worker = ordinary.with_name("Output") / worker.name
        assert storage.archived_deep_path(archive, str(separate_worker)) == str(separate_worker)
        connection.execute("INSERT INTO scans VALUES ('old', 'running', ?)", (str(extended),))
        for path in (
            ordinary,
            extended,
            ordinary.with_name("OUTPUT"),
            extended.with_name("OUTPUT"),
        ):
            assert (
                start._archive_owner(connection, start.scan_directory_spellings(path))["id"]
                == "old"
            )
        with (
            pytest.raises(SystemExit, match="running scan"),
            start.archive_scan(
                connection,
                argparse.Namespace(archived_scan_dir=None, archive_existing=True),
                ordinary.with_name("OUTPUT"),
                "now",
                lambda path: path,
            ),
        ):
            pytest.fail("Registration must reject the running scan before moving its directory.")
        assert (
            start._archive_owner(
                connection, start.scan_directory_spellings(ordinary.with_name("Output"))
            )
            is None
        )
        connection.execute(
            "INSERT INTO scans VALUES ('new', 'running', ?)", (str(ordinary.with_name("OUTPUT")),)
        )
        with pytest.raises(SystemExit, match="claimed by multiple scans"):
            start._archive_owner(connection, start.scan_directory_spellings(ordinary))


def archive_with_report(state, repo, output, scan_id, report):
    database = state / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute(
            "INSERT INTO scan_artifacts VALUES (?, 'markdownReport', ?, 'before')",
            (scan_id, str(report)),
        )
    current = register_scan(state, repo, output, "--archive-existing")
    with sqlite3.connect(database) as connection:
        root, path = connection.execute(
            "SELECT scan_dir, path FROM scans JOIN scan_artifacts ON scan_id = scans.id "
            "WHERE scans.id = ?",
            (scan_id,),
        ).fetchone()
    return Path(current["archivedScanDir"]), root, path


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Win32 archive aliases")
@pytest.mark.parametrize("old_extended", [False, True])
def test_archive_follows_the_owner_across_windows_spellings(
    tmp_path, request, monkeypatch, old_extended, workbench_api
):
    _extended_path = load_script("windows_scan_local_files")._extended_path

    state, repo, output = (tmp_path / name for name in ("state", "repo", "output"))
    repo.mkdir()
    output.mkdir()
    extended = Path(_extended_path(output))
    old, new = (extended, output) if old_extended else (output, extended)
    new = new.with_name(new.name.upper())
    scan_id = str(register_scan(state, repo, old)["scanId"])
    rejected = register_scan(state, repo, new, "--archive-existing", check=False)
    assert "Cannot archive the output of a running scan" in rejected["stderr"]
    fail_scan(state, scan_id, "Archive this scan")

    report = extended / "report.md."

    def cleanup():
        for folder in (output, *tmp_path.glob("output.previous-*")):
            (Path(_extended_path(folder)) / report.name).unlink(missing_ok=True)

    request.addfinalizer(cleanup)
    ordinary_report = output / "report.md"
    ordinary_report.write_text("ordinary sibling")
    report.write_text("original report")
    deep = workbench_api["deep_scan"]
    monkeypatch.setattr(
        deep,
        "_dependencies",
        SimpleNamespace(
            require_canonical_scan_directory=workbench_api["require_canonical_scan_directory"]
        ),
    )
    scan = {"scan_dir": str(old)}
    recorded_report = deep.deep_scan_path(scan, str(report), "Worker result", kind="file")
    assert Path(recorded_report).samefile(report)
    assert Path(
        deep.deep_scan_path(scan, str(ordinary_report), "Worker result", kind="file")
    ).samefile(ordinary_report)
    assert not Path(recorded_report).samefile(ordinary_report)
    archived, recorded, saved = archive_with_report(state, repo, new, scan_id, recorded_report)
    assert Path(recorded).samefile(archived)
    assert Path(saved).parent.samefile(recorded)
    assert Path(saved).read_text() == "original report"
    assert (
        run_workbench(
            state,
            "restore-cli-scan-archive",
            "--scan-dir",
            str(new),
            "--archived-scan-dir",
            str(archived),
            "--previous-scan-id",
            scan_id,
        )["disposition"]
        == "already-recorded"
    )


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires long Win32 archive paths")
@pytest.mark.parametrize(
    "root_size, archive_extended",
    [(232, True), (242, True), (232, False), (242, False)],
    ids=["report", "root", "ordinary-report", "ordinary-root"],
)
def test_archive_keeps_extended_access_after_suffix_exceeds_max_path(
    tmp_path, root_size, archive_extended
):
    extended = load_script("windows_scan_local_files")._extended_path
    state, repo = tmp_path / "state", tmp_path / "repo"
    repo.mkdir()
    units = len(str(tmp_path).encode("utf-16-le")) // 2
    output = tmp_path / ("s" * max(1, root_size - units - 1))
    output.mkdir()
    scan_id = register_scan(state, repo, output)["scanId"]
    fail_scan(state, scan_id, "Stopped")
    report = output / "report.md"
    report.write_text("Previous report")
    archived, root, artifact = archive_with_report(
        state, repo, Path(extended(output)) if archive_extended else output, scan_id, report
    )
    if archive_extended or root_size == 242:
        assert root == extended(archived)
    else:
        assert root == str(archived) and not root.startswith("\\\\?\\")
    assert artifact == str(Path(extended(archived)) / report.name)
    assert Path(artifact).read_text() == "Previous report"
    saved = run_workbench(state, "get-scan", "--scan-id", str(scan_id))["scan"]
    assert saved["reportAvailable"] is True
    assert Path(saved["artifacts"]["markdownReport"]).samefile(artifact)


@pytest.mark.cross_platform
def test_archive_reservation_handles_legacy_windows_directory_limit(windows_directory, monkeypatch):
    import windows_scan_local_files
    import workbench_scan_start as start

    Directory = windows_directory
    parent = Directory("C:/scans") / ("a" * 80) / ("b" * 80)
    output = parent / ("s" * (242 - len(str(parent)) - 1))
    output.local().mkdir(parents=True)
    (output / "report.md").local().write_text("Previous report")

    def reserve(prefix, dir):
        candidate = dir / f"{prefix}abcdefgh"
        if len(str(candidate)) >= 260 and not str(candidate).startswith("\\\\?\\"):
            raise OSError(206, "Windows filename too long")
        candidate.local().mkdir()
        return str(candidate)

    monkeypatch.setattr(start, "Path", Directory)
    monkeypatch.setattr(start, "os", SimpleNamespace(name="nt", path=ntpath))
    monkeypatch.setattr(start, "state_dir", lambda *, canonical: Directory("C:/state"))
    monkeypatch.setattr(start, "tempfile", SimpleNamespace(mkdtemp=reserve))
    monkeypatch.setattr(Directory, "rmdir", lambda path: path.local().rmdir(), raising=False)
    monkeypatch.setattr(
        Directory, "rename", lambda path, dest: path.local().rename(dest.local()), raising=False
    )
    monkeypatch.setattr(
        windows_scan_local_files,
        "create_windows_output_directory",
        lambda path: path.local().mkdir(),
    )
    with sqlite3.connect(":memory:") as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE scans(id, status, scan_dir UNIQUE)")
        args = argparse.Namespace(archive_existing=True, archived_scan_dir=None)
        with start.archive_scan(connection, args, output, "now", lambda path: path) as archive:
            assert str(archive).startswith("\\\\?\\")
            assert (archive / "report.md").local().read_text() == "Previous report"
            assert not list(output.iterdir())


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Win32 archive aliases")
def test_archive_does_not_move_state_or_checkout_via_an_extended_output(tmp_path):
    _extended_path = load_script("windows_scan_local_files")._extended_path

    state, repo = tmp_path / "state", tmp_path / "repo"
    repo.mkdir()
    output = repo / "output"
    output.mkdir()
    (output / "previous.txt").write_text("keep the checkout")
    response = register_scan(
        state, repo, Path(_extended_path(output)), "--archive-existing", check=False
    )
    assert "outside and not contain the selected target" in response["stderr"]
    response = register_scan(
        state, repo, Path(_extended_path(state)), "--archive-existing", check=False
    )
    assert "workbench state or active database" in response["stderr"]
    assert (output / "previous.txt").read_text() == "keep the checkout"
    assert not list(tmp_path.glob("state.previous-*"))


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    "root, prefix",
    [(r"C:\scans", r"\\?\C:\scans"), (r"\\host\share\scans", r"\\?\UNC\host\share\scans")],
)
def test_mixed_worker_paths_preserve_file_identity_through_archive(
    windows_directory, monkeypatch, root, prefix, workbench_api
):
    import deep_scan_workbench as deep
    from workbench import storage

    Directory = windows_directory
    monkeypatch.setattr(deep, "Path", Directory)
    monkeypatch.setattr(
        deep,
        "_dependencies",
        SimpleNamespace(require_canonical_scan_directory=lambda root: root.resolve(strict=True)),
    )
    available = workbench_api["available_artifact_path"]
    monkeypatch.setitem(
        available.__globals__,
        "require_canonical_scan_directory",
        deep.dependencies().require_canonical_scan_directory,
    )
    ordinary, extended = Directory(root) / "run", Directory(prefix) / "run"
    ordinary.local().mkdir(parents=True)
    literal = extended / "result.json."
    normal = ordinary / "result.json"
    normal.local().write_text("ordinary")
    literal.local().write_text("verbatim")
    with monkeypatch.context() as inaccessible:

        def deny(*paths):
            raise PermissionError("Cannot read the directory identity.")

        inaccessible.setattr(Directory, "samefile", deny)
        assert available(ordinary, extended / normal.name) is None
    for path in (
        extended.with_name("run."),
        extended.with_name("RUN"),
        Directory(prefix) / "outside",
    ):
        path.local().mkdir()
        candidate = path / "result.json."
        candidate.local().touch()
        assert available(ordinary, candidate) is None
        with pytest.raises(SystemExit, match="inside the scan directory"):
            deep.deep_scan_path(
                {"scan_dir": str(ordinary)}, str(candidate), "Worker result", kind="file"
            )

    archive = ordinary.with_name("run.previous-test")
    long_name = "s" * (260 - len(str(ordinary.parent)) - 1)
    extended_archive = extended.with_name(long_name)
    assert storage.relocate_scan_artifact(ordinary, extended_archive, str(normal)) == str(
        extended_archive / normal.name
    )
    assert storage.relocate_scan_artifact(
        ordinary, extended_archive, str(ordinary / literal.name)
    ) == str(ordinary.with_name(long_name) / literal.name)
    for recorded_root, supplied in ((ordinary, literal), (extended, normal)):
        scan = {"scan_dir": str(recorded_root)}
        saved = deep.deep_scan_path(scan, str(supplied), "Worker result", kind="file")
        assert Directory(saved).samefile(supplied)
        missing = supplied.with_name("pending." if supplied == literal else "pending")
        assert (
            Directory(deep.deep_scan_output_path(scan, str(missing), "Output")).local()
            == missing.local()
        )
        for archived in (archive, extended.with_name(archive.name)):
            moved = storage.relocate_scan_artifact(recorded_root, archived, saved)
            assert moved == storage.archived_deep_path(archived, saved)
            ordinary.local().rename(archived.local())
            try:
                assert storage.require_worker_path(Directory(moved), archived) == Directory(
                    supplied.name
                )
                assert Directory(moved).local().read_text() == (
                    "verbatim" if supplied == literal else "ordinary"
                )
            finally:
                archived.local().rename(ordinary.local())
    assert storage.worker_contract_relative_path(extended / "result.json", ordinary) == Directory(
        "result.json"
    )
    swapped_anchor = extended.anchor.swapcase()
    # Python 3.10 requires the canonical UNC marker to recognize the extended share.
    anchors = {swapped_anchor.replace("\\unc\\", "\\UNC\\", 1)}
    if Directory(swapped_anchor).is_absolute():
        anchors.add(swapped_anchor)
    for anchor in anchors:
        same_namespace = Directory(anchor).joinpath(*extended.parts[1:])
        assert storage.worker_contract_relative_path(literal, same_namespace) == Directory(
            literal.name
        )
    with pytest.raises(ValueError, match="Verbatim-only"):
        storage.worker_contract_relative_path(literal, ordinary)

    for root, alternate in ((ordinary, extended), (extended, ordinary)):
        scan = {"scan_dir": str(root)}
        mixed_result = alternate / normal.name
        saved = deep._worker_artifact_path(scan, str(mixed_result), "Worker result", kind="file")
        assert storage.worker_contract_relative_path(Directory(saved), root) == Directory(
            normal.name
        )
        with pytest.raises(SystemExit, match="Verbatim-only"):
            deep._worker_artifact_path(
                scan, str(alternate / literal.name), "Worker result", kind="file"
            )
        standard = alternate / "scan-manifest.json"
        assert deep._coordinator_manifest_path(scan, str(standard), "Manifest", staged=True) == str(
            root / standard.name
        )
        standard.local().touch()
        try:
            assert deep._coordinator_manifest_path(
                scan, str(standard), "Manifest", staged=False
            ) == str(root / standard.name)
            assert deep._coordinator_manifest_path(
                scan, str(literal), "Manifest", staged=False
            ) == str(literal)
        finally:
            standard.local().unlink()


@pytest.mark.cross_platform
def test_staged_promotion_rejects_a_namespace_alias_before_moving_the_output(
    windows_directory, monkeypatch
):
    deep = load_script("deep_scan_workbench")

    Filename = windows_directory
    renames = []

    def replace(source, destination):
        renames.append((source, destination))
        os.replace(source.local(), destination.local())

    monkeypatch.setattr(deep, "Path", Filename)
    monkeypatch.setattr(deep, "os", SimpleNamespace(replace=replace))
    ordinary = Filename("C:/scan")
    extended = Filename("//?/C:/scan")
    ordinary.local().mkdir()
    output = ordinary / "result.json"
    output.local().write_text("original")
    for staged, destination in ((extended / output.name, output), (output, extended / output.name)):
        with pytest.raises(SystemExit, match="must not be its published output"):
            deep.promote_staged_file(str(staged), str(destination))
    assert renames == []

    for staged in (extended / "other.json", extended / "nested" / output.name):
        staged.local().parent.mkdir(exist_ok=True)
        os.link(output.local(), staged.local())
        assert staged.samefile(output)
        _, _, backup = deep.promote_staged_file(str(staged), str(output))
        assert backup is not None and backup.samefile(output)
        backup.local().unlink()

    literal = extended / "result.json."
    literal.local().write_text("literal")
    _, _, backup = deep.promote_staged_file(str(literal), str(ordinary / literal.name))
    assert output.local().read_text() == "literal"
    assert backup is not None and backup.local().read_text() == "original"
