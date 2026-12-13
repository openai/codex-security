"""Check saved target snapshots against current contents and earlier revision-only scan records."""

from __future__ import annotations

import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import pytest
from test_workbench_scan_history import create_cli_scan
from workbench_test_support import (
    configure_git_command,
    get_scan,
    git_in,
    initialize_git_repository,
)


def start_validation_scan(
    tmp_path: Path, repository: Path, *, target: dict[str, object] | None = None
) -> tuple[Path, str]:
    state_dir = tmp_path / "state"
    results = tmp_path / "results"
    results.mkdir(mode=0o700)
    scan = create_cli_scan(state_dir, results, repository, complete=False, target=target)
    return state_dir, scan["scanId"]


def assert_stale(state, scan_id, diagnostic, **options):
    result = get_scan(state, scan_id, "--check-target", check=False, **options)
    assert result["returncode"] != 0
    assert diagnostic in result["stderr"]
    return result["stderr"]


@pytest.mark.skipif(
    os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0,
    reason="Mode permissions require a non-root Unix user",
)
def test_snapshot_reports_unreadable_tracked_file(
    tmp_path: Path, workbench_api, monkeypatch
) -> None:
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    (repository / ".gitattributes").write_bytes(
        b"* invalid\x1b[2J\xff" + "é\u202e\U000e0001\n".encode()
    )
    source = repository / "README.md"
    source.write_text("Changed contents.\n")
    mode = source.stat().st_mode
    monkeypatch.setenv("LC_ALL", "C")
    source.chmod(0)
    try:
        with pytest.raises(SystemExit) as error:
            workbench_api["worktree_content_digest"](repository)
    finally:
        source.chmod(mode)
    diagnostic = str(error.value)
    assert "README.md" in diagnostic
    assert "Permission denied" in diagnostic
    assert r"invalid\x1b[2J\xffé\u202e\U000e0001" in diagnostic


@pytest.mark.parametrize("kind", ["directory", "git", "dirty", "working_tree", "refs"])
def test_check_scan_target_matches_recorded_contents(tmp_path: Path, kind: str) -> None:
    repository = tmp_path / "repository"
    if kind == "directory":
        repository.mkdir()
        (repository / "README.md").write_text("fixture\n")
    else:
        initialize_git_repository(repository)
    source = repository / "README.md"
    if kind in {"dirty", "working_tree"}:
        source.write_text("scanned changes\n")
    if kind == "refs":
        source.write_text("committed changes\n")
        git_in(repository, "commit", "-qam", "Scanned revision")
    original = source.read_bytes()
    state_dir, scan_id = start_validation_scan(
        tmp_path,
        repository,
        target={
            "kind": kind,
            "paths": [],
            "base": "HEAD^" if kind == "refs" else "HEAD",
            "head": "HEAD",
        }
        if kind in {"working_tree", "refs"}
        else None,
    )
    checked = get_scan(state_dir, scan_id, "--check-target")
    assert checked["scan"]["targetPath"] == str(repository.resolve())

    source.write_text("changed after scan\n")
    # Ordinary history remains readable after the checkout changes.
    assert get_scan(state_dir, scan_id)["scan"]["scanId"] == scan_id
    assert_stale(state_dir, scan_id, "Scan target contents changed")

    source.write_bytes(original)
    assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id


@pytest.mark.parametrize("kind", ["repository", "refs"])
def test_check_scan_target_rejects_changed_revision(
    tmp_path: Path, kind: str, workbench_api
) -> None:
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    state_dir, scan_id = start_validation_scan(
        tmp_path,
        repository,
        target={"kind": "refs", "paths": [], "base": "HEAD", "head": "HEAD"}
        if kind == "refs"
        else None,
    )
    git_in(repository, "commit", "--allow-empty", "-qm", "New revision")
    diagnostic = assert_stale(state_dir, scan_id, "Repository HEAD changed")
    assert "new scan" in diagnostic.lower()
    with closing(sqlite3.connect(state_dir / "workbench.sqlite3")) as connection:
        connection.row_factory = sqlite3.Row
        stored_scan = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    with pytest.raises(SystemExit, match="Regenerate the remediation patch"):
        workbench_api["remediation_checkout_snapshot"](stored_scan)


@pytest.mark.parametrize("kind", ["refs", "working_tree"])
def test_check_diff_target_rechecks_assume_unchanged_files(tmp_path: Path, kind: str) -> None:
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    state_dir, scan_id = start_validation_scan(
        tmp_path, repository, target={"kind": kind, "paths": [], "base": "HEAD", "head": "HEAD"}
    )
    source = repository / "README.md"
    original = source.read_bytes()
    git_in(repository, "update-index", "--assume-unchanged", "--", source.name)
    assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id

    (repository / ".git" / "info" / "attributes").write_text("README.md filter=fixture\n")
    clean_filter = tmp_path / "clean_filter.py"
    clean_filter.write_text(
        "import os, sys\n"
        "from pathlib import Path\n"
        "if os.environ.get('GIT_INDEX_FILE'):\n"
        "    inherited = os.environ.get('GIT_CONFIG_VALUE_0') == 'synthetic-fixture-value'\n"
        "    Path(__file__).with_suffix('.result').write_text('inherited' if inherited else 'isolated')\n"
        "sys.stdout.buffer.write(sys.stdin.buffer.read())\n"
    )
    configure_git_command(repository, "filter.fixture.clean", clean_filter)
    # Matching sizes force Git to compare the filtered contents.
    source.write_bytes(b"x" * len(original))
    os.utime(source, (1, 1))
    assert_stale(
        state_dir,
        scan_id,
        "changed",
        environment={
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.extraHeader",
            "GIT_CONFIG_VALUE_0": "synthetic-fixture-value",
        },
    )
    assert clean_filter.with_suffix(".result").read_text() == "isolated"
    tracked = subprocess.check_output(["git", "ls-files", "-v", "--", source.name], cwd=repository)
    assert tracked.split(maxsplit=1)[0] == b"h"
    source.write_bytes(original)
    assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id


def test_check_committed_diff_target_rejects_sparse_checkout_after_scan(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    source = repository / "src" / "source.py"
    source.parent.mkdir()
    source.write_text("pass\n")
    git_in(repository, "add", "src/source.py")
    git_in(repository, "commit", "-qm", "Add source")
    state_dir, scan_id = start_validation_scan(
        tmp_path, repository, target={"kind": "refs", "paths": [], "base": "HEAD^", "head": "HEAD"}
    )
    assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id

    git_in(repository, "sparse-checkout", "set", "--no-cone", "/README.md")
    assert not source.exists()
    git_in(repository, "diff", "--quiet", "HEAD")
    assert get_scan(state_dir, scan_id)["scan"]["scanId"] == scan_id
    assert_stale(state_dir, scan_id, "full repository checkout")

    git_in(repository, "sparse-checkout", "disable")
    assert source.read_text() == "pass\n"
    assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id


def test_check_scan_target_rejects_replaced_checkout(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "source.py").write_text("pass\n")
    state_dir, scan_id = start_validation_scan(tmp_path, repository)
    repository.rename(tmp_path / "original")
    repository.mkdir()
    (repository / "source.py").write_text("pass\n")

    assert_stale(state_dir, scan_id, "checkout path was replaced")


def test_check_scan_target_accepts_legacy_revision_only_git_scan(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    submodule = repository / "submodule"
    revision = initialize_git_repository(submodule)
    git_in(repository, "update-index", "--add", "--cacheinfo", f"160000,{revision},submodule")
    git_in(repository, "commit", "-qm", "Add submodule")
    state_dir, scan_id = start_validation_scan(tmp_path, repository)
    with closing(sqlite3.connect(state_dir / "workbench.sqlite3")) as connection:
        connection.execute(
            "UPDATE scans SET target_snapshot_digest = NULL WHERE id = ?", (scan_id,)
        )
        connection.commit()
    assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id

    # Revision-only records cannot compare content against an unrecorded digest.
    source = repository / "README.md"
    original = source.read_bytes()
    source.write_text("Changed working-tree content.\n")
    assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id
    source.write_bytes(original)

    submodule_source = submodule / "README.md"
    submodule_original = submodule_source.read_bytes()
    submodule_source.write_text("Changed submodule content.\n")
    assert_stale(state_dir, scan_id, "Dirty Git submodules")
    submodule_source.write_bytes(submodule_original)

    git_in(repository, "commit", "--allow-empty", "-qm", "New revision")
    assert_stale(state_dir, scan_id, "Repository HEAD changed")

    repository.rename(tmp_path / "original")
    repository.mkdir()
    source.write_bytes(original)
    assert_stale(state_dir, scan_id, "checkout path was replaced")


@pytest.mark.skipif(
    os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0,
    reason="Mode permissions require a non-root Unix user",
)
def test_check_legacy_scan_target_does_not_read_unrecorded_contents(
    tmp_path: Path, workbench_api
) -> None:
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    state_dir, scan_id = start_validation_scan(tmp_path, repository)
    entry = repository / "unreadable.txt"
    entry.write_text("Synthetic untracked contents.\n")
    mode = entry.stat().st_mode
    entry.chmod(0)
    try:
        assert get_scan(state_dir, scan_id)["scan"]["scanId"] == scan_id
        assert_stale(state_dir, scan_id, "Could not read untracked file")
        with closing(sqlite3.connect(state_dir / "workbench.sqlite3")) as connection:
            connection.execute(
                "UPDATE scans SET target_snapshot_digest = NULL WHERE id = ?", (scan_id,)
            )
            connection.commit()
            connection.row_factory = sqlite3.Row
            stored_scan = connection.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        with pytest.raises(SystemExit, match="Could not read untracked file"):
            workbench_api["remediation_checkout_snapshot"](stored_scan)
        assert get_scan(state_dir, scan_id, "--check-target")["scan"]["scanId"] == scan_id
    finally:
        entry.chmod(mode)
