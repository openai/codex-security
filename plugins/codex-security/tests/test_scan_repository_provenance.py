from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
from pathlib import Path

import pytest
from workbench_test_support import (
    get_scan,
    git_in,
    initialize_git_repository,
    load_script,
    scan_command,
    start_saved_scan,
    workbench_transaction,
    write_completed_contract,
)


def test_migration_does_not_infer_repository_from_current_origin(tmp_path: Path) -> None:
    target, state = tmp_path / "target", tmp_path / "state"
    initialize_git_repository(target)
    scan_id, _ = start_saved_scan(state, target, tmp_path / "scans")
    with workbench_transaction(state) as connection:
        connection.execute("ALTER TABLE scans DROP COLUMN target_remote")
        connection.execute("ALTER TABLE scans DROP COLUMN target_repository_path")
        connection.execute("ALTER TABLE scans DROP COLUMN target_provenance_recorded")
        connection.execute("DELETE FROM schema_migrations WHERE version = 84")
    git_in(target, "remote", "add", "origin", "https://github.com/example/current.git")
    assert get_scan(state, scan_id)["scan"]["repositoryProvenance"] is None
    with workbench_transaction(state) as connection:
        assert connection.execute(
            "SELECT target_remote, target_repository_path, target_provenance_recorded FROM scans"
        ).fetchall() == [(None, None, 0)]


@pytest.mark.parametrize("has_remote", [False, True])
@pytest.mark.parametrize("field", ["remote", "repositoryPath"])
def test_sealed_manifest_must_match_saved_repository_provenance(
    tmp_path: Path, has_remote: bool, field: str
) -> None:
    target, state = tmp_path / "target", tmp_path / "state"
    revision = initialize_git_repository(target)
    if has_remote:
        git_in(target, "remote", "add", "origin", "https://github.com/example/original.git")
    scan_id, scan_dir = start_saved_scan(state, target, tmp_path / "scans")
    write_completed_contract(
        scan_dir, scan_id, target, target_kind="git_revision", target_revision=revision
    )
    scan_command(state, "complete-scan", scan_id)
    stored = get_scan(state, scan_id)["scan"]
    assert stored["repositoryProvenance"] == {
        "repositoryPath": ".",
        **({"remote": "https://github.com/example/original.git"} if has_remote else {}),
    }
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["artifacts"]
    workbench = load_script("workbench_db")
    with workbench_transaction(state) as connection:
        connection.row_factory = sqlite3.Row
        scan = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        workbench.verify_manifest_binding(scan, manifest)
        manifest["scan"]["target"][field] = (
            "https://github.com/example/changed.git" if field == "remote" else "nested"
        )
        with pytest.raises(SystemExit, match="must match saved scan provenance"):
            workbench.verify_manifest_binding(scan, manifest)


def test_initial_completion_rejects_presealed_unrecorded_remote(tmp_path: Path) -> None:
    target, state = tmp_path / "target", tmp_path / "state"
    revision = initialize_git_repository(target)
    scan_id, scan_dir = start_saved_scan(state, target, tmp_path / "scans")
    write_completed_contract(
        scan_dir, scan_id, target, target_kind="git_revision", target_revision=revision
    )
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["target"].update(
        remote="https://github.com/example/invented.git", repositoryPath="."
    )
    manifest_path.write_text(json.dumps(manifest))
    workbench = load_script("workbench_db")
    workbench.finalize_scan(scan_dir)
    assert json.loads(manifest_path.read_text())["scan"]["artifacts"]
    completed = scan_command(state, "complete-scan", scan_id, check=False)
    assert completed["returncode"] != 0
    assert "must match saved scan provenance" in completed["stderr"]


@pytest.mark.parametrize("presealed", [False, True])
def test_legacy_scan_cannot_claim_frozen_repository_provenance(
    tmp_path: Path, presealed: bool
) -> None:
    target, state = tmp_path / "target", tmp_path / "state"
    revision = initialize_git_repository(target)
    scan_id, scan_dir = start_saved_scan(state, target, tmp_path / "scans")
    with workbench_transaction(state) as connection:
        connection.execute(
            "UPDATE scans SET target_provenance_recorded = 0, "
            "target_remote = NULL, target_repository_path = NULL WHERE id = ?",
            (scan_id,),
        )
    write_completed_contract(
        scan_dir, scan_id, target, target_kind="git_revision", target_revision=revision
    )
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["target"].update(
        remote="https://github.com/example/invented.git", repositoryPath="."
    )
    manifest_path.write_text(json.dumps(manifest))
    workbench = load_script("workbench_db")
    if presealed:
        workbench.finalize_scan(scan_dir)
    completed = scan_command(state, "complete-scan", scan_id, check=False)
    if presealed:
        assert completed["returncode"] != 0
        assert "must match saved scan provenance" in completed["stderr"]
    else:
        assert completed["returncode"] == 0, completed
        manifest = json.loads(manifest_path.read_text())
        assert manifest["scan"]["artifacts"]
        assert "repositoryPath" not in manifest["scan"]["target"]
    with workbench_transaction(state) as connection:
        connection.row_factory = sqlite3.Row
        scan = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        with pytest.raises(SystemExit, match="must match saved scan provenance"):
            workbench.verify_repository_provenance(scan, {"repositoryPath": "."})


@pytest.mark.skipif(os.name == "nt", reason="Git command-line bytes on POSIX")
def test_non_utf8_origin_does_not_prevent_local_scan(tmp_path: Path) -> None:
    target, state = tmp_path / "target", tmp_path / "state"
    initialize_git_repository(target)
    subprocess.run(
        [b"git", b"config", b"remote.origin.url", b"https://git.example.org/example/caf\xe9.git"],
        cwd=target,
        check=True,
    )
    scan_id, _ = start_saved_scan(state, target, tmp_path / "scans")
    assert get_scan(state, scan_id)["scan"]["repositoryProvenance"] == {"repositoryPath": "."}


@pytest.mark.parametrize("inline", [False, True])
def test_saved_report_digest_is_bound_to_generated_bytes(tmp_path: Path, inline: bool) -> None:
    target, state = tmp_path / "target", tmp_path / "state"
    revision = initialize_git_repository(target)
    scan_id, scan_dir = start_saved_scan(state, target, tmp_path / "scans")
    documents = write_completed_contract(
        scan_dir, scan_id, target, target_kind="git_revision", target_revision=revision
    )
    if inline:
        scan = documents["manifest"]["scan"]
        del scan["coverageRef"]
        scan.update(mode="repository", reviewState=documents["coverage"])
        (scan_dir / "scan-manifest.json").write_text(json.dumps(documents["manifest"]))
        (scan_dir / "coverage.json").unlink()
    scan_command(state, "complete-scan", scan_id)
    digest = "sha256:" + hashlib.sha256((scan_dir / "report.md").read_bytes()).hexdigest()
    manifest_digest = (
        "sha256:" + hashlib.sha256((scan_dir / "scan-manifest.json").read_bytes()).hexdigest()
    )
    (scan_dir / "report.md").write_text("replacement report")
    saved = get_scan(state, scan_id)["scan"]
    assert saved["sealReportDigest"] == digest
    assert saved["sealManifestDigest"] == manifest_digest


def test_saved_report_digest_defers_to_presealed_report(tmp_path: Path) -> None:
    target, state = tmp_path / "target", tmp_path / "state"
    revision = initialize_git_repository(target)
    scan_id, directory = start_saved_scan(state, target, tmp_path / "scans")
    write_completed_contract(
        directory, scan_id, target, target_kind="git_revision", target_revision=revision
    )
    scan_command(state, "prepare-scan-completion", scan_id)
    path = directory / "scan-manifest.json"
    manifest = json.loads(path.read_text())
    report = b"# Sealed report\n"
    (directory / "report.md").write_bytes(report)
    manifest["scan"]["artifacts"].append(
        {
            "path": "report.md",
            "sha256": hashlib.sha256(report).hexdigest(),
            "mediaType": "text/markdown",
        }
    )
    path.write_bytes((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
    saved = scan_command(state, "complete-scan", scan_id)["scan"]
    assert saved["sealReportDigest"] is None
    assert (directory / "report.md").read_bytes() == report
    assert saved["sealManifestDigest"] == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
