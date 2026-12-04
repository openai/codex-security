"""Bind CLI scan counts, final artifacts, and recovered coverage to the registered target."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest
from workbench_test_support import (
    create_saved_workspace,
    create_workspace,
    empty_target_paths,
    empty_target_scan,
    fail_scan,
    get_scan,
    git_in,
    initialize_git_repository,
    load_script,
    mark_deep_coordinator_succeeded,
    read_review_state,
    register_scan,
    repository_recipe,
    resume_deep_scan,
    run_workbench,
    save_workspace,
    scan_command,
    source_plugin_version,
    stable_target_id,
    start_delivered_scan,
    start_workspace_scan,
    workspace_command,
    write_checkpoint,
    write_completed_contract,
)


def _start_scan_with_draft_findings(tmp_path: Path) -> tuple[Path, str, Path]:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    return state_dir, scan_id, scan_dir


def _start_deep_scan_with_draft_findings(tmp_path: Path) -> tuple[Path, str, Path]:
    state_dir, target = empty_target_paths(tmp_path)
    saved = create_saved_workspace(
        state_dir, target, thread_id="thread-completion-binding", mode="deep"
    )
    scan_id, scan_dir = start_workspace_scan(state_dir, str(saved["id"]), tmp_path / "scans")
    resume_deep_scan(
        state_dir,
        scan_id,
        "thread-completion-binding",
        environment={"CODEX_HOME": str(tmp_path / "codex-home")},
    )
    mark_deep_coordinator_succeeded(state_dir, scan_id, scan_dir)
    write_completed_contract(scan_dir, scan_id, target, coverage_mode="deep_repository")
    return state_dir, scan_id, scan_dir


def register_cli_scan(
    state_dir: Path,
    target: Path,
    scan_dir: Path,
    *,
    scan_target: dict[str, Any] | None = None,
    custom_validation: bool = False,
    recipe_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    scan_dir.mkdir(mode=0o700)
    recipe = {**(recipe_fields or {}), **repository_recipe(target)}
    if scan_target:
        recipe["target"] = scan_target
    if custom_validation:
        recipe["validationMode"] = "custom"
    return register_scan(state_dir, target, scan_dir, recipe=recipe)


@pytest.mark.parametrize(
    ("recipe_fields", "phase"),
    [({}, "threat_model"), ({"mock": True}, "preflight"), ({"import": {}}, "preflight")],
    ids=["scan", "mock", "import"],
)
def test_cli_registration_returns_stored_phase(
    tmp_path: Path, recipe_fields: dict[str, Any], phase: str
) -> None:
    repo = tmp_path / "repo"
    initialize_git_repository(repo)
    state = tmp_path / "state"
    registration = register_cli_scan(state, repo, tmp_path / "scan", recipe_fields=recipe_fields)
    context = scan_command(state, "get-scan", registration["scanId"])
    assert registration["phase"] == context["scan"]["progress"]["phase"] == phase


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    "paths",
    [
        ["src/code.py", "src/code.py", "src/explicit.log", "src/tracked.log"],
        ["src", "src/code.py", "src/explicit.log"],
    ],
    ids=["repeated-file", "overlapping-directory-and-file"],
)
def test_cli_registration_saves_deduplicated_scope_estimate(
    tmp_path: Path, paths: list[str]
) -> None:
    state, repo, scan = tmp_path / "state", tmp_path / "repo", tmp_path / "scan"
    initialize_git_repository(repo)
    (repo / ".gitignore").write_text("*.log\n")
    src = repo / "src"
    src.mkdir()
    for name in ("code.py", "explicit.log", "tracked.log", "ignored.log"):
        (src / name).touch()
    git_in(repo, "add", "-f", "--", "src/tracked.log")

    registered = register_cli_scan(state, repo, scan, scan_target={"kind": "paths", "paths": paths})
    assert registered["scopeFileCount"] == 3
    saved = get_scan(state, registered["scanId"])["scan"]
    assert saved["progress"]["coverage"]["filesTotal"] == 3


@pytest.fixture
def running_directory_scope(tmp_path: Path) -> tuple[Path, str, Path]:
    state, repo, scan = tmp_path / "state", tmp_path / "repo", tmp_path / "scan"
    src = repo / "src"
    src.mkdir(parents=True)
    (repo / ".ignore").write_text("ignored.py\n")
    for name in ("a.py", "b.py", "ignored.py"):
        (src / name).touch()
    registered = register_cli_scan(
        state, repo, scan, scan_target={"kind": "paths", "paths": ["src"]}
    )
    assert registered["scopeFileCount"] == 3
    return state, registered["scanId"], scan / "scoped-source-input.receipt.json"


def write_scoped_count(report: Path, scan_id: str, repository: Path, count: int) -> None:
    report.write_text(
        json.dumps({"scanId": scan_id, "repository": str(repository), "count": count})
    )


def test_refresh_scope_count_retries_after_writer_releases_lock(
    running_directory_scope, tmp_path: Path
) -> None:
    state, scan_id, report = running_directory_scope
    write_scoped_count(report, scan_id, tmp_path / "repo", 0)
    with sqlite3.connect(state / "workbench.sqlite3") as writer:
        writer.execute("BEGIN IMMEDIATE")
        pending = scan_command(state, "update-progress", scan_id, "--refresh-scope-file-count")
        assert pending == {"scopeFileCount": None, "retry": True}

    refreshed = scan_command(state, "update-progress", scan_id, "--refresh-scope-file-count")
    assert refreshed == {"scopeFileCount": 0}
    assert get_scan(state, scan_id)["scan"]["progress"]["coverage"]["filesTotal"] == 0


def test_refresh_scope_count_preserves_estimate_for_invalid_reports(
    running_directory_scope, tmp_path: Path
) -> None:
    state, scan_id, report = running_directory_scope

    def assert_ignored() -> None:
        assert scan_command(state, "update-progress", scan_id, "--refresh-scope-file-count") == {
            "scopeFileCount": None
        }
        assert get_scan(state, scan_id)["scan"]["progress"]["coverage"]["filesTotal"] == 3

    report.write_text("{")
    assert_ignored()
    write_scoped_count(report, scan_id, tmp_path / "repo", 1)
    with report.open("a") as stream:
        stream.write(" " * 2048)
    assert_ignored()
    for candidate_id, repository, count in [
        (str(uuid.uuid4()), tmp_path / "repo", 1),
        (scan_id, tmp_path / "other", 1),
        (scan_id, tmp_path / "repo", 2**53),
    ]:
        write_scoped_count(report, candidate_id, repository, count)
        assert_ignored()


@pytest.mark.parametrize(
    "command", ["fail-scan", "cancel-scan", "prepare-scan-completion", "complete-scan"]
)
def test_scan_transition_records_reported_scope_count(
    running_directory_scope, tmp_path: Path, command: str
) -> None:
    state, scan_id, report = running_directory_scope
    repo = tmp_path / "repo"
    completes = command in ("prepare-scan-completion", "complete-scan")
    if completes:
        write_completed_contract(
            report.parent, scan_id, repo, include_paths=["src"], coverage_mode="scoped_path"
        )
    reported_count = 5000
    inventory = report.parent / "scoped-source-input.jsonl"
    with inventory.open("w") as stream:
        for index in range(reported_count):
            stream.write(json.dumps({"path": f"src/{index}.py"}) + "\n")
    write_scoped_count(report, scan_id, repo, reported_count)
    args = ("--message", "Stopped.") if command == "fail-scan" else ()
    scan_command(state, command, scan_id, *args)
    assert get_scan(state, scan_id)["scan"]["progress"]["coverage"]["filesTotal"] == reported_count


def test_completion_retains_registration_estimate_without_a_report(
    running_directory_scope, tmp_path: Path
) -> None:
    state, scan_id, report = running_directory_scope
    write_completed_contract(
        report.parent,
        scan_id,
        tmp_path / "repo",
        include_paths=["src"],
        coverage_mode="scoped_path",
    )
    result = scan_command(state, "complete-scan", scan_id)
    assert result["scan"]["progress"]["coverage"]["filesTotal"] == 3


def test_cancel_succeeds_when_scoped_scan_directory_is_a_link_loop(running_directory_scope) -> None:
    state, scan_id, report = running_directory_scope
    scan_dir = report.parent
    scan_dir.rename(scan_dir.with_suffix(".moved"))
    try:
        scan_dir.symlink_to(scan_dir, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"fixture needs symlink support: {exc}")
    result = scan_command(state, "cancel-scan", scan_id)
    assert result["canceledScanId"] == scan_id


def test_cli_registration_counts_empty_git_directory_scope(tmp_path: Path) -> None:
    repo, scan = tmp_path / "repo", tmp_path / "scan"
    initialize_git_repository(repo)
    (repo / "src").mkdir()
    registered = register_cli_scan(
        tmp_path / "state",
        repo,
        scan,
        scan_target={"kind": "paths", "paths": ["src"]},
    )
    assert registered["scopeFileCount"] == 0


@pytest.mark.parametrize(
    ("kind", "expected"), [("repository", 4), ("refs", 2), ("working_tree", 3)]
)
def test_cli_registration_counts_the_selected_target(
    tmp_path: Path, kind: str, expected: int
) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    base = initialize_git_repository(target)
    (target / "README.md").write_text("updated fixture\n")
    (target / "new.py").write_text("new = True\n")
    (target / "binary.dat").write_bytes(b"\0")
    git_in(target, "add", ".")
    git_in(target, "commit", "-qm", "Update fixture")

    (target / "README.md").unlink()
    (target / "new.py").write_bytes(b"\0")
    (target / "staged.py").write_text("staged = True\n")
    git_in(target, "add", "staged.py")
    (target / "untracked.py").write_text("untracked = True\n")

    scan_target = {"kind": kind, "paths": []}
    if kind != "repository":
        scan_target.update(base=base if kind == "refs" else "HEAD", head="HEAD")
    registered = register_cli_scan(state_dir, target, tmp_path / "scan", scan_target=scan_target)
    assert registered["scopeFileCount"] == expected
    saved = get_scan(state_dir, registered["scanId"])["scan"]
    assert saved["progress"]["coverage"]["filesTotal"] == expected


@pytest.mark.cross_platform
@pytest.mark.parametrize("missing_object", ["head_blob", "base_blob", "base_tree"])
def test_diff_registration_keeps_unknown_total_for_missing_local_objects(
    tmp_path: Path, missing_object: str
) -> None:
    target = tmp_path / "target"
    base = initialize_git_repository(target)
    (target / "changed.py").write_text("changed = True\n")

    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(target), *args], text=True).strip()

    (target / "README.md").unlink()
    git("add", "-A")
    git("commit", "-qm", "Add changed file")
    oid = git(
        "rev-parse",
        {
            "head_blob": "HEAD:changed.py",
            "base_blob": f"{base}:README.md",
            "base_tree": f"{base}^{{tree}}",
        }[missing_object],
    )
    remote = tmp_path / "remote.git"
    git("clone", "--bare", "--no-local", str(target), str(remote))
    git("-C", str(remote), "config", "uploadpack.allowFilter", "true")
    git("remote", "add", "origin", remote.as_uri())
    git("config", "remote.origin.promisor", "true")
    git("config", "remote.origin.partialCloneFilter", "blob:none")
    missing = target / ".git" / "objects" / oid[:2] / oid[2:]
    missing.chmod(0o600)  # Git marks loose objects read-only on Windows.
    missing.unlink()

    state_dir = tmp_path / "state"
    registered = register_cli_scan(
        state_dir,
        target,
        tmp_path / "scan",
        scan_target={"kind": "refs", "paths": [], "base": base, "head": "HEAD"},
    )
    assert registered["scopeFileCount"] is None
    saved = get_scan(state_dir, registered["scanId"])["scan"]
    assert saved["progress"]["coverage"]["filesTotal"] is None
    assert (
        subprocess.run(
            ["git", "-C", str(target), "cat-file", "-e", oid],
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
        ).returncode
        != 0
    )


@pytest.mark.cross_platform
@pytest.mark.parametrize("entry_point", ["register-cli-scan", "start-scan"])
def test_working_tree_change_during_count_prevents_registration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry_point: str
) -> None:
    state_dir, target = tmp_path / "state", tmp_path / "target"
    head = initialize_git_repository(target)
    source = target / "README.md"
    source.write_text("selected version\n")
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state_dir))
    db = load_script("workbench_db")
    count = db.scan_scope_file_count

    def count_then_change(*args):
        total = count(*args)
        source.write_text("changed during registration\n")
        return total

    monkeypatch.setattr(db, "scan_scope_file_count", count_then_change)
    if entry_point == "register-cli-scan":
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir(mode=0o700)
        recipe = {
            "repository": str(target),
            "config": {},
            "mode": "standard",
            "target": {"kind": "working_tree", "base": head, "head": head, "paths": []},
        }
        options = [
            "--repository",
            str(target),
            "--scan-dir",
            str(scan_dir),
            "--recipe-json",
            json.dumps(recipe),
        ]
    else:
        workspace_id = str(uuid.uuid4())
        create_workspace(state_dir, workspace_id)
        save_workspace(
            state_dir, workspace_id, str(target), ".", "diff", "--diff-target-kind", "working_tree"
        )
        options = ["--workspace-id", workspace_id, "--scan-root", str(tmp_path / "scans")]
    monkeypatch.setattr(sys, "argv", ["workbench_db.py", entry_point, *options])
    args = db.parse_args(db.__doc__)
    with db.connect() as connection:
        start = db.register_cli_scan if entry_point == "register-cli-scan" else db.start_scan
        with pytest.raises(SystemExit, match="changed"):
            start(connection, args)
        assert connection.execute("SELECT count(*) FROM scans").fetchone()[0] == 0


def _start_diff_scan_with_draft(tmp_path: Path, kind: str) -> tuple[Path, Path, dict[str, Any]]:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    base = initialize_git_repository(target)
    (target / "README.md").write_text("changed fixture\n")
    git_in(target, "commit", "-qam", "Update fixture")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=target, check=True, capture_output=True, text=True
    ).stdout.strip()
    if kind == "commit":
        workspace_id = str(uuid.uuid4())
        for command in ("create-workspace", "save-workspace"):
            workspace_command(
                state_dir,
                command,
                workspace_id,
                "--target-path",
                str(target),
                "--scope",
                ".",
                "--mode",
                "diff",
                "--diff-target-kind",
                kind,
                "--diff-head-revision",
                head,
            )
        registered = start_delivered_scan(
            state_dir,
            workspace_id,
            "--scan-root",
            str(tmp_path / "scans"),
        )
    else:
        if kind == "working_tree":
            (target / "README.md").write_text("uncommitted fixture\n")
            base = head
        registered = register_cli_scan(
            state_dir,
            target,
            tmp_path / "scan",
            scan_target={
                "kind": "refs" if kind == "range" else "working_tree",
                "paths": [],
                "base": base,
                "head": head,
            },
        )
    diff_target = registered["contract"]["diffTarget"]
    write_completed_contract(
        Path(registered["scanDir"]),
        registered["scanId"],
        target,
        relative_path="README.md",
        target_kind="git_diff",
        diff_base_revision=diff_target["baseRevision"],
        diff_head_revision=diff_target["headRevision"],
        snapshot_digest=f"codex-security-snapshot/v1:sha256:{'a' * 64}",
        coverage_mode="branch_diff" if kind == "range" else kind,
        inventory_strategy="diff",
    )
    return state_dir, target, registered


def _seal_draft(scan_dir: Path, target: Path) -> None:
    subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parent.parent / "scripts" / "finalize_scan_contract.py"),
            "--scan-dir",
            str(scan_dir),
            "--source-root",
            str(target),
        ],
        capture_output=True,
        check=True,
        text=True,
    )


def _sealed_artifacts(scan_dir: Path) -> dict[str, bytes]:
    scan = json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]
    return {
        name: (scan_dir / name).read_bytes()
        for name in (
            "scan-manifest.json",
            "findings.json",
            "report.md",
            *(["coverage.json"] if "coverageRef" in scan else []),
        )
    }


@pytest.mark.parametrize("kind", ["commit", "range", "working_tree"])
@pytest.mark.parametrize("draft_digest", [None, "incorrect-draft-digest"])
def test_completion_binds_diff_snapshot_digest(
    tmp_path: Path, kind: str, draft_digest: str | None
) -> None:
    state_dir, _, registered = _start_diff_scan_with_draft(tmp_path, kind)
    scan_id, scan_dir = registered["scanId"], Path(registered["scanDir"])
    diff_target = registered["contract"]["diffTarget"]
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    if draft_digest is None:
        manifest["scan"]["target"].pop("snapshotDigest")
    else:
        manifest["scan"]["target"]["snapshotDigest"] = draft_digest
    manifest_path.write_text(json.dumps(manifest))

    prepared = scan_command(state_dir, "prepare-scan-completion", scan_id)

    assert prepared["scan"]["progress"]["status"] == "running"
    if kind == "working_tree":
        expected = diff_target["contentDigest"]
    else:
        digest = hashlib.sha256(
            f"codex-security-diff/v1\0{kind}\0{diff_target['baseRevision']}\0"
            f"{diff_target['headRevision']}".encode()
        ).hexdigest()
        expected = f"codex-security-snapshot/v1:sha256:{digest}"
    sealed_manifest = json.loads(manifest_path.read_text())
    assert sealed_manifest["scan"]["target"]["snapshotDigest"] == expected
    assert sealed_manifest["scan"]["artifacts"]
    sealed_artifacts = _sealed_artifacts(scan_dir)
    for _ in range(2):
        completed = scan_command(state_dir, "complete-scan", scan_id)
        assert completed["scan"]["progress"]["status"] == "complete"
        assert _sealed_artifacts(scan_dir) == sealed_artifacts


@pytest.mark.parametrize("kind", ["commit", "range"])
def test_completion_preserves_legacy_sealed_diff_snapshot_digest(tmp_path: Path, kind: str) -> None:
    state_dir, target, registered = _start_diff_scan_with_draft(tmp_path, kind)
    scan_id, scan_dir = registered["scanId"], Path(registered["scanDir"])
    _seal_draft(scan_dir, target)
    sealed_artifacts = _sealed_artifacts(scan_dir)
    for command in ("prepare-scan-completion", "complete-scan", "complete-scan"):
        scan_command(state_dir, command, scan_id)
        assert _sealed_artifacts(scan_dir) == sealed_artifacts


@pytest.mark.parametrize("kind", ["commit", "range"])
def test_stopped_recovery_preserves_legacy_diff_snapshot(tmp_path: Path, kind: str) -> None:
    state_dir, target, registered = _start_diff_scan_with_draft(tmp_path, kind)
    scan_id, scan_dir = registered["scanId"], Path(registered["scanDir"])
    legacy_digest = f"codex-security-snapshot/v1:sha256:{'a' * 64}"
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["status"] = "failed"
    manifest_path.write_text(json.dumps(manifest))
    _seal_draft(scan_dir, target)
    original_findings = json.loads((scan_dir / "findings.json").read_text())["findings"]
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE scans SET status = 'failed', completed_at = ?, failure_message = ? WHERE id = ?",
            (manifest["scan"]["completedAt"], "Scan stopped.", scan_id),
        )

    recovered = scan_command(state_dir, "recover-scan-results", scan_id)

    assert recovered["scan"]["progress"]["status"] == "failed"
    manifest = json.loads(manifest_path.read_text())
    assert manifest["scan"]["target"]["snapshotDigest"] == legacy_digest
    assert manifest["scan"]["preservedSources"]
    assert json.loads((scan_dir / "findings.json").read_text())["findings"] == original_findings
    sealed_artifacts = _sealed_artifacts(scan_dir)
    scan_command(state_dir, "recover-scan-results", scan_id)
    assert _sealed_artifacts(scan_dir) == sealed_artifacts

    late_review = {"id": "late-review", "reason": "Review remains pending.", "paths": ["README.md"]}
    write_checkpoint(
        scan_dir / "checkpoints",
        {"scanId": scan_id, "findings": [], "coverage": {"deferred": [late_review]}},
    )
    scan_command(state_dir, "recover-scan-results", scan_id)

    manifest = json.loads(manifest_path.read_text())
    assert manifest["scan"]["target"]["snapshotDigest"] == legacy_digest
    assert json.loads((scan_dir / "findings.json").read_text())["findings"] == original_findings
    assert late_review in read_review_state(state_dir, scan_dir)["deferred"]
    sealed_artifacts = _sealed_artifacts(scan_dir)
    scan_command(state_dir, "recover-scan-results", scan_id)
    assert _sealed_artifacts(scan_dir) == sealed_artifacts


def test_cli_registration_returns_authoritative_target_contract(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"

    for name, dirty in (("clean", False), ("dirty", True)):
        target = tmp_path / name
        revision = initialize_git_repository(target)
        if dirty:
            (target / "README.md").write_text("changed after commit\n")

        scan_dir = tmp_path / f"{name}-scan"
        registered = register_cli_scan(state_dir, target, scan_dir)

        target_contract = registered["contract"]["target"]
        assert target_contract["allowedKinds"] == ["git_worktree" if dirty else "git_revision"]
        assert target_contract["targetId"] == registered["targetId"]
        assert target_contract["displayName"] == name
        assert registered["targetRevision"] == revision
        if dirty:
            with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
                (snapshot_digest,) = connection.execute(
                    "SELECT target_snapshot_digest FROM scans WHERE id = ?",
                    (registered["scanId"],),
                ).fetchone()
            assert target_contract["requiredSnapshotDigest"] == snapshot_digest
        else:
            assert "requiredSnapshotDigest" not in target_contract


@pytest.mark.parametrize("target_kind", ["directory_snapshot", "git_revision", "git_worktree"])
@pytest.mark.parametrize("omit_target", [True, False])
def test_cli_scan_completes_when_draft_omits_registered_target(
    tmp_path: Path, target_kind: str, omit_target: bool
) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    if target_kind == "directory_snapshot":
        repository.mkdir()
    else:
        initialize_git_repository(repository)
        if target_kind == "git_worktree":
            (repository / "README.md").write_text("Changed source\n")
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(state_dir, repository, scan_dir)
    scan_id = registered["scanId"]
    registered_target = registered["contract"]["target"]
    write_completed_contract(scan_dir, scan_id, repository)
    manifest_path = scan_dir / "scan-manifest.json"
    draft = json.loads(manifest_path.read_text())
    del draft["scan"]["target"]
    if not omit_target:
        draft["scan"]["target"] = {}
    manifest_path.write_text(json.dumps(draft))
    (scan_dir / "report.md").unlink()

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    assert completed["scan"]["findingCount"] == 1
    assert completed["scan"]["reportAvailable"] is True
    manifest = json.loads(manifest_path.read_text())
    target = manifest["scan"]["target"]
    assert target["kind"] == target_kind
    assert target["targetId"] == registered_target["targetId"]
    assert target["displayName"] == registered_target["displayName"]
    if target_kind == "git_revision":
        assert "snapshotDigest" not in target
    else:
        assert target["snapshotDigest"] == registered_target["requiredSnapshotDigest"]
    if target_kind != "directory_snapshot":
        assert target["revision"] == registered["targetRevision"]
    assert manifest["scan"]["artifacts"]
    assert (scan_dir / "report.md").is_file()


@pytest.mark.parametrize("omit_scope", [True, False])
def test_cli_scan_completes_when_draft_omits_registered_scope(
    tmp_path: Path, omit_scope: bool
) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    repository.mkdir()
    for path in ("src", "tests"):
        (repository / path).mkdir()
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(
        state_dir,
        repository,
        scan_dir,
        scan_target={"kind": "paths", "paths": ["src", "tests"]},
    )
    scan_id = registered["scanId"]
    write_completed_contract(scan_dir, scan_id, repository)
    manifest_path = scan_dir / "scan-manifest.json"
    draft = json.loads(manifest_path.read_text())
    del draft["scan"]["scope"]
    if not omit_scope:
        draft["scan"]["scope"] = {}
    manifest_path.write_text(json.dumps(draft))
    (scan_dir / "report.md").unlink()

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    assert completed["scan"]["findingCount"] == 1
    assert completed["scan"]["reportAvailable"] is True
    manifest = json.loads(manifest_path.read_text())
    coverage = read_review_state(state_dir, scan_dir)
    expected_scope = {"includePaths": ["src", "tests"], "excludePaths": []}
    assert manifest["scan"]["scope"] == expected_scope
    assert coverage["includePaths"] == expected_scope["includePaths"]
    assert coverage["excludePaths"] == expected_scope["excludePaths"]
    assert coverage["mode"] == "scoped_path"
    assert manifest["scan"]["artifacts"]
    assert (scan_dir / "report.md").is_file()


def test_prepared_completion_does_not_publish_scan_before_acceptance(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(state_dir, target, scan_dir)
    scan_id = str(registered["scanId"])
    write_completed_contract(scan_dir, scan_id, target)

    prepared = scan_command(state_dir, "prepare-scan-completion", scan_id)

    assert prepared["scan"]["progress"]["status"] == "running"
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["artifacts"]
    assert (scan_dir / "report.md").is_file()
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT status, seal_manifest_digest FROM scans WHERE id = ?", (scan_id,)
        ).fetchone() == ("running", None)

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT status, completed_at FROM scans WHERE id = ?", (scan_id,)
        ).fetchone() == ("complete", manifest["scan"]["completedAt"])


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-10-08T03:00:00.123456+02:00",
        "2026-10-08T01:00:00.123Z",
    ],
)
def test_sealed_completion_preserves_original_timestamp_text(
    tmp_path: Path, timestamp: str
) -> None:
    state_dir, target = tmp_path / "state", tmp_path / "target"
    target.mkdir()
    scan_dir = tmp_path / "scan"
    scan_id = register_cli_scan(state_dir, target, scan_dir)["scanId"]
    write_completed_contract(scan_dir, scan_id, target)
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["completedAt"] = timestamp
    manifest_path.write_text(json.dumps(manifest))
    _seal_draft(scan_dir, target)
    sealed_manifest_bytes = manifest_path.read_bytes()
    scan_command(state_dir, "complete-scan", scan_id)
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute("SELECT created_at, updated_at FROM findings").fetchall() == [
            (timestamp, timestamp)
        ]
    assert manifest_path.read_bytes() == sealed_manifest_bytes
    assert json.loads(sealed_manifest_bytes)["scan"]["completedAt"] == timestamp


def test_incompatible_sealed_deep_scan_remains_recoverable(tmp_path: Path) -> None:
    state_dir, scan_id, scan_dir = _start_deep_scan_with_draft_findings(tmp_path)
    scan_command(state_dir, "prepare-scan-completion", scan_id)
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["schemaVersion"] = "999.0"
    manifest_path.write_text(json.dumps(manifest))
    artifacts = {
        name: (scan_dir / name).read_bytes()
        for name in ("scan-manifest.json", "findings.json", "coverage.json", "report.md")
        if (scan_dir / name).is_file()
    }
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        before = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert rejected["returncode"] != 0
    assert "schemaVersion" in str(rejected["stderr"])
    assert {name: (scan_dir / name).read_bytes() for name in artifacts} == artifacts
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert (
            connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone() == before
        )


def test_rejected_prepared_completion_can_be_marked_failed(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(state_dir, target, scan_dir)
    scan_id = str(registered["scanId"])
    write_completed_contract(scan_dir, scan_id, target)
    scan_command(state_dir, "prepare-scan-completion", scan_id)
    (scan_dir / "findings.json").write_text("corrupted\n")

    failed = fail_scan(state_dir, scan_id, "Sealed scan could not be accepted.")

    assert failed["scan"]["progress"]["status"] == "failed"
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT status FROM scans WHERE id = ?", (scan_id,)
        ).fetchone() == ("failed",)


def test_cli_completion_accepts_sealed_clean_git_revision_without_snapshot_digest(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(state_dir, target, scan_dir)
    scan_id = str(registered["scanId"])
    write_completed_contract(
        scan_dir,
        scan_id,
        target,
        relative_path="README.md",
        target_kind="git_revision",
        target_revision=revision,
    )
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["target"].pop("snapshotDigest")
    manifest_path.write_text(json.dumps(manifest))
    _seal_draft(scan_dir, target)

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    sealed_manifest = json.loads(manifest_path.read_text())
    assert sealed_manifest["scan"]["target"]["kind"] == "git_revision"
    assert sealed_manifest["scan"]["target"]["revision"] == revision
    assert "snapshotDigest" not in sealed_manifest["scan"]["target"]


def test_scoped_cli_completion_adopts_registered_revision_kind(tmp_path: Path) -> None:
    # Regression for a path-scoped scan of a clean checkout: registration allows
    # only git_revision, while the scan agent infers git_worktree from the
    # checkout. Sealing adopts the registered kind instead of failing the scan.
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    initialize_git_repository(target)
    (target / "app").mkdir()
    (target / "app" / "main.py").write_text("print('fixture')\n")
    git_in(target, "add", "app")
    git_in(target, "commit", "-qm", "Add app")
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=target,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(
        state_dir, target, scan_dir, scan_target={"kind": "paths", "paths": ["app"]}
    )
    assert registered["contract"]["target"]["allowedKinds"] == ["git_revision"]
    scan_id = str(registered["scanId"])
    write_completed_contract(
        scan_dir,
        scan_id,
        target,
        relative_path="app/main.py",
        target_kind="git_worktree",
        target_revision=revision,
        include_paths=["app"],
        coverage_mode="scoped_path",
        inventory_strategy="scoped_path",
    )

    completed = run_workbench(state_dir, "complete-scan", "--scan-id", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    sealed_manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert sealed_manifest["scan"]["target"]["kind"] == "git_revision"
    assert sealed_manifest["scan"]["target"]["revision"] == revision
    assert "snapshotDigest" not in sealed_manifest["scan"]["target"]
    assert sealed_manifest["scan"]["scope"]["includePaths"] == ["app"]
    sealed_coverage = read_review_state(state_dir, scan_dir)
    assert sealed_coverage["mode"] == "scoped_path"


def test_full_repository_completion_adopts_registered_revision_kind(tmp_path: Path) -> None:
    # A full-repository bulk scan uses a clean detached checkout. Its worktree
    # draft seals with the same registered revision kind as a path-scoped scan.
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    git_in(target, "checkout", "--detach", revision)
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(state_dir, target, scan_dir)
    assert registered["contract"]["target"]["allowedKinds"] == ["git_revision"]
    scan_id = str(registered["scanId"])
    write_completed_contract(
        scan_dir,
        scan_id,
        target,
        relative_path="README.md",
        target_kind="git_worktree",
        target_revision=revision,
        snapshot_digest=f"codex-security-snapshot/v1:sha256:{'b' * 64}",
    )

    completed = run_workbench(state_dir, "complete-scan", "--scan-id", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["target"]["kind"] == "git_revision"
    assert manifest["scan"]["target"]["revision"] == revision
    assert "snapshotDigest" not in manifest["scan"]["target"]
    assert manifest["scan"]["scope"]["includePaths"] == ["."]
    coverage = read_review_state(state_dir, scan_dir)
    assert coverage["mode"] == "repository"
    assert (scan_dir / "report.md").is_file()


def test_cli_completion_adopts_registered_worktree_kind_for_revision_draft(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    (target / "README.md").write_text("changed after commit\n")
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(state_dir, target, scan_dir)
    contract_target = registered["contract"]["target"]
    assert contract_target["allowedKinds"] == ["git_worktree"]
    scan_id = str(registered["scanId"])
    write_completed_contract(
        scan_dir,
        scan_id,
        target,
        relative_path="README.md",
        target_kind="git_revision",
        target_revision=revision,
    )

    completed = run_workbench(state_dir, "complete-scan", "--scan-id", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    sealed_manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert sealed_manifest["scan"]["target"]["kind"] == "git_worktree"
    assert (
        sealed_manifest["scan"]["target"]["snapshotDigest"]
        == contract_target["requiredSnapshotDigest"]
    )


def test_cli_completion_adopts_diff_kind_with_bound_range_digest(tmp_path: Path) -> None:
    # A range diff binds its own snapshotDigest, so adopting git_diff replaces the
    # draft's whole-worktree digest instead of sealing it as the diff digest.
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    initialize_git_repository(target)
    (target / "README.md").write_text("second fixture\n")
    git_in(target, "commit", "-qam", "Second commit")
    scan_dir = tmp_path / "scan"
    registered = register_cli_scan(
        state_dir,
        target,
        scan_dir,
        scan_target={"kind": "refs", "paths": [], "base": "HEAD~1", "head": "HEAD"},
    )
    assert registered["contract"]["target"]["allowedKinds"] == ["git_diff"]
    scan_id = str(registered["scanId"])
    write_completed_contract(
        scan_dir,
        scan_id,
        target,
        relative_path="README.md",
        target_kind="git_worktree",
        coverage_mode="branch_diff",
        inventory_strategy="diff",
    )

    draft_target = json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["target"]

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    sealed_target = json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["target"]
    assert sealed_target["kind"] == "git_diff"
    assert sealed_target["snapshotDigest"] != draft_target["snapshotDigest"]


def test_completion_populates_coverage_mode_from_selected_scan_mode(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    codex_home = tmp_path / "codex-home"
    cases = [
        ("standard", ".", "repository", "scoped_path"),
        ("standard", "src", "scoped_path", "repository"),
        ("deep", ".", "deep_repository", "repository"),
    ]
    for index, (mode, scope, expected, wrong) in enumerate(cases):
        target = tmp_path / f"target-{index}"
        (target / "src").mkdir(parents=True)
        workspace_id = str(uuid.uuid4())
        create_workspace(
            state_dir,
            workspace_id,
            "--thread-id",
            "thread-completion-binding",
            "--target-path",
            str(target),
        )
        save_workspace(state_dir, workspace_id, str(target), scope, mode)
        scan_id, scan_dir = start_workspace_scan(state_dir, workspace_id, tmp_path / "scans")
        if mode == "deep":
            resume_deep_scan(
                state_dir,
                scan_id,
                "thread-completion-binding",
                environment={"CODEX_HOME": str(codex_home)},
            )
            coordinator_manifest = scan_dir / "coordinator-manifest.json"
            coordinator_manifest.write_text("{}\n")
            with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
                connection.execute(
                    """
                    UPDATE deep_scan_runs
                    SET status = 'succeeded', phase = 'terminal',
                        terminal_reason = 'capped', manifest_path = ?,
                        completed_at = updated_at
                    WHERE scan_id = ?
                    """,
                    (str(coordinator_manifest), scan_id),
                )
        write_completed_contract(
            scan_dir,
            scan_id,
            target,
            include_paths=[scope],
            coverage_mode=wrong,
        )
        completed = scan_command(state_dir, "complete-scan", scan_id)
        assert completed["scan"]["progress"]["status"] == "complete"
        coverage = read_review_state(state_dir, scan_dir)
        assert coverage["mode"] == expected


@pytest.mark.parametrize("omit_metadata", [True, False])
def test_completion_populates_workbench_owned_unsealed_envelope(
    tmp_path: Path, omit_metadata: bool
) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    findings = json.loads((scan_dir / "findings.json").read_text())
    coverage = read_review_state(state_dir, scan_dir)
    manifest["documentType"] = "wrong.manifest"
    manifest["schemaVersion"] = "wrong"
    manifest["scan"]["id"] = "wrong-scan"
    manifest["scan"]["status"] = "running"
    manifest["scan"]["producer"] = {"name": "wrong-producer", "version": "wrong-version"}
    manifest["scan"]["startedAt"] = "wrong"
    manifest["scan"]["completedAt"] = "wrong"
    manifest["scan"]["coverageRef"] = "wrong-coverage.json"
    manifest["scan"]["findingsRef"] = "wrong-findings.json"
    manifest["scan"]["target"]["targetId"] = "wrong-target"
    manifest["scan"]["target"]["displayName"] = "wrong-name"
    manifest["scan"]["target"]["snapshotDigest"] = (
        "codex-security-snapshot/v1:sha256:"
        "1111111111111111111111111111111111111111111111111111111111111111"
    )
    manifest["scan"]["target"]["baseRevision"] = "stale-base"
    manifest["scan"]["target"]["headRevision"] = "stale-head"
    manifest["scan"]["scope"]["includePaths"] = ["wrong/"]
    manifest["scan"]["scope"]["excludePaths"] = ["wrong/"]
    findings["documentType"] = "wrong.findings"
    findings["schemaVersion"] = "wrong"
    findings["scanId"] = "wrong-scan"
    findings["findings"][0]["findingId"] = "csf_wrong"
    findings["findings"][0]["occurrenceId"] = "occ_wrong"
    findings["findings"][0]["fingerprints"] = {
        "algorithm": "codex-security/v0",
        "primary": "codex-security/v0:sha256:wrong",
    }
    coverage["documentType"] = "wrong.coverage"
    coverage["schemaVersion"] = "wrong"
    coverage["scanId"] = "wrong-scan"
    coverage["mode"] = "scoped_path"
    coverage["includePaths"] = ["wrong/"]
    coverage["excludePaths"] = ["wrong/"]
    if omit_metadata:
        for document in (manifest, findings, coverage):
            for field in ("documentType", "schemaVersion", "scanId"):
                document.pop(field, None)
        for field in (
            "id",
            "producer",
            "status",
            "startedAt",
            "completedAt",
            "target",
            "scope",
            "coverageRef",
            "findingsRef",
        ):
            del manifest["scan"][field]
        for field in ("findingId", "occurrenceId", "fingerprints"):
            del findings["findings"][0][field]
        for field in ("mode", "includePaths", "excludePaths"):
            del coverage[field]
    (scan_dir / "scan-manifest.json").write_text(json.dumps(manifest))
    (scan_dir / "findings.json").write_text(json.dumps(findings))
    (scan_dir / "coverage.json").write_text(json.dumps(coverage))

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    sealed_manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    sealed_findings = json.loads((scan_dir / "findings.json").read_text())
    sealed_coverage = read_review_state(state_dir, scan_dir)
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        stored_started_at, stored_completed_at = connection.execute(
            "SELECT started_at, completed_at FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    assert sealed_manifest["documentType"] == "codex-security.scan-manifest"
    assert sealed_manifest["schemaVersion"] == "1.0"
    assert sealed_manifest["scan"]["id"] == scan_id
    assert sealed_manifest["scan"]["status"] == "completed"
    assert sealed_manifest["scan"]["producer"] == {
        "name": "codex-security-plugin",
        "version": source_plugin_version(),
    }
    assert sealed_manifest["scan"]["startedAt"] == stored_started_at
    assert sealed_manifest["scan"]["completedAt"] == stored_completed_at
    assert sealed_manifest["scan"]["completedAt"] == stored_completed_at
    assert "coverageRef" not in sealed_manifest["scan"]
    assert not (scan_dir / "coverage.json").exists()
    assert sealed_manifest["scan"]["findingsRef"] == "findings.json"
    assert sealed_manifest["scan"]["target"]["targetId"] == stable_target_id(target)
    assert sealed_manifest["scan"]["target"]["displayName"] == target.name
    assert "baseRevision" not in sealed_manifest["scan"]["target"]
    assert "headRevision" not in sealed_manifest["scan"]["target"]
    assert sealed_manifest["scan"]["scope"] == {"includePaths": ["."], "excludePaths": []}
    assert sealed_findings["documentType"] == "codex-security.findings"
    assert sealed_findings["schemaVersion"] == "1.0"
    assert sealed_findings["scanId"] == scan_id
    assert sealed_findings["findings"][0]["findingId"].startswith("csf_")
    assert sealed_findings["findings"][0]["occurrenceId"].startswith("occ_")
    assert sealed_findings["findings"][0]["fingerprints"]["algorithm"] == "codex-security/v1"
    assert sealed_coverage["documentType"] == "codex-security.coverage"
    assert sealed_coverage["schemaVersion"] == "1.0"
    assert sealed_coverage["scanId"] == scan_id
    assert sealed_coverage["mode"] == "repository"
    assert sealed_coverage["includePaths"] == ["."]
    assert sealed_coverage["excludePaths"] == []


@pytest.mark.parametrize("invalid_inventory", [None, "", "invalid_strategy", 42])
def test_completion_keeps_recoverable_prewrite_failures_resumable(
    tmp_path: Path,
    invalid_inventory: str | int | None,
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    coverage_path = scan_dir / "coverage.json"
    coverage = read_review_state(state_dir, scan_dir)
    inventory_strategy = coverage["inventoryStrategy"]
    if invalid_inventory is None:
        coverage.pop("inventoryStrategy")
    else:
        coverage["inventoryStrategy"] = invalid_inventory
    coverage_path.write_text(json.dumps(coverage))

    failed = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert failed["returncode"] != 0
    assert "inventoryStrategy" in str(failed["stderr"])
    assert not (scan_dir / "checkpoint-head.json").exists()
    pending = get_scan(state_dir, scan_id)["scan"]
    assert pending["progress"]["status"] == "running"
    coverage["inventoryStrategy"] = inventory_strategy
    coverage_path.write_text(json.dumps(coverage))
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    assert completed["progress"]["status"] == "complete"
    assert completed["findingCount"] == 1


def test_completion_keeps_empty_coverage_defaults(tmp_path: Path) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    coverage_path = scan_dir / "coverage.json"
    coverage_path.write_text("{}")

    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]

    assert completed["progress"]["status"] == "complete"
    assert completed["findingCount"] == 1
    coverage = read_review_state(state_dir, scan_dir)
    assert coverage["inventoryStrategy"] == "repository"


@pytest.mark.parametrize(
    ("command", "defect", "existing_head"),
    [
        ("complete-scan", "target", False),
        ("prepare-scan-completion", "unicode", False),
        ("prepare-scan-completion", "target", True),
        ("complete-scan", "unicode", True),
    ],
)
def test_rejected_completion_restores_parent_head_before_corrected_retry(
    tmp_path: Path, workbench_api, command: str, defect: str, existing_head: bool
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    saved_results = workbench_api["saved_results"]
    manifest_path = scan_dir / "scan-manifest.json"
    findings_path = scan_dir / "findings.json"
    coverage_path = scan_dir / "coverage.json"
    manifest = json.loads(manifest_path.read_text())
    findings = json.loads(findings_path.read_text())
    coverage = read_review_state(state_dir, scan_dir)

    coverage["deferred"] = [{"id": "review", "reason": "Review remains."}]
    write_checkpoint(
        scan_dir / "checkpoints",
        {
            "scanId": scan_id,
            "complete": False,
            "findings": [],
            "coverage": {
                "deferred": [{"id": "other-review", "reason": "Independent earlier review."}],
            },
        },
        mtime_ns=50,
    )
    head_path = scan_dir / "checkpoint-head.json"
    if existing_head:
        checkpoint = write_checkpoint(
            scan_dir / "checkpoints",
            saved_results._parent_scan_draft(scan_id, manifest["scan"], findings, coverage),
            mtime_ns=100,
        )
        head_path.write_text(json.dumps({"checkpoint": checkpoint.name}, indent=3))
        os.utime(head_path, ns=(100, 100))
        saved_results._capture_saved_source(scan_dir, "checkpoint-head.json", scan_id)

    def head_state():
        head = (
            (head_path.read_bytes(), head_path.stat().st_mtime_ns) if head_path.exists() else None
        )
        snapshots = {
            path.name: (path.read_bytes(), path.stat().st_mtime_ns)
            for path in (scan_dir / "checkpoint-heads").glob("*.json")
        }
        return head, snapshots

    previous_head = head_state()
    previous_checkpoints = {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in (scan_dir / "checkpoints").glob("*.json")
    }
    if defect == "target":
        # The workbench binding never owns the remote, so this stays a draft error.
        manifest["scan"]["target"]["remote"] = "not-a-url"
    else:
        coverage["deferred"][0]["reason"] = "Invalid review: \ud800"
    manifest_path.write_text(json.dumps(manifest))
    coverage_path.write_text(json.dumps(coverage))
    for path in (manifest_path, findings_path, coverage_path):
        os.utime(path, ns=(200, 200))
    original_documents = {
        path: path.read_bytes() for path in (manifest_path, findings_path, coverage_path)
    }

    failed = scan_command(state_dir, command, scan_id, check=False)

    assert failed["returncode"] != 0
    assert ("target.remote" if defect == "target" else "coverage") in failed["stderr"]
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"
    assert head_state() == previous_head
    assert {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in (scan_dir / "checkpoints").glob("*.json")
    } == previous_checkpoints
    assert all(path.read_bytes() == contents for path, contents in original_documents.items())
    # Correct the rejected documents without rewriting unchanged findings.
    if defect == "target":
        del manifest["scan"]["target"]["remote"]
        manifest_path.write_text(json.dumps(manifest))
        os.utime(manifest_path, ns=(300, 300))
    coverage["deferred"] = []
    coverage["resolvedDeferred"] = [{"id": "review", "reason": "Review completed."}]

    coverage_path.write_text(json.dumps(coverage))
    os.utime(coverage_path, ns=(300, 300))
    assert findings_path.stat().st_mtime_ns == 200
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]

    assert completed["progress"]["status"] == "complete"
    assert completed["findingCount"] == 1
    final_coverage = read_review_state(state_dir, scan_dir)
    assert final_coverage["deferred"] == []
    assert final_coverage["resolvedDeferred"] == coverage["resolvedDeferred"]


def test_deep_completion_derives_inventory_without_downgrading_coverage(
    tmp_path: Path,
) -> None:
    for index, inventory in enumerate((None, "", "invalid_strategy")):
        case_dir = tmp_path / f"case-{index}"
        case_dir.mkdir()
        state_dir, scan_id, scan_dir = _start_deep_scan_with_draft_findings(case_dir)
        coverage_path = scan_dir / "coverage.json"
        coverage = read_review_state(state_dir, scan_dir)
        if inventory is None:
            coverage.pop("inventoryStrategy")
        else:
            coverage["inventoryStrategy"] = inventory
        coverage_path.write_text(json.dumps(coverage))

        completed = scan_command(state_dir, "complete-scan", scan_id)

        assert completed["scan"]["progress"]["status"] == "complete"
        assert completed["scan"]["findingCount"] == 1
        assert completed["scan"]["warnings"] == []
        sealed_coverage = read_review_state(state_dir, scan_dir)
        assert sealed_coverage["mode"] == "deep_repository"
        assert sealed_coverage["inventoryStrategy"] == "repository"

        assert len(json.loads((scan_dir / "findings.json").read_text())["findings"]) == 1
        assert (scan_dir / "report.md").is_file()


def test_deep_completion_rejects_invalid_target_even_with_recoverable_inventory(
    tmp_path: Path,
) -> None:
    state_dir, scan_id, scan_dir = _start_deep_scan_with_draft_findings(tmp_path)
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    # The workbench binding never owns the remote, so this stays a draft error.
    manifest["scan"]["target"]["remote"] = "not-a-url"
    manifest_path.write_text(json.dumps(manifest))
    coverage_path = scan_dir / "coverage.json"
    coverage = read_review_state(state_dir, scan_dir)
    coverage["inventoryStrategy"] = ""
    coverage_path.write_text(json.dumps(coverage))

    failed = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert failed["returncode"] != 0
    assert "target.remote" in str(failed["stderr"])
    recorded = get_scan(state_dir, scan_id)["scan"]
    assert recorded["progress"]["status"] == "failed"
    assert recorded["resultsRecoveryNeeded"] is True
    assert read_review_state(state_dir, scan_dir)["inventoryStrategy"] == ""

    recovered = scan_command(state_dir, "recover-scan-results", scan_id)["scan"]

    assert recovered["resultsRecoveryNeeded"] is False
    assert json.loads(manifest_path.read_text())["scan"]["target"]["kind"] == "directory_snapshot"
    preserved_coverage = read_review_state(state_dir, scan_dir)
    assert preserved_coverage["inventoryStrategy"] == "repository"

    assert len(json.loads((scan_dir / "findings.json").read_text())["findings"]) == 1


@pytest.mark.parametrize("mode", ["standard", "deep"])
@pytest.mark.parametrize("already_completed", [False, True])
def test_completion_persists_optional_model_projection_warnings(
    tmp_path: Path, mode: str, already_completed: bool
) -> None:
    start = (
        _start_deep_scan_with_draft_findings if mode == "deep" else _start_scan_with_draft_findings
    )
    state_dir, scan_id, scan_dir = start(tmp_path)
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    model = {"summary": "Queue producers and consumers cross a service boundary."}
    manifest["scan"]["threatModel"] = model
    manifest_path.write_text(json.dumps(manifest))
    document = scan_dir / "threatmodel.md"
    if already_completed:
        completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
        assert completed["warnings"] == []
    else:
        document.write_text("# Provisional model\n")
    before = {
        name: (scan_dir / name).read_bytes()
        for name in ("scan-manifest.json", "findings.json", "coverage.json")
        if (scan_dir / name).is_file()
    }
    document.unlink()
    document.mkdir()

    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]

    assert completed["progress"]["status"] == "complete"
    assert completed["findingCount"] == 1
    assert completed["threatModelAvailable"] is True
    assert "threatModelPath" not in completed
    assert "threatModel" not in completed["artifacts"]
    warnings = completed["warnings"]
    assert len(warnings) == 1
    assert warnings[0].startswith("Automatic threat model save failed:")
    assert json.loads(manifest_path.read_text())["scan"]["threatModel"] == model
    assert "warnings" not in json.loads(manifest_path.read_text())["scan"]
    if already_completed:
        assert {name: (scan_dir / name).read_bytes() for name in before} == before
    assert get_scan(state_dir, scan_id)["scan"]["warnings"] == warnings
    assert scan_command(state_dir, "complete-scan", scan_id)["scan"]["warnings"] == warnings


@pytest.mark.cross_platform
@pytest.mark.parametrize("mode", ["standard", "deep"])
@pytest.mark.parametrize("prepare_first", [False, True])
def test_completion_exports_warning_without_workbench_state(
    tmp_path: Path, mode: str, prepare_first: bool
) -> None:
    start = (
        _start_deep_scan_with_draft_findings if mode == "deep" else _start_scan_with_draft_findings
    )
    state_dir, scan_id, scan_dir = start(tmp_path)
    path = scan_dir / "findings.json"
    findings = json.loads(path.read_text())
    findings["findings"][0]["writeup"] = {"reportPath": "findings/missing/missing.md"}
    path.write_text(json.dumps(findings))
    if prepare_first:
        prepared = scan_command(state_dir, "prepare-scan-completion", scan_id)["scan"]
        assert prepared["warnings"]
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    warnings = completed["warnings"]
    assert len(warnings) == 1
    assert warnings[0].startswith("Skipped missing writeup for finding 1:")
    assert json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["warnings"] == warnings
    assert read_review_state(state_dir, scan_dir)["deferred"] == []

    portable = tmp_path / "portable"
    shutil.copytree(scan_dir, portable)
    finalizer = load_script("finalize_scan_contract", module_name="warnings_finalizer")
    sarif = finalizer.build_sarif_projection(portable)
    assert sarif["runs"][0]["invocations"] == [
        {
            "executionSuccessful": True,
            "toolExecutionNotifications": [
                {"level": "warning", "message": {"text": warning}} for warning in warnings
            ],
        }
    ]


@pytest.mark.parametrize("field", ["ruleId", "anchor", "instance"])
def test_completion_rejects_malformed_finding_identity(tmp_path: Path, field: str) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())
    finding = findings["findings"][0]
    owner = finding if field == "ruleId" else finding["identity"]
    owner[field] = "Not a Canonical Slug"
    findings_path.write_text(json.dumps(findings))
    original = findings_path.read_bytes()

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert rejected["returncode"] != 0
    assert "stable lowercase" in rejected["stderr"]
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"
    assert findings_path.read_bytes() == original


@pytest.mark.parametrize("deep", [False, True])
@pytest.mark.parametrize(
    "field",
    [
        "codeEvidence",
        "rootCause",
        "attackPath.dataflow",
        "validation.method",
        "validation.summary",
        "validation.evidenceRefs",
    ],
)
def test_completion_requires_evidence_and_keeps_the_scan_repairable(
    tmp_path: Path, deep: bool, field: str
) -> None:
    start = _start_deep_scan_with_draft_findings if deep else _start_scan_with_draft_findings
    state_dir, scan_id, scan_dir = start(tmp_path)
    findings_path = scan_dir / "findings.json"
    complete = findings_path.read_bytes()
    document = json.loads(complete)
    owner = document["findings"][0]
    *parents, key = field.split(".")
    for parent in parents:
        owner = owner[parent]
    owner.pop(key)
    if field == "codeEvidence":
        for section in ("rootCause", "validation", "attackPath"):
            document["findings"][0][section].pop("evidenceRefs", None)
    findings_path.write_text(json.dumps(document))
    names = ("scan-manifest.json", "findings.json", "coverage.json", "report.md")
    before = {name: (scan_dir / name).read_bytes() for name in names}

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert rejected["returncode"] != 0
    assert "repair the finding records" in rejected["stderr"]
    assert field.removesuffix(".evidenceRefs") in rejected["stderr"]
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"
    assert {name: (scan_dir / name).read_bytes() for name in names} == before

    findings_path.write_bytes(complete)
    result = scan_command(state_dir, "complete-scan", scan_id)
    assert result["scan"]["progress"]["status"] == "complete"
    assert result["scan"]["findingCount"] == 1


def _discovery_draft(state_dir: Path, scan_dir: Path) -> dict[str, Any]:
    return {
        "manifest": json.loads((scan_dir / "scan-manifest.json").read_text()),
        "findings": json.loads((scan_dir / "findings.json").read_text()),
        "reviewState": read_review_state(state_dir, scan_dir),
    }


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("codeEvidence", None),
        ("rootCause", None),
        ("rootCause", "\ufeff"),
        ("attackPath", None),
        ("validation", None),
        ("attackPath.dataflow", {"summary": " \t"}),
        ("validation.evidence", " "),
        ("validation.evidence", [" "]),
        ("validation.evidenceRefs", [" "]),
    ],
)
@pytest.mark.parametrize("explicit_complete", [False, True])
def test_discovery_handoff_requires_evidence_before_acceptance(
    tmp_path: Path, field: str, replacement: Any, explicit_complete: bool
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    documents = _discovery_draft(state_dir, scan_dir)
    scan = documents["manifest"]["scan"]
    scan["scope"]["validationMode"] = "custom_pending"
    scan["complete"] = False
    finding = documents["findings"]["findings"][0]
    *parents, key = field.split(".")
    owner = finding
    for parent in parents:
        owner = owner[parent]
    original = owner.copy()
    owner.pop(key, None)
    if replacement is not None:
        owner[key] = replacement
    if field == "validation.evidence":
        owner.pop("evidenceRefs", None)
    elif field == "validation.evidenceRefs":
        owner.pop("evidence", None)
    drafts = scan_dir / "drafts"
    drafts.mkdir(exist_ok=True)
    staged = drafts / f"{uuid.uuid4()}.json"
    staged.write_text(json.dumps(documents))
    args = ("write-scan-draft", "--scan-id", scan_id, "--draft-path", str(staged))
    assert run_workbench(state_dir, *args)["status"] == "draft_written"
    names = ("scan-manifest.json", "findings.json", "checkpoint-head.json")
    before = {name: (scan_dir / name).read_bytes() for name in names}

    if explicit_complete:
        scan["complete"] = True
    else:
        scan.pop("complete")
    staged.write_text(json.dumps(documents))
    rejected = run_workbench(state_dir, *args, check=False)
    assert rejected["returncode"] != 0
    assert field.removesuffix(".evidence").removesuffix(".evidenceRefs") in rejected["stderr"]
    assert {name: (scan_dir / name).read_bytes() for name in names} == before
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"

    owner.clear()
    owner.update(original)
    staged.write_text(json.dumps(documents))
    assert run_workbench(state_dir, *args)["status"] == "draft_written"
    assert "artifacts" not in json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]


@pytest.mark.parametrize(
    ("recipe", "custom_pending", "accepted"),
    [
        ("standard", True, False),
        ("diff", True, False),
        ("custom", False, False),
        ("custom", True, True),
    ],
)
def test_sdk_discovery_handoff_uses_registered_validation_mode(
    tmp_path: Path, recipe: str, custom_pending: bool, accepted: bool
) -> None:
    if recipe == "diff":
        state_dir, _, scan = _start_diff_scan_with_draft(tmp_path, "range")
        scan_dir = Path(scan["scanDir"])
    else:
        target = tmp_path / "target"
        target.mkdir()
        state_dir, scan_dir = tmp_path / "state", tmp_path / "scan"
        scan = register_cli_scan(state_dir, target, scan_dir, custom_validation=recipe == "custom")
        write_completed_contract(scan_dir, scan["scanId"], target)

    draft = _discovery_draft(state_dir, scan_dir)
    if custom_pending:
        draft["manifest"]["scan"]["scope"]["validationMode"] = "custom_pending"
    del draft["findings"]["findings"][0]["validation"]
    staged = scan_dir / "drafts" / f"{uuid.uuid4()}.json"
    staged.parent.mkdir(exist_ok=True)
    staged.write_text(json.dumps(draft))
    result = run_workbench(
        state_dir,
        "write-scan-draft",
        "--scan-id",
        scan["scanId"],
        "--draft-path",
        str(staged),
        check=False,
    )
    assert (result["returncode"] == 0) is accepted, result["stderr"]
    if not accepted:
        assert "validation" in result["stderr"]


def test_stopped_scan_preserves_findings_with_incomplete_evidence(tmp_path: Path) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    path = scan_dir / "findings.json"
    document = json.loads(path.read_text())
    finding = document["findings"][0]
    for key in ("codeEvidence", "rootCause", "validation", "attackPath"):
        finding.pop(key)
    path.write_text(json.dumps(document))

    fail_scan(state_dir, scan_id, "Review stopped before source proof was recorded.")

    assert get_scan(state_dir, scan_id)["scan"]["findingCount"] == 1
    retained = json.loads(path.read_text())["findings"][0]
    assert all(retained[key] == value for key, value in finding.items())


def test_completion_rejects_canonical_finding_without_identity(tmp_path: Path) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())
    del findings["findings"][0]["identity"]
    findings_path.write_text(json.dumps(findings))
    original = {
        name: (scan_dir / name).read_bytes()
        for name in ("scan-manifest.json", "findings.json", "coverage.json", "report.md")
        if (scan_dir / name).is_file()
    }

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert rejected["returncode"] != 0
    assert "Scan result contains invalid findings" in rejected["stderr"]
    assert "identity" in rejected["stderr"]
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"
    assert {name: (scan_dir / name).read_bytes() for name in original} == original


def test_completion_rejects_bad_findings_and_failed_scan_preserves_valid_rows(
    tmp_path: Path,
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    findings = json.loads((scan_dir / "findings.json").read_text())
    valid = findings["findings"][0]
    missing_summary = copy.deepcopy(valid)
    missing_summary["identity"]["anchor"] = "missing-summary"
    missing_summary["summary"] = ""
    unsafe_location = copy.deepcopy(valid)
    unsafe_location["identity"]["anchor"] = "unsafe-location"
    unsafe_location["locations"][0]["path"] = "../outside.py"
    missing_identity = copy.deepcopy(valid)
    missing_identity["identity"] = {}
    invalid_evidence_id = copy.deepcopy(valid)
    invalid_evidence_id["identity"]["anchor"] = "invalid-evidence-id"
    invalid_evidence_id["codeEvidence"][0]["id"] = "src/extract.py:41"
    invalid_evidence_id["rootCause"] = {
        "summary": "The write occurs before containment is checked.",
        "evidenceRefs": ["src/extract.py:41"],
    }
    findings["findings"].extend(
        [
            missing_summary,
            unsafe_location,
            missing_identity,
            invalid_evidence_id,
            copy.deepcopy(valid),
            None,
        ]
    )
    (scan_dir / "findings.json").write_text(json.dumps(findings))

    original = {
        name: (scan_dir / name).read_bytes()
        for name in ("scan-manifest.json", "findings.json", "coverage.json", "report.md")
        if (scan_dir / name).is_file()
    }

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert rejected["returncode"] != 0
    assert "Scan result contains invalid findings" in rejected["stderr"]
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"
    assert {name: (scan_dir / name).read_bytes() for name in original} == original

    fail_scan(state_dir, scan_id, "Required finding records could not be repaired.")

    stopped = get_scan(state_dir, scan_id)["scan"]
    assert stopped["progress"]["status"] == "failed"
    assert stopped["findingCount"] == 2
    retained = json.loads((scan_dir / "findings.json").read_text())["findings"]
    by_anchor = {row["identity"]["anchor"]: row for row in retained}
    assert set(by_anchor) == {valid["identity"]["anchor"], "invalid-evidence-id"}
    clean = by_anchor[valid["identity"]["anchor"]]
    assert clean["summary"] == valid["summary"]
    assert clean["codeEvidence"] == valid["codeEvidence"]
    repaired = by_anchor["invalid-evidence-id"]
    assert "codeEvidence" not in repaired
    assert repaired["locations"] == valid["locations"]
    assert repaired["rootCause"] == {**invalid_evidence_id["rootCause"], "evidenceRefs": []}

    assert json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["status"] == "failed"
    assert (scan_dir / "report.md").is_file()
    sarif = json.loads((scan_dir / "exports/results.sarif").read_text())
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
    warnings = json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["warnings"]
    assert any("Skipped malformed codeEvidence" in warning for warning in warnings)
    notifications = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert all(
        {"level": "warning", "message": {"text": warning}} in notifications for warning in warnings
    )


def test_completion_rejects_unknown_optional_root_cause_evidence_reference(
    tmp_path: Path,
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    findings_path = scan_dir / "findings.json"
    document = json.loads(findings_path.read_text())
    finding = document["findings"][0]
    evidence_id = finding["codeEvidence"][0]["id"]
    finding["rootCause"] = {
        "summary": "The destination is not constrained to the extraction root.",
        "evidenceRefs": [evidence_id, "missing-evidence"],
    }
    findings_path.write_text(json.dumps(document))

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert rejected["returncode"] != 0
    assert "unknown code-evidence ids: missing-evidence" in rejected["stderr"]
    assert json.loads(findings_path.read_text()) == document
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"

    fail_scan(state_dir, scan_id, "The finding reference could not be repaired.")
    assert get_scan(state_dir, scan_id)["scan"]["findingCount"] == 1
    recovered = json.loads(findings_path.read_text())["findings"][0]
    assert recovered["rootCause"] == {
        "summary": "The destination is not constrained to the extraction root.",
        "evidenceRefs": [evidence_id],
    }
    assert recovered["codeEvidence"] == finding["codeEvidence"]


def test_stopped_recovery_retains_strongest_duplicate_finding_regardless_of_order(
    tmp_path: Path,
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())
    template = findings["findings"][0]
    findings["findings"] = []
    expected = {}
    for dimension, weak, strong in (
        ("severity", ("informational", "high", 1), ("critical", "high", 1)),
        ("confidence", ("critical", "low", 1), ("critical", "high", 1)),
        ("evidence", ("critical", "high", 1), ("critical", "high", 2)),
    ):
        for order, candidates in (("ascending", (weak, strong)), ("descending", (strong, weak))):
            anchor = f"{dimension}-{order}"
            expected[anchor] = (strong, weak)
            pair = []
            for severity, confidence, evidence_count in candidates:
                finding = copy.deepcopy(template)
                finding["identity"]["anchor"] = anchor
                finding["title"] = f"Archive extraction: {anchor}"
                finding["severity"]["level"] = severity
                finding["confidence"]["level"] = confidence
                if evidence_count == 2:
                    evidence = copy.deepcopy(finding["codeEvidence"][0])
                    evidence["id"] = "additional-evidence"
                    finding["codeEvidence"].append(evidence)
                pair.append(finding)

            draft = {**findings, "findings": pair}
            findings_path.write_text(json.dumps(draft))
            rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)
            assert rejected["returncode"] != 0, anchor
            assert "duplicate occurrence identity" in rejected["stderr"], anchor
            assert json.loads(findings_path.read_text()) == draft, anchor
            findings["findings"].extend(pair)

    findings_path.write_text(json.dumps(findings))
    fail_scan(state_dir, scan_id, "Duplicate findings could not be resolved.")
    stopped = get_scan(state_dir, scan_id)["scan"]

    assert stopped["progress"]["status"] == "failed"
    assert stopped["findingCount"] == len(expected)
    assert len(stopped["warnings"]) == len(expected)
    assert all("duplicate logical finding" in warning for warning in stopped["warnings"])

    def strength(finding):
        return (
            finding["severity"]["level"],
            finding["confidence"]["level"],
            len(finding["codeEvidence"]),
        )

    recovered = {
        row["identity"]["anchor"]: row for row in json.loads(findings_path.read_text())["findings"]
    }
    assert recovered.keys() == expected.keys()
    report = (scan_dir / "report.md").read_text()
    for anchor, (strong, weak) in expected.items():
        winner = recovered[anchor]
        assert strength(winner) == strong, anchor
        assert weak in [strength(row) for row in winner["provenance"]["previousFindings"]], anchor
        assert f"\n| [Archive extraction: {anchor}](#finding-" in report, anchor
    results = json.loads((scan_dir / "exports/results.sarif").read_text())["runs"][0]["results"]
    assert len(results) == len(expected)
    assert {(row["properties"]["findingId"], row["properties"]["severity"]) for row in results} == {
        (winner["findingId"], "critical") for winner in recovered.values()
    }


def test_stopped_recovery_preserves_findings_with_invalid_or_duplicate_writeups(
    tmp_path: Path,
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())
    valid = findings["findings"][0]
    linked_report = "findings/linked-writeup/linked-writeup.md"
    linked_path = scan_dir / linked_report
    linked_path.parent.mkdir(parents=True)
    linked_path.write_text("# Verified finding\n")
    symlink_report = "findings/symlink-writeup/symlink-writeup.md"
    symlink_path = scan_dir / symlink_report
    symlink_path.parent.mkdir(parents=True)
    symlink_path.symlink_to(linked_path)

    for anchor, writeup in (
        ("linked-writeup", {"reportPath": linked_report}),
        ("duplicate-writeup", {"reportPath": linked_report}),
        ("missing-writeup", {"reportPath": "findings/missing-writeup/missing-writeup.md"}),
        ("symlink-writeup", {"reportPath": symlink_report}),
        ("unsafe-writeup", {"reportPath": "../outside.md"}),
        ("invalid-writeup", "not an object"),
    ):
        finding = copy.deepcopy(valid)
        finding["identity"]["anchor"] = anchor
        finding["writeup"] = writeup
        findings["findings"].append(finding)
    findings_path.write_text(json.dumps(findings))

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)
    assert rejected["returncode"] != 0
    assert "writeup" in rejected["stderr"]
    assert json.loads(findings_path.read_text()) == findings
    fail_scan(state_dir, scan_id, "Finding writeups could not be repaired.")
    completed = get_scan(state_dir, scan_id)

    assert completed["scan"]["progress"]["status"] == "failed"
    assert completed["scan"]["findingCount"] == 7
    warnings = completed["scan"]["warnings"]
    assert len(warnings) == 5
    assert all(warning.startswith("Skipped malformed writeup for finding") for warning in warnings)
    assert any("duplicate report path" in warning for warning in warnings)
    assert any("inside the scan directory" in warning for warning in warnings)
    assert any("non-symlink" in warning for warning in warnings)
    assert any("schema pattern" in warning for warning in warnings)
    assert any("schema type" in warning for warning in warnings)
    assert "../outside.md" not in " ".join(warnings)
    recovered = {
        finding["identity"]["anchor"]: finding
        for finding in json.loads(findings_path.read_text())["findings"]
    }
    assert recovered["linked-writeup"]["writeup"] == {"reportPath": linked_report}
    for anchor in (
        "duplicate-writeup",
        "missing-writeup",
        "symlink-writeup",
        "unsafe-writeup",
        "invalid-writeup",
    ):
        assert "writeup" not in recovered[anchor]
    assert (scan_dir / "report.md").is_file()


@pytest.mark.cross_platform
@pytest.mark.parametrize("mode", ["standard", "deep"])
def test_completion_retry_preserves_missing_writeup_warning(tmp_path: Path, mode: str) -> None:
    start = (
        _start_deep_scan_with_draft_findings if mode == "deep" else _start_scan_with_draft_findings
    )
    state_dir, scan_id, scan_dir = start(tmp_path)
    path = scan_dir / "findings.json"
    document = json.loads(path.read_text())
    document["findings"][0]["writeup"] = {"reportPath": "findings/missing/missing.md"}
    path.write_text(json.dumps(document))

    database = state_dir / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute(
            "CREATE TRIGGER reject_completion BEFORE UPDATE OF status ON scans "
            "WHEN NEW.status = 'complete' "
            "BEGIN SELECT RAISE(ABORT, 'completion commit failed'); END"
        )
    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)
    assert rejected["returncode"] != 0
    assert "completion commit failed" in rejected["stderr"]
    pending = get_scan(state_dir, scan_id)["scan"]
    assert pending["progress"]["status"] == "running"
    assert json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["artifacts"]
    assert "writeup" not in json.loads(path.read_text())["findings"][0]
    sealed_bytes = {
        name: (scan_dir / name).read_bytes()
        for name in ("scan-manifest.json", "findings.json", "coverage.json", "report.md")
        if (scan_dir / name).is_file()
    }
    with sqlite3.connect(database) as connection:
        connection.execute("DROP TRIGGER reject_completion")

    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]

    assert completed["progress"]["status"] == "complete"
    assert completed["findingCount"] == 1
    assert len(completed["warnings"]) == 1
    assert completed["warnings"][0].startswith("Skipped missing writeup for finding 1:")
    assert (
        json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["warnings"]
        == completed["warnings"]
    )
    finding = json.loads(path.read_text())["findings"][0]
    assert finding["summary"] == document["findings"][0]["summary"]
    assert "writeup" not in finding
    assert pending["warnings"] == completed["warnings"]
    history = run_workbench(state_dir, "list-scans")["scans"]
    assert history[0]["scanId"] == scan_id
    assert history[0]["warnings"] == completed["warnings"]
    assert (
        scan_command(state_dir, "complete-scan", scan_id)["scan"]["warnings"]
        == completed["warnings"]
    )
    assert {name: (scan_dir / name).read_bytes() for name in sealed_bytes} == sealed_bytes


def test_valid_checkpoint_survives_rejected_malformed_replacement_finding(tmp_path: Path) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    findings = json.loads((scan_dir / "findings.json").read_text())
    checkpoint = {
        "scanId": scan_id,
        "findings": copy.deepcopy(findings["findings"]),
        "coverage": read_review_state(state_dir, scan_dir),
    }
    (scan_dir / "checkpoints").mkdir()
    (scan_dir / "checkpoints" / ("a" * 64 + ".json")).write_text(json.dumps(checkpoint))
    findings["findings"][0]["summary"] = ""
    (scan_dir / "findings.json").write_text(json.dumps(findings))
    original = {
        name: (scan_dir / name).read_bytes()
        for name in ("scan-manifest.json", "findings.json", "coverage.json", "report.md")
        if (scan_dir / name).is_file()
    }

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert rejected["returncode"] != 0
    assert "Scan result contains invalid findings" in rejected["stderr"]
    assert {name: (scan_dir / name).read_bytes() for name in original} == original
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"

    fail_scan(state_dir, scan_id, "Replacement finding could not be repaired.")

    stopped = get_scan(state_dir, scan_id)["scan"]
    assert stopped["progress"]["status"] == "failed"
    assert stopped["findingCount"] == 1
    assert stopped["findings"][0]["summary"] == checkpoint["findings"][0]["summary"]


def test_stopped_recovery_keeps_duplicate_finding_with_malformed_history(
    tmp_path: Path,
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    path = scan_dir / "findings.json"
    document = json.loads(path.read_text())
    weak = document["findings"][0]
    weak["provenance"]["previousFindings"] = None
    strong = copy.deepcopy(weak)
    strong["severity"]["level"] = "critical"
    strong["provenance"]["previousFindings"] = "malformed optional history"
    document["findings"].append(strong)
    path.write_text(json.dumps(document))
    fail_scan(state_dir, scan_id, "Duplicate findings could not be resolved.")
    completed = get_scan(state_dir, scan_id)["scan"]
    assert completed["findingCount"] == 1
    finding = json.loads(path.read_text())["findings"][0]
    assert finding["severity"]["level"] == "critical"
    assert any(
        original["severity"]["level"] == "high"
        for original in finding["provenance"]["previousFindings"]
    )


@pytest.mark.parametrize("malformation", ["empty-summary", "surrogate"])
def test_completion_rejects_all_malformed_findings_without_replacing_the_draft(
    tmp_path: Path, malformation: str
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())
    if malformation == "empty-summary":
        findings["findings"][0]["summary"] = ""
        diagnostic = "summary"
    else:
        findings["findings"][0]["severity"]["changeConditions"] = ["\ud800"]
        diagnostic = "well-formed Unicode"
    findings_path.write_text(json.dumps(findings))
    original = {
        name: (scan_dir / name).read_bytes()
        for name in ("scan-manifest.json", "findings.json", "coverage.json", "report.md")
        if (scan_dir / name).is_file()
    }

    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)

    assert rejected["returncode"] != 0
    assert "Scan result contains invalid findings" in rejected["stderr"]
    assert diagnostic in rejected["stderr"]
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"
    assert {name: (scan_dir / name).read_bytes() for name in original} == original
    assert not (scan_dir / "exports/results.sarif").exists()


def test_completion_keeps_verified_receipts_and_downgrades_invalid_coverage(
    tmp_path: Path,
) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    receipt_ref = "artifacts/02_discovery/work_ledger.jsonl"
    receipt_path = scan_dir / receipt_ref
    receipt_path.parent.mkdir(parents=True)
    receipt_path.write_text('{"status":"reviewed"}\n')
    symlink_ref = "artifacts/02_discovery/aliased_work_ledger.jsonl"
    (scan_dir / symlink_ref).symlink_to(receipt_path)
    coverage_path = scan_dir / "coverage.json"
    coverage = read_review_state(state_dir, scan_dir)
    coverage["surfaces"][0]["receiptRefs"] = [
        receipt_ref,
        "report.md",
        "../outside.json",
        "artifacts/02_discovery/missing.jsonl",
        None,
        symlink_ref,
    ]
    coverage_path.write_text(json.dumps(coverage))

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    assert completed["scan"]["findingCount"] == 1
    warnings = completed["scan"]["warnings"]
    assert len(warnings) == 5
    assert all(warning.startswith("Skipped malformed coverage receipt") for warning in warnings)
    assert any("under artifacts/" in warning for warning in warnings)
    assert any("safe repository-relative" in warning for warning in warnings)
    assert any("inside the scan directory" in warning for warning in warnings)
    assert any("expected a string" in warning for warning in warnings)
    assert any("non-symlink" in warning for warning in warnings)
    assert "../outside.json" not in " ".join(warnings)
    sealed_coverage = read_review_state(state_dir, scan_dir)

    assert sealed_coverage["surfaces"][0]["disposition"] == "needs_follow_up"
    assert sealed_coverage["surfaces"][0]["receiptRefs"] == [receipt_ref]
    sealed_manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert receipt_ref in {artifact["path"] for artifact in sealed_manifest["scan"]["artifacts"]}
    assert get_scan(state_dir, scan_id)["scan"]["warnings"] == (warnings)
    assert (scan_dir / "report.md").is_file()


def test_completion_recovers_malformed_coverage_rows(tmp_path: Path) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    coverage_path = scan_dir / "coverage.json"
    coverage = read_review_state(state_dir, scan_dir)
    surface = coverage["surfaces"][0]
    surface["disposition"] = "checked"
    coverage["surfaces"].extend(
        [
            copy.deepcopy(surface),
            None,
            {
                "id": "surface_invalid_risk_area",
                "label": "Invalid risk area",
                "disposition": "reported",
                "receiptRefs": [],
                "riskArea": "",
            },
        ]
    )
    coverage["explicitExclusions"] = [
        {"pattern": "docs/", "reason": "Documentation only."},
        {"pattern": "vendor/"},
    ]
    coverage["deferred"] = [
        {
            "id": "deferred_archive_review",
            "reason": "Archive extraction requires a follow-up review.",
            "surfaceIds": [surface["id"]],
        },
        {"id": "deferred_missing_reason"},
    ]
    coverage_path.write_text(json.dumps(coverage))

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    assert completed["scan"]["findingCount"] == 1
    warnings = completed["scan"]["warnings"]
    assert any("review disposition could not be verified" in warning for warning in warnings)
    assert any("duplicate surface id" in warning for warning in warnings)
    assert any("expected an object" in warning for warning in warnings)
    assert any("riskArea" in warning for warning in warnings)
    assert any("coverage exclusion" in warning for warning in warnings)
    assert any("deferred coverage item" in warning for warning in warnings)
    sealed_coverage = read_review_state(state_dir, scan_dir)

    assert len(sealed_coverage["surfaces"]) == 1
    assert sealed_coverage["surfaces"][0]["disposition"] == "needs_follow_up"
    assert sealed_coverage["explicitExclusions"] == [
        {"pattern": "docs/", "reason": "Documentation only."}
    ]
    assert sealed_coverage["deferred"] == [
        {
            "id": "deferred_archive_review",
            "reason": "Archive extraction requires a follow-up review.",
            "surfaceIds": [surface["id"]],
        }
    ]


def test_completion_recovers_malformed_coverage_collections(tmp_path: Path) -> None:
    state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(tmp_path)
    coverage_path = scan_dir / "coverage.json"
    coverage = read_review_state(state_dir, scan_dir)
    coverage["surfaces"] = {"id": "not-an-array"}
    coverage["explicitExclusions"] = None
    coverage["deferred"] = "later"
    coverage_path.write_text(json.dumps(coverage))

    completed = scan_command(state_dir, "complete-scan", scan_id)

    assert completed["scan"]["progress"]["status"] == "complete"
    assert completed["scan"]["findingCount"] == 1
    assert len(completed["scan"]["warnings"]) == 3
    sealed_coverage = read_review_state(state_dir, scan_dir)

    assert sealed_coverage["surfaces"] == []
    assert sealed_coverage["explicitExclusions"] == []
    assert sealed_coverage["deferred"] == []
    assert (scan_dir / "report.md").is_file()


def test_completion_recovers_malformed_hardening_portfolios(tmp_path: Path) -> None:
    for case, hardening in (
        ("invalid-object", "not an object"),
        ("unsafe-path", {"portfolioPath": "../outside.md"}),
        ("missing-file", {"portfolioPath": "hardening/hardening.md"}),
        ("symlink", {"portfolioPath": "hardening/hardening.md"}),
    ):
        case_dir = tmp_path / case
        case_dir.mkdir()
        state_dir, scan_id, scan_dir = _start_scan_with_draft_findings(case_dir)
        manifest_path = scan_dir / "scan-manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["scan"]["hardening"] = hardening
        manifest_path.write_text(json.dumps(manifest))
        if case == "symlink":
            portfolio = scan_dir / "hardening/hardening.md"
            portfolio.parent.mkdir(parents=True)
            portfolio.symlink_to(scan_dir / "report.md")

        completed = scan_command(state_dir, "complete-scan", scan_id)

        assert completed["scan"]["progress"]["status"] == "complete", case
        assert completed["scan"]["findingCount"] == 1, case
        warnings = completed["scan"]["warnings"]
        assert len(warnings) == 1, case
        assert warnings[0].startswith("Skipped malformed hardening portfolio:"), case
        assert "../outside.md" not in warnings[0], case
        assert "hardening" not in json.loads(manifest_path.read_text())["scan"], case
        assert (scan_dir / "report.md").is_file(), case
