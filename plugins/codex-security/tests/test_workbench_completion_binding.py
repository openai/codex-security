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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from workbench_test_support import (
    create_saved_workspace,
    create_workspace,
    empty_target_paths,
    empty_target_scan,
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
    start_delivered_scan,
    start_workspace_scan,
    workspace_command,
    write_checkpoint,
    write_completed_contract,
)


@dataclass
class Draft:
    state: Path
    scan_id: str
    directory: Path

    def run(self, command="complete-scan", *args):
        return scan_command(self.state, command, self.scan_id, *args)["scan"]

    def reject(self, message, command="complete-scan"):
        result = scan_command(self.state, command, self.scan_id, check=False)
        assert result["returncode"] != 0
        assert message in result["stderr"]

    def reject_without_writes(self, message, command="complete-scan"):
        original = self.artifacts()
        self.reject(message, command)
        assert self.run("get-scan")["progress"]["status"] == "running"
        assert self.artifacts() == original

    def stop(self):
        return self.run("fail-scan", "--message", "Scan interrupted.")

    def read(self, name):
        return json.loads((self.directory / f"{name}.json").read_text())

    def write(self, name, document):
        (self.directory / f"{name}.json").write_text(json.dumps(document))

    def manifest(self):
        return self.read("scan-manifest")["scan"]

    def findings(self):
        return self.read("findings")["findings"]

    def set_findings(self, *findings):
        self.write("findings", {**self.read("findings"), "findings": findings})

    def coverage(self):
        return read_review_state(self.state, self.directory)

    def artifacts(self):
        names = (
            "scan-manifest.json",
            "findings.json",
            "report.md",
            "coverage.json",
            "exports/results.sarif",
        )
        return {
            name: (self.directory / name).read_bytes()
            for name in names
            if (self.directory / name).is_file()
        }

    def db(self):
        return sqlite3.connect(self.state / "workbench.sqlite3")


@pytest.fixture
def draft(tmp_path, request):
    if getattr(request, "param", None) == "deep":
        return _deep_draft(tmp_path)
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    write_completed_contract(directory, scan_id, target)
    return Draft(state, scan_id, directory)


@pytest.fixture
def deep_draft(tmp_path):
    return _deep_draft(tmp_path)


def _deep_draft(tmp_path):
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
    return Draft(state_dir, scan_id, scan_dir)


def register_cli_scan(
    state_dir: Path,
    target: Path,
    scan_dir: Path,
    *,
    scan_target: dict[str, Any] | None = None,
    recipe_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    scan_dir.mkdir(mode=0o700)
    recipe = {**(recipe_fields or {}), **repository_recipe(target)}
    if scan_target:
        recipe["target"] = scan_target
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


def test_refresh_scope_count_preserves_reported_count_for_invalid_reports(
    running_directory_scope, tmp_path: Path
) -> None:
    state, scan_id, report = running_directory_scope
    write_scoped_count(report, scan_id, tmp_path / "repo", 3)
    assert scan_command(state, "update-progress", scan_id, "--refresh-scope-file-count") == {
        "scopeFileCount": 3
    }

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
    write_scoped_count(report, scan_id, repo, reported_count)
    args = ("--message", "Stopped.") if command == "fail-scan" else ()
    scan_command(state, command, scan_id, *args)
    assert get_scan(state, scan_id)["scan"]["progress"]["coverage"]["filesTotal"] == reported_count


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


@pytest.mark.cross_platform
@pytest.mark.parametrize("missing_object", ["head_blob", "base_blob", "base_tree"])
def test_diff_registration_does_not_fetch_missing_local_objects(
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

    registered = register_cli_scan(
        tmp_path / "state",
        target,
        tmp_path / "scan",
        scan_target={"kind": "refs", "paths": [], "base": base, "head": "HEAD"},
    )
    if missing_object == "base_tree":
        draft = Draft(tmp_path / "state", registered["scanId"], tmp_path / "scan")
        with draft.db() as db:
            db.row_factory = sqlite3.Row
            scan = db.execute("SELECT * FROM scans WHERE id = ?", (draft.scan_id,)).fetchone()
        with pytest.raises(SystemExit, match="Diff inventory was unavailable"):
            load_script("workbench_db").requested_finding_scope(scan)
    assert (
        subprocess.run(
            ["git", "-C", str(target), "cat-file", "-e", oid],
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
        ).returncode
        != 0
    )


@pytest.mark.cross_platform
@pytest.mark.parametrize("entry_point", ["register-cli-scan", "start-scan"])
def test_working_tree_change_during_preparation_prevents_registration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry_point: str
) -> None:
    state_dir, target = tmp_path / "state", tmp_path / "target"
    head = initialize_git_repository(target)
    source = target / "README.md"
    source.write_text("selected version\n")
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state_dir))
    db = load_script("workbench_db")
    capture_scopes = db.capture_source_scopes

    def capture_then_change(*args, **kwargs):
        scopes = capture_scopes(*args, **kwargs)
        source.write_text("changed during registration\n")
        return scopes

    monkeypatch.setattr(db, "capture_source_scopes", capture_then_change)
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


def _diff_draft(tmp_path, kind):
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
    return Draft(state_dir, registered["scanId"], Path(registered["scanDir"])), diff_target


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


@pytest.mark.parametrize("kind", ["commit", "range", "working_tree"])
def test_completion_binds_diff_snapshot_digest(tmp_path, kind):
    draft, diff = _diff_draft(tmp_path, kind)
    manifest = draft.read("scan-manifest")
    if kind == "range":
        manifest["scan"]["target"]["kind"] = "git_worktree"
        del manifest["scan"]["target"]["baseRevision"]
        del manifest["scan"]["target"]["headRevision"]
    elif kind == "commit":
        manifest["scan"]["target"].update(baseRevision="wrong", revision="stale")
        del manifest["scan"]["target"]["snapshotDigest"]
    draft.write("scan-manifest", manifest)
    assert draft.run("prepare-scan-completion")["progress"]["status"] == "running"
    target = draft.manifest()["target"]
    assert "revision" not in target
    assert (target["kind"], target["baseRevision"], target["headRevision"]) == (
        "git_diff",
        diff["baseRevision"],
        diff["headRevision"],
    )
    if kind == "working_tree":
        assert target["snapshotDigest"] == diff["contentDigest"]
    else:
        # The external diff identity binds both commits and the selection kind.
        identity = f"codex-security-diff/v1\0{kind}\0{diff['baseRevision']}\0{diff['headRevision']}"
        assert (
            target["snapshotDigest"]
            == f"codex-security-snapshot/v1:sha256:{hashlib.sha256(identity.encode()).hexdigest()}"
        )
    assert draft.manifest()["artifacts"]
    sealed = draft.artifacts()
    assert draft.run()["progress"]["status"] == "complete"
    assert draft.artifacts() == sealed


@pytest.mark.parametrize("kind", ["paths", "commit", "range", "working_tree"])
@pytest.mark.parametrize("connected", [False, True])
def test_completion_requires_a_location_in_the_selected_files(tmp_path, kind, connected):
    if kind == "paths":
        target = tmp_path / "target"
        initialize_git_repository(target)
        state, directory = tmp_path / "state", tmp_path / "scan"
        registered = register_cli_scan(
            state, target, directory, scan_target={"kind": "paths", "paths": ["README.md"]}
        )
        draft = Draft(state, registered["scanId"], directory)
        write_completed_contract(directory, draft.scan_id, target)
    else:
        draft, _ = _diff_draft(tmp_path, kind)
    finding = draft.findings()[0]
    finding["locations"] = [{"path": "helper.py", "startLine": 1}]
    if connected:
        finding["locations"].append({"path": "README.md", "startLine": 1})
    draft.set_findings(finding)
    result = draft.run()
    assert result["findingCount"] == int(connected)
    assert [item["locations"] for item in draft.findings()] == (
        [finding["locations"]] if connected else []
    )


def test_completion_preserves_legacy_sealed_diff_snapshot_digest(tmp_path):
    draft, _ = _diff_draft(tmp_path, "range")
    _seal_draft(draft.directory, tmp_path / "target")
    sealed = draft.artifacts()
    for command in ("prepare-scan-completion", "complete-scan", "complete-scan"):
        draft.run(command)
        assert draft.artifacts() == sealed


def test_stopped_recovery_preserves_legacy_diff_snapshot(tmp_path):
    draft, _ = _diff_draft(tmp_path, "commit")
    manifest = draft.read("scan-manifest")
    manifest["scan"]["status"] = "failed"
    draft.write("scan-manifest", manifest)
    _seal_draft(draft.directory, tmp_path / "target")
    findings = draft.findings()
    with draft.db() as db:
        db.execute(
            "UPDATE scans SET status='failed', completed_at=?, failure_message='Stopped.' WHERE id=?",
            (manifest["scan"]["completedAt"], draft.scan_id),
        )
    assert draft.run("recover-scan-results")["progress"]["status"] == "failed"
    assert draft.manifest()["preservedSources"]
    late_review = {"id": "late-review", "reason": "Review remains pending.", "paths": ["README.md"]}
    write_checkpoint(
        draft.directory / "checkpoints",
        {"scanId": draft.scan_id, "findings": [], "coverage": {"deferred": [late_review]}},
    )
    draft.run("recover-scan-results")
    assert (
        draft.manifest()["target"]["snapshotDigest"]
        == f"codex-security-snapshot/v1:sha256:{'a' * 64}"
    )
    assert draft.findings() == findings
    assert late_review in draft.coverage()["deferred"]
    sealed = draft.artifacts()
    draft.run("recover-scan-results")
    assert draft.artifacts() == sealed


@pytest.mark.parametrize(
    ("kind", "authored", "scoped"),
    [
        ("directory_snapshot", None, True),
        ("git_revision", {}, True),
        ("git_revision", {"kind": "git_worktree"}, False),
        ("git_worktree", {"kind": "git_revision"}, False),
    ],
)
def test_completion_uses_the_registered_target_and_scope(tmp_path, kind, authored, scoped):
    state, repo, directory = tmp_path / "state", tmp_path / "repo", tmp_path / "scan"
    revision = None
    if kind == "directory_snapshot":
        repo.mkdir()
    else:
        revision = initialize_git_repository(repo)
        if kind == "git_worktree":
            (repo / "README.md").write_text("dirty")
        else:
            git_in(repo, "checkout", "--detach", revision)
    for name in ("src", "tests"):
        (repo / name).mkdir()
    paths = ["src", "tests"] if scoped else ["."]
    registered = register_cli_scan(
        state, repo, directory, scan_target={"kind": "paths", "paths": paths} if scoped else None
    )
    contract = registered["contract"]["target"]
    assert contract["allowedKinds"] == [kind]
    assert contract["targetId"] == registered["targetId"]
    assert contract["displayName"] == repo.name
    expected = {"kind": kind, "targetId": registered["targetId"], "displayName": repo.name}
    if revision:
        assert registered["targetRevision"] == revision
        expected["revision"] = revision
    if kind == "git_revision":
        assert "requiredSnapshotDigest" not in contract
    else:
        expected["snapshotDigest"] = contract["requiredSnapshotDigest"]

    draft = Draft(state, registered["scanId"], directory)
    documents = write_completed_contract(
        directory,
        draft.scan_id,
        repo,
        write_report=False,
        coverage_mode="repository" if scoped else "scoped_path",
    )
    manifest = documents["manifest"]
    if authored is None:
        del manifest["scan"]["target"]
        del manifest["scan"]["scope"]
    elif not authored:
        manifest["scan"].update(target={}, scope={})
    else:
        manifest["scan"]["target"].update(authored, revision=revision)
    draft.write("scan-manifest", manifest)
    result = draft.run()
    assert result["progress"]["status"] == "complete"
    assert result["findingCount"] == 1
    assert result["reportAvailable"]
    assert (directory / "report.md").is_file()
    assert draft.manifest()["target"] == expected
    assert draft.manifest()["scope"] == {"includePaths": paths, "excludePaths": []}
    coverage = draft.coverage()
    assert coverage["mode"] == ("scoped_path" if scoped else "repository")
    assert (coverage["includePaths"], coverage["excludePaths"]) == (paths, [])


def test_prepared_completion_does_not_publish_scan_before_acceptance(draft):
    assert draft.run("prepare-scan-completion")["progress"]["status"] == "running"
    manifest = draft.manifest()
    assert manifest["artifacts"]
    with draft.db() as db:
        assert db.execute("SELECT status, seal_manifest_digest FROM scans").fetchone() == (
            "running",
            None,
        )
    assert draft.run()["progress"]["status"] == "complete"
    with draft.db() as db:
        assert db.execute("SELECT status, completed_at FROM scans").fetchone() == (
            "complete",
            manifest["completedAt"],
        )


@pytest.mark.parametrize(
    "timestamp", ["2026-10-08T03:00:00.123456+02:00", "2026-10-08T01:00:00.123Z"]
)
def test_sealed_revision_indexes_findings_with_literal_timestamp(tmp_path, timestamp):
    state, repo, directory = tmp_path / "state", tmp_path / "repo", tmp_path / "scan"
    revision = initialize_git_repository(repo)
    registered = register_cli_scan(state, repo, directory)
    draft = Draft(state, registered["scanId"], directory)
    docs = write_completed_contract(
        directory,
        draft.scan_id,
        repo,
        relative_path="README.md",
        target_kind="git_revision",
        target_revision=revision,
    )
    manifest = docs["manifest"]
    manifest["scan"]["completedAt"] = timestamp
    del manifest["scan"]["target"]["snapshotDigest"]
    draft.write("scan-manifest", manifest)
    _seal_draft(directory, repo)
    sealed = draft.artifacts()
    assert draft.run()["progress"]["status"] == "complete"
    assert draft.artifacts() == sealed
    with draft.db() as db:
        assert db.execute("SELECT created_at,updated_at FROM findings").fetchall() == [
            (timestamp, timestamp)
        ]


def test_incompatible_sealed_deep_scan_remains_recoverable(deep_draft):
    deep_draft.run("prepare-scan-completion")
    path = deep_draft.directory / "scan-manifest.json"
    original = path.read_bytes()
    deep_draft.write("scan-manifest", {**json.loads(original), "schemaVersion": "999.0"})
    deep_draft.reject_without_writes("schemaVersion")
    path.write_bytes(original)
    assert deep_draft.run()["progress"]["status"] == "complete"


def test_rejected_prepared_completion_can_be_marked_failed(draft):
    draft.run("prepare-scan-completion")
    (draft.directory / "findings.json").write_text("corrupted\n")
    draft.reject("findings.json")
    draft.stop()
    assert draft.run("get-scan")["progress"]["status"] == "failed"


@pytest.mark.parametrize("missing", [False, True], ids=["stale", "omitted"])
def test_completion_populates_workbench_owned_unsealed_envelope(draft, tmp_path, missing):
    manifest = draft.read("scan-manifest")
    summary = manifest["scan"]
    findings = draft.read("findings")
    coverage = draft.coverage()

    def corrupt(document, *fields):
        for field in fields:
            if missing:
                document.pop(field, None)
            else:
                document[field] = "stale"

    for document in (manifest, findings, coverage):
        corrupt(document, "documentType", "schemaVersion")
    corrupt(
        summary,
        "id",
        "producer",
        "status",
        "startedAt",
        "completedAt",
        "coverageRef",
        "findingsRef",
    )
    corrupt(
        summary["target"],
        "targetId",
        "displayName",
        "snapshotDigest",
        "baseRevision",
        "headRevision",
    )
    corrupt(summary["scope"], "includePaths", "excludePaths")
    corrupt(findings, "scanId")
    corrupt(findings["findings"][0], "findingId", "occurrenceId", "fingerprints")
    corrupt(coverage, "scanId", "mode", "includePaths", "excludePaths")
    draft.write("scan-manifest", manifest)
    draft.write("findings", findings)
    draft.write("coverage", coverage)
    draft.run()
    summary, findings, coverage = draft.manifest(), draft.read("findings"), draft.coverage()
    for name, document in [
        ("scan-manifest", draft.read("scan-manifest")),
        ("findings", findings),
        ("coverage", coverage),
    ]:
        assert document["documentType"] == f"codex-security.{name}"
        assert document["schemaVersion"] == "1.0"
    assert summary["id"] == findings["scanId"] == coverage["scanId"] == draft.scan_id
    assert summary["producer"] == {
        "name": "codex-security-plugin",
        "version": source_plugin_version(),
    }
    with draft.db() as db:
        started, completed = db.execute("SELECT started_at,completed_at FROM scans").fetchone()
    assert summary["startedAt"] == started
    assert summary["completedAt"] == completed
    assert summary["status"] == "completed"
    assert summary["findingsRef"] == "findings.json"
    assert "coverageRef" not in summary
    assert not (draft.directory / "coverage.json").exists()
    assert not {"baseRevision", "headRevision"}.intersection(summary["target"])
    (finding,) = findings["findings"]
    assert finding["findingId"].startswith("csf_")
    assert finding["occurrenceId"].startswith("occ_")
    assert finding["fingerprints"]["algorithm"] == "codex-security/v1"


@pytest.mark.parametrize("strategy", [None, "unknown", 42])
def test_bad_inventory_can_be_corrected_before_sealing(draft, strategy):
    coverage = draft.coverage()
    if strategy is None:
        del coverage["inventoryStrategy"]
    else:
        coverage["inventoryStrategy"] = strategy
    draft.write("coverage", coverage)
    draft.reject_without_writes("inventoryStrategy")
    assert not (draft.directory / "checkpoint-head.json").exists()
    coverage["inventoryStrategy"] = "repository"
    draft.write("coverage", coverage)
    assert draft.run()["findingCount"] == 1


def test_empty_coverage_uses_repository_inventory(draft):
    draft.write("coverage", {})
    assert draft.run()["findingCount"] == 1
    assert draft.coverage()["inventoryStrategy"] == "repository"


def test_rejected_completion_preserves_independent_checkpoint(publication_scan, monkeypatch):
    scan = publication_scan(mode="standard")
    deferred = [{"id": "another-review", "reason": "Independent work."}]

    def reject(*args, **kwargs):
        scan.checkpoint(scan.scan_dir, deferred=deferred)
        raise OSError("Preparation failed")

    completion = scan.api["complete_scan_locked"]
    monkeypatch.setitem(completion.__globals__, "_prepare_scan_finalization", reject)
    with pytest.raises(OSError, match="Preparation failed"):
        scan.complete()

    [checkpoint] = (scan.scan_dir / "checkpoints").glob("*.json")
    assert json.loads(checkpoint.read_text())["coverage"]["deferred"] == deferred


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
    draft, workbench_api, command: str, defect: str, existing_head: bool
) -> None:
    state_dir, scan_id, scan_dir = draft.state, draft.scan_id, draft.directory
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

    if defect == "target":
        # The workbench binding never owns the remote, so this stays a draft error.
        manifest["scan"]["target"]["remote"] = "not-a-url"
    else:
        coverage["deferred"][0]["reason"] = "Invalid review: \ud800"
    manifest_path.write_text(json.dumps(manifest))
    coverage_path.write_text(json.dumps(coverage))
    for path in (manifest_path, findings_path, coverage_path):
        os.utime(path, ns=(200, 200))

    def saved_files():
        return {
            path: (path.read_bytes(), path.stat().st_mtime_ns) for path in scan_dir.rglob("*.json")
        }

    original = saved_files()
    draft.reject("target.remote" if defect == "target" else "coverage", command)
    assert draft.run("get-scan")["progress"]["status"] == "running"
    assert saved_files() == original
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


@pytest.mark.parametrize("strategy", [None, "unknown", "deep_repository_repeated_discovery"])
def test_deep_completion_derives_inventory_without_downgrading_coverage(deep_draft, strategy):
    coverage = deep_draft.coverage()
    coverage["mode"] = "repository"
    if strategy is None:
        del coverage["inventoryStrategy"]
    else:
        coverage["inventoryStrategy"] = strategy
    deep_draft.write("coverage", coverage)
    result = deep_draft.run()
    assert result["findingCount"] == 1
    assert result["warnings"] == []
    saved = deep_draft.coverage()
    assert (saved["mode"], saved["inventoryStrategy"]) == ("deep_repository", "repository")


def test_deep_completion_rejects_invalid_target_even_with_recoverable_inventory(deep_draft):
    manifest = deep_draft.read("scan-manifest")
    manifest["scan"]["target"]["remote"] = "not-a-url"
    deep_draft.write("scan-manifest", manifest)
    deep_draft.write("coverage", {**deep_draft.coverage(), "inventoryStrategy": ""})
    deep_draft.reject("target.remote")
    stopped = deep_draft.run("get-scan")
    assert stopped["progress"]["status"] == "failed"
    assert stopped["resultsRecoveryNeeded"]
    assert deep_draft.coverage()["inventoryStrategy"] == ""
    assert not deep_draft.run("recover-scan-results")["resultsRecoveryNeeded"]
    assert deep_draft.manifest()["target"]["kind"] == "directory_snapshot"
    assert deep_draft.coverage()["inventoryStrategy"] == "repository"
    assert len(deep_draft.findings()) == 1


@pytest.mark.parametrize(
    ("draft", "completed"), [("deep", False), ("standard", True)], indirect=["draft"]
)
def test_optional_model_projection_warning_stays_local(draft, completed):
    manifest = draft.read("scan-manifest")
    model = {"summary": "The queue crosses a service boundary."}
    manifest["scan"]["threatModel"] = model
    draft.write("scan-manifest", manifest)
    document = draft.directory / "threatmodel.md"
    if completed:
        assert draft.run()["warnings"] == []
        document.unlink()
    before = draft.artifacts()
    document.mkdir()
    result = draft.run()
    assert result["progress"]["status"] == "complete"
    assert result["threatModelAvailable"]
    assert "threatModelPath" not in result
    assert "threatModel" not in result["artifacts"]
    (warning,) = result["warnings"]
    assert warning.startswith("Automatic threat model save failed:")
    assert draft.manifest()["threatModel"] == model
    assert "warnings" not in draft.manifest()
    if completed:
        assert draft.artifacts() == before
    assert draft.run("get-scan")["warnings"] == draft.run()["warnings"] == [warning]


@pytest.mark.parametrize(
    ("part", "field", "value", "error"),
    [
        (None, "ruleId", "Bad Slug", "stable lowercase"),
        ("identity", "anchor", "Bad Slug", "stable lowercase"),
        ("identity", "instance", "Bad Slug", "stable lowercase"),
        (None, "identity", None, "identity"),
        (None, "summary", "", "summary"),
        ("severity", "changeConditions", ["\ud800"], "well-formed Unicode"),
    ],
)
def test_invalid_finding_leaves_draft_resumable(draft, part, field, value, error):
    (finding,) = draft.findings()
    owner = finding[part] if part else finding
    if value is None:
        del owner[field]
    else:
        owner[field] = value
    draft.set_findings(finding)
    draft.reject_without_writes(error)


def test_stopped_recovery_keeps_valid_findings_and_drops_malformed_optional_evidence(draft):
    (valid,) = draft.findings()

    def row(anchor, **fields):
        return {**valid, "identity": {**valid["identity"], "anchor": anchor}, **fields}

    evidence_id = "src/extract.py:41"
    root_cause = {"summary": "Write before containment check.", "evidenceRefs": [evidence_id]}
    draft.set_findings(
        valid,
        row("missing-summary", summary=""),
        row("unsafe-location", locations=[{**valid["locations"][0], "path": "../outside.py"}]),
        row("missing-identity", identity={}),
        row(
            "repairable",
            codeEvidence=[{**valid["codeEvidence"][0], "id": evidence_id}],
            rootCause=root_cause,
        ),
        None,
    )
    draft.reject_without_writes("invalid findings")
    draft.stop()
    retained = {f["identity"]["anchor"]: f for f in draft.findings()}
    assert set(retained) == {valid["identity"]["anchor"], "repairable"}
    clean = retained[valid["identity"]["anchor"]]
    assert clean["summary"] == valid["summary"]
    assert clean["codeEvidence"] == valid["codeEvidence"]
    repaired = retained["repairable"]
    assert "codeEvidence" not in repaired
    assert repaired["locations"] == valid["locations"]
    assert repaired["rootCause"] == {**root_cause, "evidenceRefs": []}
    assert draft.manifest()["status"] == "failed"
    warnings = draft.manifest()["warnings"]
    assert any("Skipped malformed codeEvidence" in w for w in warnings)
    sarif = json.loads((draft.directory / "exports/results.sarif").read_text())
    (invocation,) = sarif["runs"][0]["invocations"]
    assert invocation["executionSuccessful"] is False
    texts = [
        n["message"]["text"]
        for n in invocation["toolExecutionNotifications"]
        if n["level"] == "warning"
    ]
    assert set(warnings) <= set(texts)


def test_stopped_recovery_filters_unknown_root_cause_references(draft):
    (finding,) = draft.findings()
    evidence_id = finding["codeEvidence"][0]["id"]
    valid = {
        "summary": "The destination leaves the extraction root.",
        "evidenceRefs": [evidence_id],
    }
    finding["rootCause"] = {**valid, "evidenceRefs": [evidence_id, "missing-evidence"]}
    draft.set_findings(finding)
    draft.reject_without_writes("unknown code-evidence ids: missing-evidence")
    draft.stop()
    (recovered,) = draft.findings()
    assert recovered["rootCause"] == valid
    assert recovered["codeEvidence"] == finding["codeEvidence"]


def test_stopped_recovery_keeps_strongest_duplicates_and_their_history(draft):
    (template,) = draft.findings()

    def candidate(anchor, severity, confidence, count):
        finding = copy.deepcopy(template)
        finding["identity"]["anchor"] = anchor
        finding["title"] = f"Archive extraction: {anchor}"
        finding["severity"]["level"] = severity
        finding["confidence"]["level"] = confidence
        if count == 2:
            finding["codeEvidence"].append(
                {**finding["codeEvidence"][0], "id": "additional-evidence"}
            )
        return finding

    def strength(row):
        return row["severity"]["level"], row["confidence"]["level"], len(row["codeEvidence"])

    pairs = {
        "severity": (("critical", "low", 1), ("high", "high", 2)),
        "confidence": (("critical", "high", 1), ("critical", "low", 2)),
        "evidence": (("critical", "high", 2), ("critical", "high", 1)),
    }
    candidates = []
    for anchor, (winner, loser) in pairs.items():
        versions = (winner, winner, loser) if anchor == "confidence" else (loser, winner)
        candidates.extend(candidate(anchor, *version) for version in versions)
    draft.set_findings(*candidates)
    draft.reject_without_writes("duplicate occurrence identity")
    candidates[0]["provenance"]["previousFindings"] = None
    candidates[1]["provenance"]["previousFindings"] = "malformed optional history"
    draft.set_findings(*candidates)
    draft.stop()
    stopped = draft.run("get-scan")
    assert stopped["findingCount"] == len(pairs)
    duplicates = len(candidates) - len(pairs)
    assert sum("duplicate logical finding" in w for w in stopped["warnings"]) == duplicates
    recovered = {row["identity"]["anchor"]: row for row in draft.findings()}
    report = (draft.directory / "report.md").read_text()
    for anchor, (winner, loser) in pairs.items():
        selected = recovered[anchor]
        assert strength(selected) == winner
        (previous,) = selected["provenance"]["previousFindings"]
        assert strength(previous) == loser
        assert f"[Archive extraction: {anchor}](#finding-" in report
    results = json.loads((draft.directory / "exports/results.sarif").read_text())["runs"][0][
        "results"
    ]
    assert len(results) == len(pairs)
    assert {(r["properties"]["findingId"], r["properties"]["severity"]) for r in results} == {
        (r["findingId"], "critical") for r in recovered.values()
    }


def test_stopped_recovery_keeps_findings_but_removes_invalid_writeups(draft):
    (base,) = draft.findings()
    published = "findings/linked/linked.md"
    symlink = "findings/alias/alias.md"
    path = draft.directory / published
    path.parent.mkdir(parents=True)
    path.write_text("# Verified finding\n")
    alias = draft.directory / symlink
    alias.parent.mkdir()
    alias.symlink_to(path)
    reports = {
        "linked": {"reportPath": published},
        "duplicate": {"reportPath": published},
        "missing": {"reportPath": "findings/missing/missing.md"},
        "alias": {"reportPath": symlink},
        "unsafe": {"reportPath": "../outside.md"},
        "invalid": "not an object",
    }
    draft.set_findings(
        *[
            {**base, "identity": {**base["identity"], "anchor": key}, "writeup": writeup}
            for key, writeup in reports.items()
        ]
    )
    draft.reject_without_writes("writeup")
    draft.stop()
    warnings = draft.run("get-scan")["warnings"]
    assert len(warnings) == 5
    assert all(w.startswith("Skipped malformed writeup") for w in warnings)
    assert "../outside.md" not in " ".join(warnings)
    kept = {f["identity"]["anchor"]: f for f in draft.findings()}
    assert kept.keys() == reports.keys()
    linked = kept.pop("linked")
    assert linked["writeup"] == {"reportPath": published}
    assert all("writeup" not in f for f in kept.values())


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("draft", "prepare"), [("deep", False), ("standard", True)], indirect=["draft"]
)
def test_missing_writeup_warning_survives_failed_commit_and_portable_export(
    draft, tmp_path, prepare
):
    (finding,) = draft.findings()
    draft.set_findings({**finding, "writeup": {"reportPath": "findings/missing/missing.md"}})
    if prepare:
        assert draft.run("prepare-scan-completion")["warnings"]
    with draft.db() as db:
        db.execute(
            "CREATE TRIGGER reject_completion BEFORE UPDATE OF status ON scans "
            "WHEN NEW.status='complete' BEGIN SELECT RAISE(ABORT, 'commit failed'); END"
        )
    draft.reject("commit failed")
    pending = draft.run("get-scan")
    assert pending["progress"]["status"] == "running"
    assert draft.manifest()["artifacts"]
    (saved,) = draft.findings()
    assert "writeup" not in saved and saved["summary"] == finding["summary"]
    (warning,) = pending["warnings"]
    assert warning.startswith("Skipped missing writeup for finding 1:")
    sealed = draft.artifacts()
    with draft.db() as db:
        db.execute("DROP TRIGGER reject_completion")
    complete = draft.run()
    assert complete["progress"]["status"] == "complete"
    assert complete["findingCount"] == 1
    assert complete["warnings"] == draft.run()["warnings"] == [warning]
    (history,) = run_workbench(draft.state, "list-scans")["scans"]
    assert history["warnings"] == draft.manifest()["warnings"] == [warning]
    assert draft.coverage()["deferred"] == []
    assert draft.artifacts() == sealed
    portable = tmp_path / "portable"
    shutil.copytree(draft.directory, portable)
    finalizer = load_script("finalize_scan_contract", module_name="warnings_finalizer")
    invocations = finalizer.build_sarif_projection(portable)["runs"][0]["invocations"]
    assert invocations == [
        {
            "executionSuccessful": True,
            "toolExecutionNotifications": [{"level": "warning", "message": {"text": warning}}],
        }
    ]


def test_valid_checkpoint_survives_rejected_malformed_replacement_finding(draft):
    (original,) = draft.findings()
    write_checkpoint(
        draft.directory / "checkpoints",
        {"scanId": draft.scan_id, "findings": [original], "coverage": draft.coverage()},
    )
    draft.set_findings({**original, "summary": ""})
    draft.reject_without_writes("invalid findings")
    draft.stop()
    (recovered,) = draft.run("get-scan")["findings"]
    assert recovered["summary"] == original["summary"]


def test_completion_keeps_verified_receipts_and_downgrades_invalid_coverage(draft):
    ref = "artifacts/02_discovery/ledger.jsonl"
    receipt = draft.directory / ref
    receipt.parent.mkdir(parents=True)
    receipt.write_text('{"status":"reviewed"}\n')
    alias = "artifacts/02_discovery/alias.jsonl"
    (draft.directory / alias).symlink_to(receipt)
    coverage = draft.coverage()
    coverage["surfaces"][0]["receiptRefs"] = [
        ref,
        "report.md",
        "../outside.json",
        "artifacts/missing.jsonl",
        None,
        alias,
    ]
    draft.write("coverage", coverage)
    warnings = draft.run()["warnings"]
    assert len(warnings) == 5
    assert all(w.startswith("Skipped malformed coverage receipt") for w in warnings)
    assert "../outside.json" not in " ".join(warnings)
    (surface,) = draft.coverage()["surfaces"]
    assert (surface["disposition"], surface["receiptRefs"]) == ("needs_follow_up", [ref])
    assert ref in {a["path"] for a in draft.manifest()["artifacts"]}
    assert draft.run("get-scan")["warnings"] == warnings


def test_completion_keeps_valid_rows_from_malformed_coverage(draft):
    coverage = draft.coverage()
    (surface,) = coverage["surfaces"]
    surface["disposition"] = "checked"
    exclude = {"pattern": "docs/", "reason": "Documentation only."}
    defer = {"id": "archive", "reason": "Follow-up required.", "surfaceIds": [surface["id"]]}
    coverage.update(
        surfaces=[surface, surface, None, {**surface, "id": "invalid", "riskArea": ""}],
        explicitExclusions=[exclude, {"pattern": "vendor/"}],
        deferred=[defer, {"id": "missing-reason"}],
    )
    draft.write("coverage", coverage)
    warnings = draft.run()["warnings"]
    for diagnostic in (
        "disposition could not be verified",
        "duplicate surface id",
        "expected an object",
        "riskArea",
        "coverage exclusion",
        "deferred coverage item",
    ):
        assert any(diagnostic in w for w in warnings)
    sealed = draft.coverage()
    (retained,) = sealed["surfaces"]
    assert retained["id"] == surface["id"]
    assert retained["disposition"] == "needs_follow_up"
    assert sealed["explicitExclusions"] == [exclude]
    assert sealed["deferred"] == [defer]


def test_completion_recovers_malformed_coverage_collections(draft):
    malformed = {"surfaces": {}, "explicitExclusions": None, "deferred": "later"}
    draft.write("coverage", {**draft.coverage(), **malformed})
    assert len(draft.run()["warnings"]) == 3
    sealed = draft.coverage()
    for collection in malformed:
        assert sealed[collection] == []


@pytest.mark.parametrize(
    "hardening",
    [
        "not an object",
        {"portfolioPath": "../outside.md"},
        {"portfolioPath": "hardening/hardening.md"},
        "symlink",
    ],
)
def test_completion_recovers_malformed_hardening_portfolios(draft, hardening):
    manifest = draft.read("scan-manifest")
    manifest["scan"]["hardening"] = (
        {"portfolioPath": "hardening/hardening.md"} if hardening == "symlink" else hardening
    )
    draft.write("scan-manifest", manifest)
    if hardening == "symlink":
        alias = draft.directory / "hardening/hardening.md"
        alias.parent.mkdir()
        alias.symlink_to(draft.directory / "report.md")
    (warning,) = draft.run()["warnings"]
    assert warning.startswith("Skipped malformed hardening portfolio:")
    assert "../outside.md" not in warning
    assert "hardening" not in draft.manifest()


@pytest.mark.parametrize("draft", ["standard", "deep"], indirect=True)
def test_completion_includes_portfolio_saved_after_the_draft(draft):
    portfolio = draft.directory / "hardening/hardening.md"
    portfolio.parent.mkdir()
    portfolio.write_text("Review the tenant boundary.", encoding="utf-8")
    draft.run()
    assert draft.manifest()["hardening"] == {"portfolioPath": "hardening/hardening.md"}
    assert "(hardening/hardening.md)" in (draft.directory / "report.md").read_text("utf-8")


def test_deep_completion_rejects_a_missing_declared_portfolio(deep_draft):
    manifest = deep_draft.read("scan-manifest")
    manifest["scan"]["hardening"] = {"portfolioPath": "hardening/hardening.md"}
    deep_draft.write("scan-manifest", manifest)
    deep_draft.reject("portfolioPath")


@pytest.mark.parametrize(
    ("draft", "field"),
    [
        ("standard", "codeEvidence"),
        ("standard", "rootCause"),
        ("standard", "attackPath.dataflow"),
        ("deep", "validation.method"),
        ("deep", "validation.summary"),
        ("deep", "validation.evidenceRefs"),
    ],
    indirect=["draft"],
)
def test_completion_requires_evidence_and_keeps_the_scan_repairable(draft, field):
    complete = draft.findings()[0]
    finding = copy.deepcopy(complete)
    owner = finding
    *parents, key = field.split(".")
    for parent in parents:
        owner = owner[parent]
    owner.pop(key)
    if field == "codeEvidence":
        for section in ("rootCause", "validation", "attackPath"):
            finding[section].pop("evidenceRefs", None)
    draft.set_findings(finding)
    draft.reject_without_writes(field.removesuffix(".evidenceRefs"))
    draft.set_findings(complete)
    assert draft.run()["progress"]["status"] == "complete"


def discovery_draft(draft):
    return {
        "manifest": draft.read("scan-manifest"),
        "findings": draft.read("findings"),
        "reviewState": draft.coverage(),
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
def test_discovery_handoff_requires_evidence_before_acceptance(draft, field, replacement) -> None:
    state_dir, scan_id, scan_dir = draft.state, draft.scan_id, draft.directory
    documents = discovery_draft(draft)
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

    if replacement is None:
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
        fixture, _ = _diff_draft(tmp_path, "range")
    else:
        target = tmp_path / "target"
        target.mkdir()
        state_dir, scan_dir = tmp_path / "state", tmp_path / "scan"
        scan = register_cli_scan(
            state_dir,
            target,
            scan_dir,
            recipe_fields={"validationMode": "custom"} if recipe == "custom" else {},
        )
        write_completed_contract(scan_dir, scan["scanId"], target)

        fixture = Draft(state_dir, scan["scanId"], scan_dir)
    draft = discovery_draft(fixture)
    if custom_pending:
        draft["manifest"]["scan"]["scope"]["validationMode"] = "custom_pending"
    del draft["findings"]["findings"][0]["validation"]
    staged = fixture.directory / "drafts" / f"{uuid.uuid4()}.json"
    staged.parent.mkdir(exist_ok=True)
    staged.write_text(json.dumps(draft))
    result = run_workbench(
        fixture.state,
        "write-scan-draft",
        "--scan-id",
        fixture.scan_id,
        "--draft-path",
        str(staged),
        check=False,
    )
    assert (result["returncode"] == 0) is accepted, result["stderr"]
    if not accepted:
        assert "validation" in result["stderr"]


def test_stopped_scan_preserves_findings_with_incomplete_evidence(draft):
    finding = draft.findings()[0]
    for key in ("codeEvidence", "rootCause", "validation", "attackPath"):
        finding.pop(key)
    draft.set_findings(finding)
    assert draft.stop()["findingCount"] == 1
    retained = draft.findings()[0]
    assert all(retained[key] == value for key, value in finding.items())
