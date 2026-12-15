"""Exercise competing finding workflow registrations and the scope of their optional evidence snapshots."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing
from functools import partial
from pathlib import Path

import pytest
from workbench_test_support import git_in, run_workbench

TIMESTAMP = "2026-08-01T00:00:00Z"


REVIEW_BINDING = {
    "version": 1,
    "codexVersion": "synthetic-version",
    "source": {
        "repository": "/synthetic/repository",
        "revision": "synthetic-revision",
        "refsDigest": "synthetic-refs",
        "content": "synthetic-content",
    },
    "scope": {"repositoryId": "synthetic-repository"},
    "model": "synthetic-model",
    "effort": "high",
    "settingsDigest": "synthetic-settings",
    "promptDigest": "synthetic-prompt",
    "contractDigest": "synthetic-contract",
}


def run_workflow(api, connection, action, *, workflow_id="synthetic-workflow", **payload):
    return api["finding_workflow"](
        connection, {"id": workflow_id, "action": action, **payload}, TIMESTAMP
    )


@pytest.fixture
def workflow(workbench_api, workbench_db):
    return partial(run_workflow, workbench_api, workbench_db)


def test_competing_workflow_registrations_preserve_the_first_rubric(tmp_path):
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "source.py").write_text("pass\n")
    state = tmp_path / "state"
    workflow_id = "concurrent-registrations"
    recipe = {
        "repository": str(repository),
        "mode": "standard",
        "target": {"kind": "repository", "paths": []},
        "config": {},
    }

    def workflow(action, **fields):
        return run_workbench(
            state,
            "finding-workflow",
            input_text=json.dumps({"id": workflow_id, "action": action, **fields}),
        )["workflow"]

    workflow("bind", binding={"repositoryPath": str(repository)})
    workflow("begin", stage="scan")

    def register(name, policy, *, owner=workflow_id, check=True):
        directory = tmp_path / name
        directory.mkdir(mode=0o700)
        return run_workbench(
            state,
            "register-cli-scan",
            "--scan-dir",
            str(directory),
            "--repository",
            str(repository),
            "--registration-json-stdin",
            check=check,
            input_text=json.dumps(
                {"workflowId": owner, "recipe": {**recipe, "severityRubric": policy}}
            ),
        )

    markdown = "First policy"
    policy = {
        "markdown": markdown,
        "revision": 1,
        "sha256": hashlib.sha256(markdown.encode()).hexdigest(),
    }
    first = register("first", policy)
    stale = register("stale", {**policy, "revision": 2}, check=False)
    assert stale["returncode"] != 0 and "different severity rubric" in stale["stderr"]
    missing = register("missing", policy, owner="unknown", check=False)
    assert missing["returncode"] != 0 and "must be started" in missing["stderr"]
    scans = run_workbench(state, "list-scans", "--repository", str(repository))["scans"]
    assert [scan["scanId"] for scan in scans] == [first["scanId"]]
    current = workflow("get")
    assert current["scanId"] == first["scanId"]
    assert current["scanDir"] == first["scanDir"]
    assert current["stages"]["scan"]["status"] == "running"
    retry = register("retry", policy)
    assert workflow("get")["scanId"] == retry["scanId"] != first["scanId"]


def test_source_snapshot_excludes_private_storage_without_hiding_source(
    workflow, tmp_path, monkeypatch
):
    source = tmp_path / "source.py"
    source.write_text("original")
    private = tmp_path / "native-state"
    private.mkdir()
    original = os.scandir

    def inspect(path):
        assert Path(path) != private, "private storage must not be traversed"
        return original(path)

    monkeypatch.setattr(os, "scandir", inspect)
    snapshot = partial(
        workflow, "source", repository=str(tmp_path), privateStatePaths=[str(private)]
    )
    before = snapshot()["source"]
    (private / "state.sqlite").write_text("new private state")
    assert snapshot(optional=True)["source"] == before
    assert before["privateStatePaths"] == [str(private)]
    source.write_text("changed")
    assert snapshot()["source"]["content"] != before["content"]
    with pytest.raises(SystemExit, match="repository root"):
        snapshot(privateStatePaths=[str(tmp_path)])
    with pytest.raises(SystemExit, match="absolute paths"):
        snapshot(privateStatePaths=["relative"])


@pytest.mark.parametrize("descendant", [True, False])
def test_required_snapshot_surfaces_unreadable_directories(
    workflow, tmp_path, monkeypatch, descendant
):
    unreadable = tmp_path / "content" if descendant else tmp_path
    unreadable.mkdir(exist_ok=True)
    original = os.scandir

    def inspect(path):
        if Path(path) == unreadable:
            raise PermissionError("inaccessible source")
        return original(path)

    monkeypatch.setattr(os, "scandir", inspect)
    snapshot = partial(workflow, "source", repository=str(tmp_path), gitDisabled=True)
    with pytest.raises(PermissionError, match="inaccessible source"):
        snapshot()
    assert snapshot(optional=True) == {"source": None}
    if descendant:
        excluded = [str(unreadable)]
        assert snapshot(privateStatePaths=excluded)["source"]["privateStatePaths"] == excluded


def test_completed_stages_are_immutable_and_failures_are_isolated(workflow):
    assert workflow("get") == {"workflow": None}
    workflow("bind", binding={})
    workflow("complete", stage="scan", result={"scanId": "first"})
    workflow("fail", stage="publish", error="Unavailable")
    assert workflow("get")["workflow"]["stages"] == {
        "scan": {"status": "completed", "result": {"scanId": "first"}},
        "publish": {"status": "failed", "error": "Unavailable"},
        "dedupe": {"status": "pending"},
    }
    assert (
        workflow("begin", stage="publish")["workflow"]["stages"]["publish"]["status"] == "running"
    )
    published = workflow("complete", stage="publish", result={"findingIds": ["first"]})
    assert published["workflow"]["stages"]["publish"] == {
        "status": "completed",
        "result": {"findingIds": ["first"]},
    }
    for action in ("begin", "fail", "complete"):
        workflow(action, stage="publish", error="Late failure", result={"findingIds": ["later"]})
        assert workflow("get") == published


@pytest.mark.parametrize(
    ("field", "different"),
    [
        ("scanId", "another-scan"),
        ("scanDir", "another-output"),
        ("destination", "https://other.invalid"),
        ("scope", {"allRepositories": True}),
    ],
)
def test_conflicting_binding_preserves_the_saved_workflow(workflow, field, different):
    original = {
        "scanId": "scan",
        "scanDir": "output",
        "destination": "https://example.invalid",
        "scope": {"repositoryId": "repo"},
    }
    workflow("bind", binding=original)
    saved = workflow("complete", stage="dedupe", result={"duplicateGroups": []})
    with pytest.raises(SystemExit, match=f"already bound to a different {field}"):
        workflow("bind", binding={field: different})
    other = workflow("bind", workflow_id="separate", binding={field: different})["workflow"]
    assert other[field] == different
    assert other["stages"]["dedupe"] == {"status": "pending"}
    assert workflow("get") == saved


def test_pending_publication_payload_survives_failure_until_completion(workflow):
    workflow("begin", stage="dedupe")
    pending = {"groups": [["a", "b"]]}
    result = {"duplicateGroups": [["a", "b"]]}
    workflow("prepare-dedupe", stage="dedupe", pendingWrite=pending, result=result)
    workflow("fail", stage="dedupe", error="Lost acknowledgement")
    resumed = workflow("begin", stage="dedupe")["workflow"]["stages"]["dedupe"]
    assert resumed["pendingWrite"] == pending
    assert resumed["result"] == result
    workflow("complete", stage="dedupe", result=result)
    assert workflow("get")["workflow"]["stages"]["dedupe"] == {
        "status": "completed",
        "result": result,
    }


def test_review_checkpoints_keep_the_first_valid_result_and_enforce_workflow_ownership(workflow):
    binding = REVIEW_BINDING
    result = {"decision": "DISTINCT", "rationale": "Independent corrections"}
    with pytest.raises(sqlite3.IntegrityError):
        workflow("save-review", key="review-1", binding=binding, result=result)
    workflow("bind", binding={})
    assert workflow("get-review", key="review-1") == {"review": None}
    workflow("save-review", key="review-1", binding=binding, result=result)
    workflow("save-review", key="review-1", binding=binding, result={"unexpected": True})
    assert workflow("get-review", key="review-1") == {"review": result}
    assert workflow("get-review", workflow_id="another", key="review-1") == {"review": None}
    replacement = {"assessment": {"report": "Regenerated validation"}, "evidenceDigest": "new"}
    workflow("save-review", key="review-1", binding=binding, result=replacement, replace=True)
    assert workflow("get-review", key="review-1") == {"review": result}
    workflow(
        "save-review",
        key="review-1",
        binding={**binding, "stage": "scan-validation"},
        result=replacement,
        replace=True,
    )
    assert workflow("get-review", key="review-1") == {"review": replacement}


@pytest.mark.parametrize(
    "payload",
    [
        {"action": "bind", "binding": {"unknown": "value"}},
        {"action": "begin", "stage": "unknown"},
        {"action": "unknown", "stage": "scan"},
    ],
)
def test_rejected_workflow_mutations_roll_back_without_leaking_state(
    workflow, workbench_db, payload
):
    saved = workflow("bind", binding={})
    with pytest.raises(SystemExit):
        workflow(**payload)
    assert not workbench_db.in_transaction
    assert workflow("get") == saved


def test_workflow_column_migration_is_atomic_and_preserves_resume_state(workbench_api, tmp_path):
    database = tmp_path / "legacy.sqlite3"
    completed = {
        "id": "migrated-completed",
        "repositoryPath": str(tmp_path / "repository"),
        "scanRequestDigest": "synthetic-request-hash",
        "scanId": "synthetic-scan\0retained tail",
        "scanDir": str(tmp_path / "scan"),
        "artifactDigest": "synthetic-artifact-hash",
        "destination": "https://synthetic.invalid/",
        "scope": {"repositoryId": "synthetic-repository\0retained tail"},
        "stages": {
            "scan": {"status": "completed", "result": None},
            "publish": {
                "status": "completed",
                "result": {"findingIds": [], "legacyCounter": 2**60 + 1},
            },
            "dedupe": {"status": "completed", "result": {"duplicateGroups": []}},
        },
    }
    unfinished = {
        "id": "migrated-unfinished",
        "scope": {"allRepositories": True},
        "stages": {
            "scan": {"status": "failed", "error": "Synthetic interruption\0retained tail"},
            "publish": {"status": "running", "error": "Synthetic earlier failure\0retained tail"},
            "dedupe": {
                "status": "failed",
                "error": "Synthetic lost acknowledgement\0retained tail",
                "result": {"duplicateGroups": [["a", "b"]]},
                "pendingWrite": {"groups": [["a", "b"]]},
            },
        },
    }
    pending = {
        "id": "migrated-pending",
        "stages": {stage: {"status": "pending"} for stage in ("scan", "publish", "dedupe")},
    }
    review_binding = {**REVIEW_BINDING, "scope": completed["scope"]}
    del review_binding["settingsDigest"]
    review_result = {"decision": "DISTINCT", "rationale": "Reviewed"}
    migrations = workbench_api["MIGRATIONS"]

    def migrate(connection, history):
        workbench_api["apply_schema_migrations"](
            connection, history, lambda: TIMESTAMP, workbench_api["backfill_security_targets"]
        )

    with closing(sqlite3.connect(database)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        migrate(db, tuple(m for m in migrations if m[0] < 38))
        states = (completed, unfinished, pending)
        with db:
            db.executemany(
                "INSERT INTO finding_workflows VALUES (?, ?, ?, ?)",
                [(state["id"], json.dumps(state), TIMESTAMP, TIMESTAMP) for state in states],
            )
            db.execute(
                "INSERT INTO finding_workflow_reviews VALUES (?, ?, ?, ?, ?)",
                (
                    completed["id"],
                    "review",
                    json.dumps(review_binding),
                    json.dumps(review_result),
                    TIMESTAMP,
                ),
            )
        before = list(db.iterdump())
        failure = (
            999,
            "failure",
            """
            DELETE FROM finding_workflow_reviews;
            DELETE FROM finding_workflows;
            INSERT INTO missing_table VALUES (1);
            """,
        )
        with pytest.raises(sqlite3.OperationalError, match="missing_table"):
            migrate(db, (*migrations, failure))
        assert not db.in_transaction
        assert list(db.iterdump()) == before
        migrate(db, migrations)
    with closing(sqlite3.connect(database)) as db:
        db.row_factory = sqlite3.Row
        migrate(db, migrations)
        assert not list(db.execute("PRAGMA foreign_key_check"))
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        workflow = partial(run_workflow, workbench_api, db)
        for state in states:
            assert workflow("get", workflow_id=state["id"])["workflow"] == state
        assert (
            workflow("get-review", workflow_id=completed["id"], key="review")["review"]
            == review_result
        )
        row = db.execute(
            "SELECT scope_repository_id,prompt_digest FROM finding_workflow_reviews"
        ).fetchone()
        assert tuple(row) == (completed["scope"]["repositoryId"], review_binding["promptDigest"])
        resumed = workflow("begin", workflow_id=unfinished["id"], stage="dedupe")
        assert resumed["workflow"]["stages"]["dedupe"]["pendingWrite"] == {"groups": [["a", "b"]]}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs require a Unix filesystem")
def test_fifo_disables_optional_snapshots(workflow, tmp_path):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    snapshot = partial(workflow, "source", repository=str(tmp_path))
    with pytest.raises(SystemExit, match="Unsupported local file type: pipe"):
        snapshot()
    assert snapshot(optional=True) == {"source": None}
    metadata = tmp_path / ".git"
    metadata.mkdir()
    pipe.rename(metadata / "pipe")
    assert snapshot(optional=True)["source"] is not None
    assert snapshot(evidence=True, optional=True) == {"source": None}


@pytest.mark.skipif(
    os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0,
    reason="Mode permissions require a non-root Unix user",
)
@pytest.mark.parametrize("directory", [False, True], ids=["file", "directory"])
def test_unreadable_ignored_entry_disables_optional_snapshot(workflow, tmp_path, directory):
    repository = tmp_path / "repository"
    repository.mkdir()
    git_in(repository, "init", "--quiet")
    (repository / ".gitignore").write_text("ignored\n")
    entry = repository / "ignored"
    if directory:
        entry.mkdir()
    (entry / "child" if directory else entry).write_text("content")
    snapshot = partial(workflow, "source", repository=str(repository))
    before = snapshot()
    mode = entry.stat().st_mode
    entry.chmod(0)
    try:
        with pytest.raises((PermissionError, SystemExit)):
            snapshot()
        assert snapshot(optional=True) == {"source": None}
    finally:
        entry.chmod(mode)
    assert snapshot(optional=True) == before


@pytest.mark.parametrize("metadata", [".git", ".svn"])
def test_evidence_snapshot_includes_source_metadata(workflow, tmp_path, metadata):
    head = tmp_path / metadata / "HEAD"
    head.parent.mkdir()
    head.write_text("before")
    snapshot = partial(workflow, "source", repository=str(tmp_path))
    ordinary = snapshot()
    evidence = snapshot(evidence=True)["source"]
    head.write_text("after")
    assert snapshot() == ordinary
    assert snapshot(evidence=True, optional=True)["source"]["content"] != evidence["content"]


def test_optional_evidence_snapshot_does_not_follow_directory_links(workflow, tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    source = outside / "proof.txt"
    source.write_text("Outside contents.\n")
    linked = evidence / "linked"
    try:
        linked.symlink_to(outside, target_is_directory=True)
    except OSError:
        if os.name == "nt":
            pytest.skip("Directory symlinks are unavailable on this Windows filesystem")
        raise
    before = workflow("source", repository=str(evidence), evidence=True, optional=True)
    source.write_text("Changed outside contents.\n")
    assert workflow("source", repository=str(evidence), evidence=True, optional=True) == before
    evidence.rename(tmp_path / "original")
    evidence.symlink_to(outside, target_is_directory=True)
    assert workflow("source", repository=str(evidence), evidence=True, optional=True) == {
        "source": None
    }


@pytest.mark.parametrize("kind", ["missing", "file", "unreadable"])
def test_optional_evidence_snapshot_unavailable_roots(workflow, tmp_path, kind):
    evidence = tmp_path / "evidence"
    if kind == "file":
        evidence.write_text("Not a directory.\n")
    if kind == "unreadable":
        if os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0:
            pytest.skip("Mode permissions require a non-root Unix user")
        evidence.mkdir()
        evidence.chmod(0)
    try:
        assert workflow("source", repository=str(evidence), evidence=True, optional=True) == {
            "source": None
        }
        if kind == "missing":
            with pytest.raises(FileNotFoundError):
                workflow("source", repository=str(evidence), optional=True)
    finally:
        if kind == "unreadable":
            evidence.chmod(0o700)
