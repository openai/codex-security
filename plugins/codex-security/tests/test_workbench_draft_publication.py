"""Exercise deep scan drafts before orchestration and after the run has reached a terminal state."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from pathlib import Path

import pytest
from test_workbench_standard_deep_results import deep_scan_fixture
from workbench_test_support import (
    read_review_state,
    register_scan,
    repository_recipe,
    run_workbench,
    write_completed_contract,
    write_deep_contract,
)


def stage_model_draft(tmp_path, scan_dir, scan_id, target, model, *, complete=True):
    contract_dir = tmp_path / "contract"
    contract_dir.mkdir()
    documents = write_deep_contract(contract_dir, scan_id, target, relative_path="app.py")
    documents["manifest"] = {
        "scan": {
            **{key: documents["manifest"]["scan"][key] for key in ("target", "scope")},
            "threatModel": model,
            **({} if complete else {"complete": False}),
        }
    }
    documents["findings"]["findings"] = []
    documents["coverage"].update(surfaces=[], deferred=[])
    drafts = scan_dir / "drafts"
    drafts.mkdir(exist_ok=True)
    staged = drafts / f"{uuid.uuid4()}.json"
    staged.write_text(json.dumps(documents))
    return documents, staged


def check_selected_model(scan_dir, model):
    head = json.loads((scan_dir / "checkpoint-head.json").read_text())
    selected = json.loads((scan_dir / "checkpoints" / head["checkpoint"]).read_text())
    assert selected["threatModel"] == model
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["threatModel"] == model
    assert (scan_dir / "threatmodel.md").read_text().startswith(model["content"])
    return selected


@pytest.fixture
def saved_model(tmp_path):
    state_dir, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    model = {"format": "markdown", "content": "# Saved model\n"}
    _, staged = stage_model_draft(tmp_path, scan_dir, scan_id, target, model)
    args = ("write-scan-draft", "--scan-id", scan_id, "--draft-path", str(staged))
    environment = {"CODEX_HOME": str(codex_home)}
    run_workbench(state_dir, *args, environment=environment)
    return state_dir, scan_dir, args, environment, model


@pytest.mark.native_windows
@pytest.mark.parametrize("symlink", ["coverage.json", "findings.json"])
def test_draft_digest_refuses_linked_review_document(saved_model, tmp_path, symlink):
    state_dir, scan_dir, args, environment, _ = saved_model
    old_document = scan_dir / symlink
    outside = tmp_path / "outside.json"
    outside.write_text("unfinished review document")
    old_document.unlink(missing_ok=True)
    old_document.symlink_to(outside)
    rejected = run_workbench(
        state_dir,
        *args,
        "--expected-draft-digest",
        "0" * 64,
        environment=environment,
        check=False,
    )
    assert rejected["returncode"] != 0
    expected = (
        "scan-local files must not be reparse points"
        if os.name == "nt"
        else "expected a file inside the scan directory"
    )
    assert expected in str(rejected["stderr"])
    assert old_document.is_symlink()
    assert outside.read_text() == "unfinished review document"


@pytest.mark.native_windows
def test_terminal_deep_draft_compares_previous_bytes_without_parsing_review_documents(saved_model):
    state_dir, scan_dir, args, environment, model = saved_model
    manifest = scan_dir / "scan-manifest.json"
    manifest.unlink()
    before = {"findings.json": b"unfinished findings", "coverage.json": b"unfinished coverage"}
    for name, contents in before.items():
        (scan_dir / name).write_bytes(contents)
    # The MCP draftDigest for these two files and the missing manifest.
    digest = "7f7dd4cf8a433e1c7a526a3cdd148218ec47b49f4a4e6d5fe57e903deede9db7"
    before["checkpoint-head.json"] = (scan_dir / "checkpoint-head.json").read_bytes()
    rejected = run_workbench(
        state_dir,
        *args,
        "--expected-draft-digest",
        "0" * 64,
        environment=environment,
        check=False,
    )
    assert rejected["returncode"] != 0
    assert not manifest.exists()
    assert "scan_draft_conflict" in str(rejected["stderr"])
    assert all((scan_dir / name).read_bytes() == contents for name, contents in before.items())
    result = run_workbench(
        state_dir, *args, "--expected-draft-digest", digest, environment=environment, check=False
    )
    assert result["returncode"] == 0, result["stderr"]
    assert json.loads((scan_dir / "findings.json").read_text())["findings"] == []
    assert read_review_state(state_dir, scan_dir)["deferred"] == []
    check_selected_model(scan_dir, model)


@pytest.mark.parametrize("initialized", [False, True])
@pytest.mark.parametrize("complete", [False, True])
def test_deep_setup_draft_before_orchestration(
    tmp_path: Path, initialized: bool, complete: bool
) -> None:
    if initialized:
        state_dir, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    else:
        state_dir, codex_home = tmp_path / "state", tmp_path / "codex-home"
        target, scan_dir = tmp_path / "target", tmp_path / "scan"
        target.mkdir()
        (target / "app.py").write_text("value = request.args['value']\n")
        scan_dir.mkdir(mode=0o700)
        registered = register_scan(
            state_dir, target, scan_dir, recipe=repository_recipe(target, "deep")
        )
        scan_id = str(registered["scanId"])
    model = {"format": "markdown", "content": "# Supplied setup model\n"}
    documents, staged = stage_model_draft(
        tmp_path, scan_dir, scan_id, target, model, complete=complete
    )
    args = ("write-scan-draft", "--scan-id", scan_id, "--draft-path", str(staged))
    environment = {"CODEX_HOME": str(codex_home)}
    if complete and not initialized:
        rejected = run_workbench(state_dir, *args, environment=environment, check=False)
        assert rejected["returncode"] != 0
        assert "orchestration state not found" in str(rejected["stderr"])
        assert not (scan_dir / "checkpoint-head.json").exists()
        return
    result = run_workbench(state_dir, *args, environment=environment)
    assert result["status"] == "draft_written"
    checkpoint = check_selected_model(scan_dir, model)
    assert (checkpoint.get("complete") is not False) is complete
    if initialized and complete:
        selected = {
            name: (scan_dir / name).read_bytes()
            for name in (
                "scan-manifest.json",
                "findings.json",
                "checkpoint-head.json",
                "threatmodel.md",
            )
        }
        checkpoints = set((scan_dir / "checkpoints").iterdir())
        documents["manifest"]["scan"].update(
            complete=False, threatModel={"summary": "Unselected progress"}
        )
        staged.write_text(json.dumps(documents))
        assert run_workbench(state_dir, *args, environment=environment)["status"] == "draft_written"
        assert all(
            (scan_dir / name).read_bytes() == contents for name, contents in selected.items()
        )
        added = set((scan_dir / "checkpoints").iterdir()) - checkpoints
        assert len(added) == 1
        retained = json.loads(added.pop().read_text())
        assert retained["complete"] is False
        assert retained["threatModel"] == {"summary": "Unselected progress"}


@pytest.mark.parametrize("checkpoint_only", [False, True])
@pytest.mark.parametrize("supplied_checkpoint", [False, True])
def test_unsupported_deep_draft_preserves_saved_artifacts(
    tmp_path: Path, checkpoint_only: bool, supplied_checkpoint: bool
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    environment = {"CODEX_HOME": str(codex_home)}
    contract_dir = tmp_path / "contract"
    contract_dir.mkdir()
    write_completed_contract(
        contract_dir, scan_id, target, relative_path="app.py", coverage_mode="deep_repository"
    )
    documents = {
        key: json.loads((contract_dir / name).read_text())
        for key, name in (
            ("manifest", "scan-manifest.json"),
            ("findings", "findings.json"),
            ("coverage", "coverage.json"),
        )
    }
    documents["manifest"] = {
        "scan": {
            **{key: documents["manifest"]["scan"][key] for key in ("target", "scope")},
            "threatModel": {"format": "markdown", "content": "# Saved model\n"},
            **({} if checkpoint_only else {"complete": False}),
        }
    }
    documents["findings"]["findings"] = []
    documents["coverage"].update(completeness="complete", surfaces=[], deferred=[])
    drafts = scan_dir / "drafts"
    drafts.mkdir(exist_ok=True)
    staged = drafts / f"{uuid.uuid4()}.json"
    staged.write_text(json.dumps(documents))
    args = ["write-scan-draft", "--scan-id", scan_id, "--draft-path", str(staged)]
    assert run_workbench(state_dir, *args, environment=environment)["status"] == "draft_written"

    model = {"format": "markdown", "content": "# New partial model\n"}
    documents["manifest"]["scan"].update(complete=False, threatModel=model)
    staged.write_text(json.dumps(documents))
    if supplied_checkpoint:
        head = json.loads((scan_dir / "checkpoint-head.json").read_text())
        checkpoint = json.loads((scan_dir / "checkpoints" / head["checkpoint"]).read_text())
        checkpoint.update(complete=False, threatModel=model)
        checkpoint_path = drafts / f"{uuid.uuid4()}.checkpoint.json"
        checkpoint_path.write_text(json.dumps(checkpoint))
        args.extend(["--checkpoint-path", str(checkpoint_path)])
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE deep_scan_runs SET workflow_version = ? WHERE scan_id = ?",
            ("future/v99", scan_id),
        )
        before_database = "\n".join(connection.iterdump())
    before_files = {
        path.relative_to(scan_dir): path.read_bytes()
        for path in scan_dir.rglob("*")
        if path.is_file()
    }
    rejected = run_workbench(state_dir, *args, environment=environment, check=False)
    assert rejected["returncode"] != 0
    assert "unsupported workflow or schema version" in str(rejected["stderr"])
    assert {
        path.relative_to(scan_dir): path.read_bytes()
        for path in scan_dir.rglob("*")
        if path.is_file()
    } == before_files
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert "\n".join(connection.iterdump()) == before_database
