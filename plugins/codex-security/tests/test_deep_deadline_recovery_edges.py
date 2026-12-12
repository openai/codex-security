"""Preserve usable worker checkpoints and earlier recovery files when deadline publication fails."""

from __future__ import annotations

import copy
import json
import os
import signal
import sqlite3
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from publication_fixtures import (
    date_parent,
    reject_deadline,
    versioned_files,
    worker_finding,
    zero_discovery_deadline,
)
from test_workbench_standard_deep_results import (
    deep_scan_fixture,
    write_saved_parent,
)
from workbench_test_support import (
    archive_finding,
    finish_deep_scan,
    get_scan,
    read_review_state,
    review_drafts,
    review_surface,
    run_workbench,
    saved_draft,
    select_checkpoint,
    upsert_deep_worker,
    worker_paths,
    write_checkpoint,
    write_result_draft,
)


def deadline_fixture(
    tmp_path: Path, checkpoint_kind: str = "empty", *, include_paths: list[str] | None = None
) -> SimpleNamespace:
    state, home, _, directory, scan_id = deep_scan_fixture(tmp_path, include_paths=include_paths)
    environment = {"CODEX_HOME": str(home)}
    claimed = run_workbench(
        state,
        "claim-deep-scan-coordinator",
        "--scan-id",
        scan_id,
        "--thread-id",
        "standard-worker-thread",
        environment=environment,
    )
    generation = str(claimed["deepScan"]["coordinatorGeneration"])
    finding = archive_finding("app.py")
    if checkpoint_kind != "empty":
        prompt, output, _ = worker_paths(directory, "deadline-worker")
        worker_id = str(uuid.uuid4())
        paths = (str(prompt), str(output), "--attempt", "1", "--coordinator-generation", generation)
        upsert_deep_worker(
            state, scan_id, worker_id, "discovery", "running", *paths, environment=environment
        )
        draft = saved_draft(
            scan_id if checkpoint_kind == "valid" else str(uuid.uuid4()),
            findings=[finding],
            deferred=[{"id": "review", "reason": "Synthetic review remains."}],
        )
        draft["threatModel"] = {"summary": "Synthetic worker model."}
        checkpoint = write_checkpoint(output / "checkpoints", draft)
        select_checkpoint(output, checkpoint)
        upsert_deep_worker(
            state, scan_id, worker_id, "discovery", "canceled", *paths, environment=environment
        )
    artifacts = directory / "artifacts/02_discovery"
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "in_scope_files.txt").write_text("app.py\n")
    (artifacts / "candidate_ledger.jsonl").write_text("")
    manifest = directory / "artifacts/deep_discovery/coordinator-manifest.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text('{"status":"succeeded","discoveryCount":0}\n')
    database = state / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE deep_scan_runs SET created_at = '2000-01-01T00:00:00Z' WHERE scan_id = ?",
            (scan_id,),
        )
    return SimpleNamespace(
        state=state,
        directory=directory,
        scan_id=scan_id,
        generation=generation,
        environment=environment,
        manifest=manifest,
        database=database,
        finding=finding,
    )


def finish(scan: SimpleNamespace, *, canonical: bool = False, check: bool = True):
    return finish_deep_scan(
        scan.state,
        scan.scan_id,
        "capped",
        str(scan.directory / "scan-manifest.json" if canonical else scan.manifest),
        "--coordinator-generation",
        scan.generation,
        environment=scan.environment,
        check=check,
    )


def canonical_parent(scan: SimpleNamespace, draft: dict, timestamp: int = 100):
    write_saved_parent(scan.directory, draft, timestamp)
    path = scan.directory / "scan-manifest.json"
    manifest = json.loads(path.read_text())
    manifest["scan"]["id"] = scan.scan_id
    if "threatModel" in draft:
        manifest["scan"]["threatModel"] = draft["threatModel"]
    path.write_text(json.dumps(manifest))
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        os.utime(scan.directory / name, ns=(timestamp, timestamp))


def assert_retained_finding(scan: SimpleNamespace):
    findings = json.loads((scan.directory / "findings.json").read_text())["findings"]
    assert len(findings) == 1
    assert findings[0]["ruleId"] == scan.finding["ruleId"]
    assert findings[0]["identity"] == scan.finding["identity"]
    assert findings[0]["severity"] == scan.finding["severity"]


def append_worker_findings(scan, findings):
    head = next(scan.directory.glob("artifacts/**/checkpoint-head.json"))
    previous = head.parent / "checkpoints" / json.loads(head.read_text())["checkpoint"]
    draft = json.loads(previous.read_text())
    draft["findings"].extend(findings)
    checkpoint = write_checkpoint(head.parent / "checkpoints", draft)
    head.write_text(json.dumps({"checkpoint": checkpoint.name}))
    return previous, checkpoint, head


@pytest.mark.parametrize("canonical", [False, True], ids=["coordinator", "canonical"])
def test_deadline_recovers_partial_worker_findings_before_completion(tmp_path, canonical):
    scan = deadline_fixture(tmp_path, "valid")
    if canonical:
        canonical_parent(scan, saved_draft(scan.scan_id))

    defects = {"severity": None, "confidence": {"level": "high"}, "rootCause": {"summary": 7}}
    partials = []
    for same_identity in (False, True):
        for field, value in defects.items():
            partial = copy.deepcopy(scan.finding)
            if not same_identity:
                anchor = f"partial-{field.lower()}"
                partial.update(ruleId="synthetic.partial", identity={"anchor": anchor})
                partial["provenance"]["candidateId"] = anchor
            if field == "severity":
                partial.pop(field)
            else:
                partial[field] = value
                partial["severity"]["level"] = "critical"
            partials.append(partial)
    # Reject the old spellings even when the canonical fields are present.
    partials.append({**scan.finding, "root_cause": None})
    partials.append({**scan.finding, "code_evidence": []})
    source_bytes = {path: path.read_bytes() for path in append_worker_findings(scan, partials)}

    terminal = finish(scan, canonical=canonical)["deepScan"]
    assert terminal["status"] == "succeeded"
    assert terminal["terminalReason"] == "capped"
    assert_retained_finding(scan)
    warnings = get_scan(scan.state, scan.scan_id)["scan"]["warnings"]
    coverage = read_review_state(scan.state, scan.directory)
    assert any(row.get("id", "").endswith("/review") for row in coverage["deferred"])
    assert "completeness" not in coverage
    assert (
        "artifacts" not in json.loads((scan.directory / "scan-manifest.json").read_text())["scan"]
    )
    pending = {row["reason"] for row in coverage["deferred"]}
    for field in defects:
        field_warnings = [warning for warning in warnings if field in warning]
        assert len(field_warnings) == 2, (field, warnings)
        assert pending.issuperset(field_warnings)
    assert any("root_cause" in warning and warning in pending for warning in warnings)
    assert any("code_evidence" in warning and warning in pending for warning in warnings)
    assert all(path.read_bytes() == contents for path, contents in source_bytes.items())
    run_workbench(
        scan.state,
        "complete-scan",
        "--scan-id",
        scan.scan_id,
        environment=scan.environment,
    )
    manifest = json.loads((scan.directory / "scan-manifest.json").read_text())
    assert manifest["scan"]["status"] == "completed"
    assert "artifacts" in manifest["scan"]
    assert_retained_finding(scan)


def test_deadline_preserves_worker_evidence_when_one_excerpt_is_malformed(tmp_path):
    scan = deadline_fixture(tmp_path, "valid")
    revised = copy.deepcopy(scan.finding)
    revised["severity"]["level"] = "critical"
    excerpt = {**revised["codeEvidence"][0], "id": "worker-excerpt"}
    revised["codeEvidence"] = [excerpt, None]
    revised["rootCause"]["evidenceRefs"] = [excerpt["id"], "missing-excerpt"]
    revised["attackPath"]["evidenceRefs"] = [excerpt["id"]]
    revised["validation"]["evidenceRefs"] = [excerpt["id"]]
    distinct = copy.deepcopy(revised)
    distinct["identity"]["anchor"] = "partial-code-evidence"
    distinct["provenance"]["candidateId"] = "partial-code-evidence"
    sources = {
        path: path.read_bytes() for path in append_worker_findings(scan, [revised, distinct])
    }

    assert finish(scan)["deepScan"]["terminalReason"] == "capped"
    run_workbench(
        scan.state, "complete-scan", "--scan-id", scan.scan_id, environment=scan.environment
    )

    retained = json.loads((scan.directory / "findings.json").read_text())["findings"]
    by_anchor = {row["identity"]["anchor"]: row for row in retained}
    assert set(by_anchor) == {scan.finding["identity"]["anchor"], distinct["identity"]["anchor"]}
    for row in retained:
        assert row["severity"] == revised["severity"]
        assert row["codeEvidence"] == [excerpt]
        assert row["rootCause"] == {**revised["rootCause"], "evidenceRefs": [excerpt["id"]]}
    (previous,) = by_anchor[scan.finding["identity"]["anchor"]]["provenance"]["previousFindings"]
    assert previous["severity"] == scan.finding["severity"]
    assert previous["codeEvidence"] == scan.finding["codeEvidence"]
    warnings = get_scan(scan.state, scan.scan_id)["scan"]["warnings"]
    assert sum("Skipped malformed codeEvidence" in warning for warning in warnings) == 2
    assert all(path.read_bytes() == contents for path, contents in sources.items())


@pytest.mark.parametrize("checkpoint_kind", ["empty", "invalid"])
def test_coordinator_deadline_preserves_only_usable_worker_checkpoints(
    tmp_path: Path, checkpoint_kind: str
):
    scan = deadline_fixture(tmp_path, checkpoint_kind)
    terminal = finish(scan)["deepScan"]
    assert terminal["status"] == "succeeded"
    assert terminal["terminalReason"] == "capped"
    assert not (scan.directory / "findings.json").exists()
    warnings = get_scan(scan.state, scan.scan_id)["scan"]["warnings"]
    assert bool(warnings) is (checkpoint_kind == "invalid")


@pytest.mark.parametrize("valid_parent", [False, True])
def test_deadline_validates_optional_parent_model_before_worker_fallback(
    tmp_path: Path, valid_parent: bool
):
    scan = deadline_fixture(tmp_path, "valid")
    draft = saved_draft(scan.scan_id)
    draft["threatModel"] = {"summary": "Synthetic parent model." if valid_parent else 7}
    canonical_parent(scan, draft)
    assert finish(scan, canonical=True)["deepScan"]["status"] == "succeeded"
    assert_retained_finding(scan)
    model = json.loads((scan.directory / "scan-manifest.json").read_text())["scan"]["threatModel"]
    assert model["summary"] == (
        "Synthetic parent model." if valid_parent else "Synthetic worker model."
    )
    assert bool(get_scan(scan.state, scan.scan_id)["scan"]["warnings"]) is not valid_parent


def test_deadline_recovery_does_not_snapshot_untouched_optional_sarif(tmp_path):
    scan = deadline_fixture(tmp_path, "valid")
    external = tmp_path / "optional-export.sarif"
    external.write_text("Unchanged optional export.\n")
    sarif = scan.directory / "exports/results.sarif"
    sarif.parent.mkdir()
    try:
        sarif.symlink_to(external)
    except OSError:
        if os.name == "nt":
            pytest.skip("Symbolic links are unavailable")
        raise
    assert finish(scan)["deepScan"]["status"] == "succeeded"
    assert_retained_finding(scan)
    completion = run_workbench(
        scan.state,
        "complete-scan",
        "--scan-id",
        scan.scan_id,
        check=False,
        environment=scan.environment,
    )
    assert completion["returncode"] == 0
    assert "automatic SARIF export failed" in completion["stderr"]
    assert sarif.is_symlink()
    assert os.readlink(sarif) == str(external)
    assert external.read_text() == "Unchanged optional export.\n"


@pytest.mark.parametrize(
    ("source", "include_paths", "distinct"),
    [
        ("both", None, ["parent-app.py", "parent-other.py", "worker-app.py", "worker-other.py"]),
        ("both", ["app.py"], ["parent-app.py", "worker-app.py"]),
        ("parent", ["app.py"], ["parent-app.py"]),
        ("worker", ["app.py"], ["worker-app.py"]),
        ("both", ["unrelated.py"], []),
    ],
    ids=["repository", "scoped", "parent-only", "worker-only", "no-matches"],
)
def test_deadline_recovery_applies_requested_scope_to_parent_and_worker_findings(
    tmp_path, source, include_paths, distinct
):
    scan = deadline_fixture(
        tmp_path, "empty" if source == "parent" else "valid", include_paths=include_paths
    )

    def source_findings(source_name):
        rows = []
        for path in ("app.py", "other.py"):
            row = copy.deepcopy(scan.finding)
            row["identity"] = {"anchor": f"{source_name}-{path}"}
            row["locations"][0]["path"] = row["codeEvidence"][0]["path"] = path
            rows.append(row)
        return rows

    (tmp_path / "target" / "other.py").write_text("value = 1\n")
    if source != "parent":
        append_worker_findings(scan, source_findings("worker"))
    if source != "worker":
        draft = saved_draft(scan.scan_id, findings=[scan.finding, *source_findings("parent")])
        draft["coverage"].update(
            mode="scoped_path" if include_paths is not None else "deep_repository",
            inventoryStrategy="scoped_path" if include_paths is not None else "repository",
            includePaths=include_paths or ["."],
            excludePaths=[],
        )
        canonical_parent(scan, draft)
    workers = scan.directory / "artifacts/deep_discovery"
    original = {p: p.read_bytes() for p in workers.rglob("*.json") if p != scan.manifest}
    assert finish(scan)["deepScan"]["status"] == "succeeded"
    findings = json.loads((scan.directory / "findings.json").read_text())["findings"]
    head = json.loads((scan.directory / "checkpoint-head.json").read_text())["checkpoint"]
    checkpoint = json.loads((scan.directory / "checkpoints" / head).read_text())
    # Each available source starts with the same app.py finding; keep it exactly once in scope.
    expected = [scan.finding["identity"]["anchor"], *distinct] if distinct else []
    for rows in (findings, checkpoint["findings"]):
        assert sorted(row["identity"]["anchor"] for row in rows) == sorted(expected)
    assert all(path.read_bytes() == contents for path, contents in original.items())


@pytest.mark.parametrize(
    ("with_worker", "inventory"),
    [(False, None), (True, "invalid_strategy")],
    ids=["missing-without-worker", "invalid-with-worker"],
)
def test_scoped_deadline_recovers_interrupted_inventory_before_final_publication(
    tmp_path: Path, with_worker: bool, inventory: object
):
    scan = deadline_fixture(tmp_path, "valid" if with_worker else "empty", include_paths=["app.py"])
    draft = saved_draft(scan.scan_id)
    draft["coverage"].update(mode="scoped_path", includePaths=["app.py"], excludePaths=[])
    if inventory is None:
        draft["coverage"].pop("inventoryStrategy", None)
    else:
        draft["coverage"]["inventoryStrategy"] = inventory
    canonical_parent(scan, draft)
    worker_sources = {
        path: path.read_bytes() for path in scan.directory.glob("artifacts/**/checkpoints/*.json")
    }

    terminal = finish(scan)["deepScan"]
    assert terminal["status"] == "succeeded"
    assert terminal["terminalReason"] == "capped"
    assert terminal["completionSequence"] == 0
    recovered = read_review_state(scan.state, scan.directory)
    assert recovered["mode"] == "scoped_path"
    assert recovered["inventoryStrategy"] == "scoped_path"
    assert recovered["includePaths"] == ["app.py"]
    assert (
        "artifacts" not in json.loads((scan.directory / "scan-manifest.json").read_text())["scan"]
    )

    completed = run_workbench(
        scan.state,
        "complete-scan",
        "--scan-id",
        scan.scan_id,
        environment=scan.environment,
    )["scan"]
    assert completed["progress"]["status"] == "complete"
    assert completed["findingCount"] == int(with_worker)
    if with_worker:
        assert_retained_finding(scan)
    manifest = json.loads((scan.directory / "scan-manifest.json").read_text())
    assert manifest["scan"]["status"] == "completed"
    assert "artifacts" in manifest["scan"]
    assert all(path.read_bytes() == contents for path, contents in worker_sources.items())


@pytest.mark.parametrize("failure", ["publication", "commit"])
@pytest.mark.parametrize("existing_head", [False, True])
def test_failed_deadline_restores_sources_before_a_late_rejection(
    publication_scan, failure, existing_head
):
    scan = zero_discovery_deadline(publication_scan())
    candidate = worker_finding(scan, "candidate-one")
    candidate["provenance"]["candidateId"] = "candidate-one"
    result = scan.add_worker(status="canceled")
    earlier = scan.checkpoint(result.parent, findings=[candidate], mtime_ns=100)
    select_checkpoint(result.parent, earlier, mtime_ns=100)
    if existing_head:
        checkpoint = scan.checkpoint(scan.scan_dir, findings=scan.findings, mtime_ns=200)
        select_checkpoint(scan.scan_dir, checkpoint, mtime_ns=200)
    unrelated = scan.scan_dir / "artifacts/unrelated-worker/checkpoints/keep.json"
    unrelated.parent.mkdir(parents=True)
    unrelated.write_text("Unrelated worker evidence.")
    before = versioned_files(scan.scan_dir)
    with reject_deadline(scan.connection, failure):
        with pytest.raises(sqlite3.IntegrityError, match="deadline write failed"):
            scan.finish(terminal_reason="capped")
    assert scan.run_row()["status"] == "running"
    assert versioned_files(scan.scan_dir) == before
    rejected = review_surface(
        "decision", "Reviewed candidate", "rejected", candidate_id="candidate-one"
    )
    write_result_draft(
        result, saved_draft(scan.scan_id, surfaces=[rejected], complete=True), mtime_ns=300
    )
    assert scan.finish_deadline()["findingCount"] == 1
    assert scan.published_findings()[0]["title"] == scan.findings[0]["title"]
    assert any(
        row["disposition"] == "rejected" and row["label"] == "Reviewed candidate"
        for row in scan.review()["surfaces"]
    )


@pytest.mark.parametrize("newer", ["canonical", "unselected-checkpoint"])
def test_deadline_rollback_keeps_observation_order_for_stopped_recovery(publication_scan, newer):
    scan = zero_discovery_deadline(publication_scan())
    pending, closed = review_drafts(scan.scan_id)
    earlier, later = (pending, closed) if newer == "canonical" else (closed, pending)
    earlier["threatModel"] = {"summary": "Earlier model"}
    later["threatModel"] = {"summary": "Later model"}
    selected = write_checkpoint(scan.scan_dir / "checkpoints", earlier, mtime_ns=100)
    select_checkpoint(scan.scan_dir, selected, mtime_ns=100)
    canonical = later if newer == "canonical" else earlier
    path = scan.scan_dir / "scan-manifest.json"
    path.write_text(
        json.dumps(
            {"scan": {**scan.manifest(), "complete": True, "threatModel": canonical["threatModel"]}}
        )
    )
    (scan.scan_dir / "findings.json").write_text('{"findings":[]}')
    (scan.scan_dir / "coverage.json").write_text(
        json.dumps({**scan.coverage, **canonical["coverage"]})
    )
    date_parent(scan, 200 if newer == "canonical" else 100)
    if newer == "unselected-checkpoint":
        write_checkpoint(scan.scan_dir / "checkpoints", later, mtime_ns=200)
    before = versioned_files(scan.scan_dir)
    with reject_deadline(scan.connection, "publication"):
        with pytest.raises(sqlite3.IntegrityError, match="deadline write failed"):
            scan.finish(terminal_reason="capped")
    assert versioned_files(scan.scan_dir) == before
    scan.fail()
    assert scan.manifest()["threatModel"]["summary"] == canonical["threatModel"]["summary"]
    assert any(row["id"] == "review" for row in scan.review()["deferred"]) == (
        newer == "unselected-checkpoint"
    )


@pytest.mark.parametrize("committed", [False, True])
@pytest.mark.parametrize(
    "checkpoint_kind,staged,existing_target",
    [("valid", False, True), ("valid", True, True), ("empty", True, False), ("empty", True, True)],
)
def test_deadline_interrupt_preserves_only_committed_publication(
    tmp_path, monkeypatch, workbench_api, committed, checkpoint_kind, staged, existing_target
):
    scan = deadline_fixture(tmp_path, checkpoint_kind)
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(scan.state))
    monkeypatch.setenv("CODEX_HOME", scan.environment["CODEX_HOME"])
    deep_scan = workbench_api["deep_scan"]
    deep_scan.configure(SimpleNamespace(**workbench_api))
    original_manifest = scan.manifest.read_bytes()
    if not existing_target:
        scan.manifest.unlink()
    staged_path = scan.manifest.with_name("staged-manifest.json") if staged else None
    if staged_path:
        staged_path.write_bytes(original_manifest + b"\n")
    arguments = SimpleNamespace(
        omitted_worker_id=[],
        manifest_path=str(scan.manifest),
        staged_manifest_path=str(staged_path) if staged_path else None,
        terminal_reason="capped",
        coordinator_generation=int(scan.generation),
        scan_id=scan.scan_id,
    )

    class InterruptedCommit(sqlite3.Connection):
        def commit(self):
            # Both success and SQLite auto-rollback end the transaction.
            if committed:
                super().commit()
            else:
                self.rollback()
            signal.raise_signal(signal.SIGINT)

    with sqlite3.connect(scan.database, factory=InterruptedCommit) as connection:
        connection.row_factory = sqlite3.Row
        with pytest.raises(KeyboardInterrupt):
            deep_scan.finish_deep_scan(connection, arguments)
        status = connection.execute(
            "SELECT status FROM deep_scan_runs WHERE scan_id = ?", (scan.scan_id,)
        ).fetchone()[0]
    assert status == ("succeeded" if committed else "running")
    published = committed and checkpoint_kind == "valid"
    assert (scan.directory / "findings.json").exists() is published
    assert (scan.directory / "checkpoint-head.json").exists() is published
    if committed or existing_target:
        assert scan.manifest.read_bytes() == original_manifest + (
            b"\n" if staged and committed else b""
        )
    else:
        assert not scan.manifest.exists()
    if staged_path:
        assert staged_path.exists() is not committed
    with sqlite3.connect(scan.database) as connection:
        connection.row_factory = sqlite3.Row
        assert (
            deep_scan.finish_deep_scan(connection, arguments)["deepScan"]["status"] == "succeeded"
        )
    assert scan.manifest.read_bytes() == original_manifest + (b"\n" if staged else b"")
    if checkpoint_kind == "valid":
        assert_retained_finding(scan)


def observe_merge_writes(monkeypatch, scan, on_write):
    from workbench import retained_coverage, saved_sources

    saved = scan.api["saved_results"]
    write = saved.write_scan_local_bytes

    def observe(directory, relative, contents):
        on_write(write, directory, relative, contents)

    for module in (saved, saved_sources, retained_coverage):
        monkeypatch.setattr(module, "write_scan_local_bytes", observe)


@pytest.mark.parametrize("stage", ["checkpoints", "checkpoint-heads", "source-order"])
def test_failure_after_writing_evidence_removes_only_this_publications_files(
    publication_scan, monkeypatch, stage
):
    scan = zero_discovery_deadline(publication_scan())
    before = versioned_files(scan.scan_dir)
    unrelated = scan.scan_dir / "artifacts/unrelated-worker/checkpoints/keep.json"

    def fail_after_write(write, directory, relative, contents):
        write(directory, relative, contents)
        if Path(relative).parent.name == stage:
            unrelated.parent.mkdir(parents=True)
            unrelated.write_text("Concurrent review evidence.")
            raise RuntimeError("Interrupted deadline publication")

    observe_merge_writes(monkeypatch, scan, fail_after_write)
    with pytest.raises(RuntimeError, match="Interrupted deadline publication"):
        scan.finish(terminal_reason="capped")
    after = versioned_files(scan.scan_dir)
    assert after.pop(unrelated)[0] == b"Concurrent review evidence."
    assert after == before


def test_uncreated_worker_snapshot_does_not_interrupt_deadline_rollback(
    publication_scan, monkeypatch
):
    scan = zero_discovery_deadline(publication_scan())
    result = scan.add_worker(status="canceled")
    checkpoint = scan.checkpoint(result.parent)
    select_checkpoint(result.parent, checkpoint)
    before = versioned_files(scan.scan_dir)
    blocked = result.parent / "checkpoint-heads"
    failed = []

    def fail_before_snapshot(write, directory, relative, contents):
        if (directory / relative).parent == blocked:
            failed.append(relative)
            raise OSError("Could not create checkpoint directory")
        write(directory, relative, contents)

    observe_merge_writes(monkeypatch, scan, fail_before_snapshot)
    with reject_deadline(scan.connection, "publication"):
        with pytest.raises(sqlite3.IntegrityError, match="deadline write failed"):
            scan.finish(terminal_reason="capped")
    assert failed and not blocked.exists()
    assert versioned_files(scan.scan_dir) == before


@pytest.mark.parametrize("stage", ["checkpoints", "checkpoint-heads", "source-order"])
def test_deadline_rollback_preserves_preexisting_dangling_entry(
    publication_scan, monkeypatch, stage
):
    scan = zero_discovery_deadline(publication_scan())
    before = versioned_files(scan.scan_dir)
    attempted = []

    def record(write, directory, relative, contents):
        if Path(relative).parent.name == stage:
            attempted.append(directory / relative)
        write(directory, relative, contents)

    observe_merge_writes(monkeypatch, scan, record)
    with reject_deadline(scan.connection, "publication"):
        # Learn the actual content-addressed name this scan uses before substituting the entry.
        with pytest.raises(sqlite3.IntegrityError, match="deadline write failed"):
            scan.finish(terminal_reason="capped")
        target = attempted[0]
        attempted.clear()
        try:
            target.symlink_to("missing-target")
        except OSError:
            if os.name == "nt":
                pytest.skip("Symbolic links are unavailable")
            raise
        with pytest.raises((sqlite3.IntegrityError, scan.api["saved_results"].ContractError)):
            scan.finish(terminal_reason="capped")
    assert target in attempted
    assert target.is_symlink()
    assert os.readlink(target) == "missing-target"
    assert versioned_files(scan.scan_dir) == before
