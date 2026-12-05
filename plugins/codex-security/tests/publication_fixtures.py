"""Build recorded workbench scans and worker artifacts for publication and crash-recovery tests."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import uuid
from argparse import Namespace
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from deep_deadline_crash import interrupt_finish_before_commit
from workbench_test_support import (
    interrupt_publication,
    read_review_state,
    repository_recipe,
    write_completed_contract,
    write_draft_checkpoint,
)


def date_parent(scan, modified):
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        os.utime(scan.scan_dir / name, ns=(modified, modified))


def empty_parent(scan, owner):
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    coverage = {
        **scan.coverage,
        "surfaces": [],
        "explicitExclusions": [],
        "deferred": [],
        "openQuestions": [],
    }
    (scan.scan_dir / "coverage.json").write_text(json.dumps(coverage))
    for name in ("findings.json", "coverage.json", "scan-manifest.json"):
        os.utime(scan.scan_dir / name, ns=(0, 0))
    directory = scan.scan_dir if owner == "root" else scan.add_worker(status="canceled").parent
    return directory, coverage


def interrupt_retry(monkeypatch, scan, operation):
    with monkeypatch.context() as patch:
        patch.setattr(
            scan.api["saved_results"], "_write_prepared_scan_finalization", interrupt_publication
        )
        with pytest.raises(OSError, match="Synthetic publication interruption"):
            operation()


def stage_publication(scan, *, generation, result_path, title, complete=True):
    draft_dir = scan.scan_dir / "drafts"
    draft_dir.mkdir(exist_ok=True)
    draft_path = draft_dir / f"{uuid.uuid4()}.json"
    checkpoint_path = draft_dir / f"{uuid.uuid4()}.checkpoint.json"
    findings = copy.deepcopy(scan.findings)
    findings[0]["title"] = title
    draft = {
        "manifest": json.loads((scan.scan_dir / "scan-manifest.json").read_text()),
        "findings": {"findings": findings},
        "coverage": scan.coverage,
    }
    if not complete:
        draft["manifest"]["scan"]["complete"] = False
    if generation is not None:
        draft["deepScanPublication"] = {
            "coordinatorGeneration": generation,
            "resultPath": str(result_path),
        }
    draft_path.write_text(json.dumps(draft))
    checkpoint_path.write_text(
        json.dumps({"scanId": scan.scan_id, "findings": findings, "coverage": scan.coverage})
    )
    return Namespace(
        scan_id=scan.scan_id,
        claim_token=None,
        draft_path=str(draft_path),
        checkpoint_path=str(checkpoint_path),
        expected_draft_digest=None,
    )


def published_files(scan):
    return {
        path: path.read_bytes()
        for path in scan.scan_dir.rglob("*")
        if path.is_file() and "drafts" not in path.relative_to(scan.scan_dir).parts
    }


def versioned_files(directory):
    return {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in directory.rglob("*")
        if path.is_file()
    }


def zero_discovery_deadline(scan):
    with scan.connection:
        scan.connection.execute(
            "UPDATE deep_scan_runs SET status='running',phase='discovery', "
            "created_at='2000-01-01T00:00:00+00:00',manifest_path=NULL, "
            "terminal_reason=NULL,completed_at=NULL WHERE scan_id=?",
            (scan.scan_id,),
        )
    return scan


@contextmanager
def reject_deadline(connection, stage):
    trigger = {
        "publication": "BEFORE UPDATE OF completion_warnings_json ON scans",
        "commit": "BEFORE UPDATE OF status ON deep_scan_runs WHEN NEW.status='succeeded'",
    }[stage]
    connection.execute(
        f"CREATE TRIGGER reject_deadline {trigger} BEGIN SELECT RAISE(ABORT, 'deadline write failed'); END"
    )
    try:
        yield
    finally:
        connection.execute("DROP TRIGGER reject_deadline")


class PublicationScan(SimpleNamespace):
    """Drive publication and recovery against one test scan and its persisted worker records."""

    def publish(self, args, connection=None):
        return self.api["saved_results"].write_scan_draft(
            self.api["_WORKBENCH_DB_CONTEXT"],
            self.connection if connection is None else connection,
            args,
        )

    def manifest(self):
        return json.loads((self.scan_dir / "scan-manifest.json").read_text())["scan"]

    def published_findings(self):
        return json.loads((self.scan_dir / "findings.json").read_text())["findings"]

    def review(self):
        return read_review_state(self.connection, self.scan_dir)

    def finish_deadline(self):
        self.finish(terminal_reason="capped")
        return self.complete()

    def needs_recovery(self):
        return self.api["scan_context"](self.connection, self.scan_id)["scan"][
            "resultsRecoveryNeeded"
        ]

    def cancel(self):
        return self.api["saved_results"].cancel_scan(
            self.api["_WORKBENCH_DB_CONTEXT"],
            self.connection,
            Namespace(scan_id=self.scan_id, thread_id=None),
        )

    def scan_row(self):
        return self.connection.execute(
            "SELECT * FROM scans WHERE id = ?", (self.scan_id,)
        ).fetchone()

    def run_row(self):
        return self.connection.execute(
            "SELECT * FROM deep_scan_runs WHERE scan_id = ?", (self.scan_id,)
        ).fetchone()

    def checkpoint(self, output: Path, **draft) -> Path:
        """Write a checkpoint for this scan without selecting it as the head."""
        return write_draft_checkpoint(output, self.scan_id, **draft)

    def worker_draft(self, findings=(), **coverage_updates):
        """Build a completed worker result using this scan's coverage as the starting point."""
        return {
            "scanId": self.scan_id,
            "complete": True,
            "findings": list(findings),
            "coverage": {**self.coverage, **coverage_updates},
        }

    def add_worker(self, connection=None, *, status="succeeded", canonical=False) -> Path:
        """Register a discovery worker and return the path where the test can write its result manifest."""
        worker_id = str(uuid.uuid4())
        output = (
            self.scan_dir / "artifacts/deep_discovery/workers" / worker_id / "output"
            if canonical
            else self.scan_dir / "workers" / worker_id
        )
        output.mkdir(parents=True)
        result = output / "result.json"
        connection = self.connection if connection is None else connection
        with connection:
            connection.execute(
                "INSERT INTO deep_scan_workers (id, scan_id, kind, status, merge_state, "
                "prompt_path, artifact_dir, result_manifest_path, attempt, created_at, "
                "updated_at, completed_at) VALUES (?, ?, 'discovery', ?, ?, ?, ?, ?, 1, ?, ?, ?)",
                (
                    worker_id,
                    self.scan_id,
                    status,
                    "merged" if status == "succeeded" else "none",
                    str(output / "prompt.md"),
                    str(output),
                    str(result),
                    self.timestamp,
                    self.timestamp,
                    self.timestamp,
                ),
            )
        return result

    def canceled_discovery_output(self, connection=None, *, attempt=1):
        connection = self.connection if connection is None else connection
        result = self.add_worker(connection, status="canceled", canonical=True)
        output = result.parent
        worker_id = output.parent.name
        with connection:
            connection.execute(
                "UPDATE deep_scan_workers SET artifact_dir = ?, prompt_path = ?, "
                "result_manifest_path = NULL, attempt = ? WHERE id = ?",
                (str(output), str(output.parent / "prompt.md"), attempt, worker_id),
            )
        return worker_id, output

    def finish(self, connection=None, *, terminal_reason="saturated"):
        return self.api["deep_scan"].finish_deep_scan(
            self.connection if connection is None else connection,
            Namespace(
                scan_id=self.scan_id,
                terminal_reason=terminal_reason,
                manifest_path=str(self.scan_dir / "scan-manifest.json"),
                staged_manifest_path=None,
                omitted_worker_id=[],
            ),
        )["deepScan"]

    def complete(self, connection=None, *, prepare_only=False):
        return self.api["complete_scan"](
            self.connection if connection is None else connection,
            Namespace(scan_id=self.scan_id, claim_token=None, cost_json=None),
            prepare_only=prepare_only,
        )["scan"]

    def fail(self, message="Stopped."):
        return self.api["saved_results"].fail_scan(
            self.api["_WORKBENCH_DB_CONTEXT"],
            self.connection,
            Namespace(scan_id=self.scan_id, claim_token=None, cost_json=None, message=message),
        )["scan"]

    def preserve(self, connection=None):
        return self.api["saved_results"].preserve_scan_results(
            self.api["_WORKBENCH_DB_CONTEXT"],
            self.connection if connection is None else connection,
            Namespace(
                scan_id=self.scan_id, claim_token=None, thread_id=None, coordinator_generation=None
            ),
        )["scan"]

    def recover(self):
        return self.api["saved_results"].recover_scan_results(
            self.api["_WORKBENCH_DB_CONTEXT"], self.connection, Namespace(scan_id=self.scan_id)
        )["scan"]


@pytest.fixture
def publication_scan(workbench_api, workbench_db, tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    deep = workbench_api["deep_scan"]
    monkeypatch.setattr(
        deep,
        "_dependencies",
        SimpleNamespace(
            **workbench_api,
            preserve_stopped_results=workbench_api["preserve_stopped_results_after_transition"],
        ),
    )

    def create(*, mode="deep", scope=".", paths=None):
        target = tmp_path / "target"
        target.mkdir()
        (target / "subdir").mkdir()
        (target / "subdir" / "extract.py").write_text("# Synthetic scan target\n")
        if paths is not None:
            for directory in [*paths, "unrelated"]:
                if not (target / directory).is_file():
                    (target / directory).mkdir(exist_ok=True)
                    (target / directory / "extract.py").write_text("# Synthetic scoped target\n")
        include_paths = paths if paths is not None else [scope]
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir(mode=0o700)
        registered = workbench_api["register_cli_scan"](
            workbench_db,
            Namespace(
                repository=str(target),
                scan_dir=str(scan_dir),
                recipe_json=json.dumps(
                    repository_recipe(
                        target, mode, include_paths if paths is not None or scope != "." else None
                    )
                ),
                registration_json_stdin=False,
                recipe_json_stdin=False,
                parent_scan_id=None,
                archive_existing=False,
                archived_scan_dir=None,
            ),
        )
        scan_id = registered["scanId"]
        timestamp = workbench_db.execute(
            "SELECT started_at FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()[0]
        if mode == "deep":
            # Start with a finished Deep result so these tests only need to save it.
            with workbench_db:
                workbench_db.execute(
                    "INSERT INTO deep_scan_runs (scan_id, schema_version, workflow_version, "
                    "status, phase, workers, subagents, stop_after_no_new, max_discovery_runs, "
                    "manifest_path, terminal_reason, created_at, updated_at, completed_at) "
                    "VALUES (?, 1, 'deep-security-scan/v1', 'succeeded', 'terminal', 1, 0, 1, 1, "
                    "?, 'saturated', ?, ?, ?)",
                    (
                        scan_id,
                        str(scan_dir / "scan-manifest.json"),
                        timestamp,
                        timestamp,
                        timestamp,
                    ),
                )
        coverage_mode = (
            "scoped_path"
            if paths is not None or scope != "."
            else "deep_repository"
            if mode == "deep"
            else "repository"
        )
        write_completed_contract(
            scan_dir,
            scan_id,
            target,
            include_paths=include_paths,
            relative_path="subdir/extract.py",
            coverage_mode=coverage_mode,
            inventory_strategy="scoped_path" if scope != "." else "repository",
        )
        manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
        findings = json.loads((scan_dir / "findings.json").read_text())["findings"]
        coverage = json.loads((scan_dir / "coverage.json").read_text())
        if mode == "deep":
            coverage.update(surfaces=[], explicitExclusions=[], deferred=[])
        else:
            coverage["openQuestions"] = [{"question": "Which deployment controls apply?"}]
        for field in ("documentType", "schemaVersion", "scanId"):
            coverage.pop(field)
        # Use the same draft format as the writer, before finalization adds metadata.
        manifest = {"scan": {key: manifest["scan"][key] for key in ("target", "scope")}}
        findings[0]["severity"]["changeConditions"] = "Reassess if the upload route is removed."
        findings[0]["provenance"]["sourceFindings"] = [
            {"id": "review-1:candidate-1", "finding": {"summary": "Retained original wording."}}
        ]
        for name, value in (
            ("scan-manifest.json", manifest),
            ("findings.json", {"findings": findings}),
            ("coverage.json", coverage),
        ):
            (scan_dir / name).write_text(json.dumps(value))
        return PublicationScan(
            api=workbench_api,
            connection=workbench_db,
            scan_id=scan_id,
            scan_dir=scan_dir,
            timestamp=timestamp,
            findings=findings,
            coverage=coverage,
        )

    return create


@pytest.fixture
def saturated_scan(publication_scan):
    scan = publication_scan()
    completed_result = scan.add_worker()
    completed_result.write_text(json.dumps(scan.worker_draft(scan.findings)))
    reducer_result = scan.add_worker()
    reducer_result.write_bytes(completed_result.read_bytes())
    with scan.connection:
        scan.connection.execute(
            "UPDATE deep_scan_workers SET completion_sequence = 1 WHERE id = ?",
            (completed_result.parent.name,),
        )
        scan.connection.execute(
            "UPDATE deep_scan_workers SET kind = 'dedup', merge_state = 'none' WHERE id = ?",
            (reducer_result.parent.name,),
        )
        scan.connection.execute(
            "INSERT INTO deep_scan_dedup_inputs "
            "(scan_id, dedup_worker_id, discovery_worker_id, input_order) VALUES (?, ?, ?, 0)",
            (scan.scan_id, reducer_result.parent.name, completed_result.parent.name),
        )
        scan.connection.execute(
            "UPDATE deep_scan_runs SET status = 'running', phase = 'discovery', "
            "consecutive_no_new = stop_after_no_new, completion_sequence = 1, "
            "max_discovery_runs = 3, discovery_runs_dispatched = 1, "
            "manifest_path = NULL, terminal_reason = NULL, completed_at = NULL WHERE scan_id = ?",
            (scan.scan_id,),
        )
    scan.completed_worker_id = completed_result.parent.name
    scan.reducer_id = reducer_result.parent.name
    return scan


@pytest.fixture
def deadline_scan(saturated_scan):
    with saturated_scan.connection:
        saturated_scan.connection.execute(
            "UPDATE deep_scan_runs SET created_at = '2000-01-01T00:00:00+00:00' WHERE scan_id = ?",
            (saturated_scan.scan_id,),
        )
    return saturated_scan


@pytest.fixture
def finish_after_crashes(deadline_scan, tmp_path):
    def publication():
        findings = deadline_scan.published_findings()
        for finding in findings:
            finding["provenance"].setdefault("previousFindings", [])
        return deadline_scan.review(), findings

    def run():
        scan = deadline_scan
        database = tmp_path / "crash-recovery.db"
        with sqlite3.connect(database) as connection:
            scan.connection.backup(connection)

        inputs = versioned_files(scan.scan_dir / "artifacts" / "deep_discovery")
        publications = []
        for hash_seed in (1, 17):
            interrupt_finish_before_commit(database, scan, hash_seed)
            publications.append(publication())
            with sqlite3.connect(database) as connection:
                status = connection.execute(
                    "SELECT status FROM deep_scan_runs WHERE scan_id = ?", (scan.scan_id,)
                ).fetchone()[0]
                assert status == "running"
        with sqlite3.connect(database) as connection:
            connection.row_factory = sqlite3.Row
            scan.finish(connection, terminal_reason="capped")
            completed = scan.complete(connection)
        assert completed["progress"]["status"] == "complete"
        coverage, findings = publication()
        for previous in publications:
            assert previous == (coverage, findings)
        assert all(path.read_bytes() == contents for path, (contents, _) in inputs.items())
        return completed, coverage

    return run


def assert_published_aggregate(scan):
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    for finding in findings:
        for field in ("findingId", "occurrenceId", "fingerprints"):
            value = finding.pop(field)
            assert value
    assert findings == scan.findings
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    if "coverageRef" in manifest["scan"]:
        coverage = json.loads((scan.scan_dir / "coverage.json").read_text())
        for field in ("documentType", "schemaVersion", "scanId"):
            coverage.pop(field)
        assert coverage == scan.coverage
    else:
        assert manifest["scan"]["review"] == {
            "excludedPaths": [item["pattern"] for item in scan.coverage["explicitExclusions"]],
        }
        assert not (scan.scan_dir / "coverage.json").exists()
    assert (scan.scan_dir / "report.md").is_file()


def worker_finding(scan, anchor):
    finding = copy.deepcopy(scan.findings[0])
    finding["identity"] = {"anchor": anchor}
    finding["title"] = anchor
    finding["provenance"] = {"source": "local_plugin"}
    return finding
