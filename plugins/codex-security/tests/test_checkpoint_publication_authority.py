"""Test which saved parent and worker checkpoints may supply findings after publication or a stop."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import subprocess
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

import pytest
from publication_fixtures import date_parent, empty_parent, interrupt_retry
from test_workbench_standard_deep_results import deep_scan_fixture
from workbench_test_support import (
    archive_finding,
    get_scan,
    interrupt_publication,
    read_review_state,
    review_surface,
    run_workbench,
    saved_draft,
    select_checkpoint,
    sort_checkpoint_entries,
    upsert_deep_worker,
    worker_paths,
    write_checkpoint,
    write_frozen_source,
    write_result_draft,
)


def captured_head(scan_dir, directory):
    head = scan_dir / directory / "checkpoint-head.json"
    observation = {**json.loads(head.read_text()), "observedAtNs": str(head.stat().st_mtime_ns)}
    (snapshot,) = [
        path
        for path in (head.parent / "checkpoint-heads").glob("*.json")
        if json.loads(path.read_text()) == observation
    ]
    return snapshot.relative_to(scan_dir).as_posix()


def omit_saved_heads(scan, patch):
    saved = scan.api["saved_results"]
    prepare = saved._prepare_scan_finalization

    def legacy_documents(*args, **kwargs):
        kwargs["draft_documents"][0]["scan"].pop("preservedCheckpointHeads")
        return prepare(*args, **kwargs)

    patch.setattr(saved, "_prepare_scan_finalization", legacy_documents)


def clear_recorded_heads(scan):
    with scan.connection:
        scan.connection.execute(
            "UPDATE scans SET retained_checkpoint_heads_json = NULL WHERE id = ?", (scan.scan_id,)
        )


def reject_snapshot_write(scan, patch, stage):
    saved = scan.api["saved_results"]
    if stage == "publication":
        patch.setattr(saved, "_write_prepared_scan_finalization", interrupt_publication)
        return

    write = saved.write_scan_local_bytes

    def fail_snapshot(root, relative, contents):
        if Path(relative).parent.name == stage:
            raise OSError("Synthetic publication interruption")
        return write(root, relative, contents)

    patch.setattr("workbench.saved_sources.write_scan_local_bytes", fail_snapshot)


def fail_recovery(scan, monkeypatch, stage):
    with monkeypatch.context() as patch:
        reject_snapshot_write(scan, patch, stage)
        with pytest.raises(
            (OSError, scan.api["saved_results"].ContractError),
            match="Synthetic publication interruption",
        ):
            scan.recover()


def observe_head(scan, head):
    return scan.api["saved_results"]._capture_saved_source(
        scan.scan_dir, head.relative_to(scan.scan_dir).as_posix(), scan.scan_id
    )


def register_result(scan, result, checkpoint):
    with scan.connection:
        scan.connection.execute(
            "UPDATE deep_scan_workers SET result_manifest_path = ? WHERE id = ?",
            (str(checkpoint), result.parent.name),
        )


def outputs(scan):
    paths = (
        scan.scan_dir / name
        for name in ("findings.json", "coverage.json", "scan-manifest.json", "report.md")
    )
    return {path: path.read_bytes() for path in paths if path.exists()}


def add_independent_worker(scan):
    scan.findings[0]["identity"]["anchor"] = "independent-worker"
    scan.findings[0]["locations"][0].update(startLine=20, endLine=21)
    return scan.add_worker(status="canceled")


def test_flat_source_named_like_order_metadata_replays(publication_scan):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    source = scan.scan_dir / "sourceTimes"
    source.write_text(json.dumps(scan.worker_draft(scan.findings)))
    register_result(scan, result, source)
    stopped = scan.fail("Stopped scan.")
    assert stopped["findingCount"] == 1
    retained = json.loads(scan.scan_row()["retained_source_digests_json"])
    assert isinstance(retained["sourceTimes"], str)
    assert scan.preserve()["findingCount"] == 1
    assert scan.recover()["findingCount"] == 1


def test_public_stop_retains_accepted_partial_evidence_and_newer_rejection(tmp_path):
    state, home, _, scan_dir, scan_id = deep_scan_fixture(tmp_path, workers=2)
    environment = {"CODEX_HOME": str(home)}
    finding = archive_finding("app.py")
    deferred = {
        "candidateId": "pending-query",
        "reason": "Validation is pending.",
        "paths": ["app.py"],
    }
    coverage = {
        "completeness": "partial",
        "surfaces": [],
        "explicitExclusions": [],
        "deferred": [deferred],
    }
    workers = []
    for accepted in (True, False):
        name = "accepted" if accepted else "interrupted"
        prompt, output, result = worker_paths(scan_dir, name)
        worker_id = str(uuid.uuid4())
        paths = (str(prompt), str(output), "--attempt", "1")
        upsert_deep_worker(
            state, scan_id, worker_id, "discovery", "running", *paths, environment=environment
        )
        current = copy.deepcopy(finding)
        current["identity"]["anchor"] = name
        current["extensions"] = {"candidateId": name}
        draft = {"scanId": scan_id, "complete": True, "findings": [current], "coverage": coverage}
        result.write_text(json.dumps(draft))
        write_checkpoint(output / "checkpoints", draft)
        if accepted:
            upsert_deep_worker(
                state,
                scan_id,
                worker_id,
                "discovery",
                "succeeded",
                *paths,
                "--result-manifest-path",
                str(result),
                environment=environment,
            )
        else:
            rejected = {
                **draft,
                "complete": False,
                "findings": [],
                "coverage": {
                    **coverage,
                    "surfaces": [
                        {
                            "candidateId": name,
                            "label": "Reviewed candidate",
                            "disposition": "rejected",
                            "receiptRefs": [],
                        }
                    ],
                },
            }
            head = write_checkpoint(output / "checkpoints", rejected)
            pointer = select_checkpoint(output, head)
            observed = result.stat().st_mtime_ns
            os.utime(pointer, ns=(observed, observed))
        workers.append(worker_id)

    stopped = run_workbench(
        state,
        "fail-deep-scan",
        "--scan-id",
        scan_id,
        "--message",
        "Original worker failure.",
        "--deep-status",
        "interrupted",
        environment=environment,
    )["deepScan"]
    assert stopped["status"] == "interrupted"
    scan = get_scan(state, scan_id)["scan"]
    assert scan["findingCount"] == 1
    findings = json.loads((scan_dir / "findings.json").read_text())["findings"]
    assert [item["identity"]["anchor"] for item in findings] == ["accepted"]
    retained_coverage = read_review_state(state, scan_dir)
    assert "completeness" not in retained_coverage
    assert any(item.get("candidateId") == "pending-query" for item in retained_coverage["deferred"])
    assert any(
        item.get("candidateId") == "interrupted" and item["disposition"] == "rejected"
        for item in retained_coverage["surfaces"]
    )
    assert scan["failureMessage"] == "Original worker failure."
    assert {worker["id"]: worker["status"] for worker in stopped["workers"]} == {
        workers[0]: "succeeded",
        workers[1]: "canceled",
    }


@pytest.mark.parametrize(
    "archived,has_head,complete",
    [(False, True, False), (True, True, True), (False, False, True), (True, False, False)],
)
def test_recovery_honors_rejection_committed_before_result_replacement(
    workbench_db, publication_scan, archived, has_head, complete
):
    scan = publication_scan()
    provisional = copy.deepcopy(scan.findings[0])
    provisional["extensions"] = {"candidateId": "candidate-rejected"}
    retained = copy.deepcopy(scan.findings[0])
    retained["identity"]["anchor"] = "independent-finding"
    retained["extensions"] = {"candidateId": "candidate-retained"}
    retained["locations"][0]["startLine"] = 20
    retained["locations"][0]["endLine"] = 21
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result_path = scan.add_worker(status="canceled")
    if archived:
        result_path = result_path.parent / "attempts" / "attempt-1" / "result.json"
        result_path.parent.mkdir(parents=True)
    previous = scan.worker_draft([provisional, retained])
    write_result_draft(result_path, previous, mtime_ns=100)
    old_checkpoint = write_checkpoint(result_path.parent / "checkpoints", previous, mtime_ns=100)
    rejected = {
        **previous,
        "complete": complete,
        "findings": [retained],
        "coverage": {
            **scan.coverage,
            "surfaces": [
                {
                    "candidateId": "candidate-rejected",
                    "label": "Validated candidate disposition",
                    "disposition": "rejected",
                    "receiptRefs": [],
                }
            ],
        },
    }
    checkpoint = write_checkpoint(result_path.parent / "checkpoints", rejected, mtime_ns=200)
    if has_head:
        select_checkpoint(result_path.parent, checkpoint, mtime_ns=300)
    saved_bytes = {path: path.read_bytes() for path in (result_path, old_checkpoint, checkpoint)}

    stopped = scan.fail("Audit stopped.")

    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert stopped["findingCount"] == len(findings) == (1 if has_head else 2)
    assert any(finding["identity"]["anchor"] == "independent-finding" for finding in findings)
    assert all(path.read_bytes() == contents for path, contents in saved_bytes.items())
    if has_head:
        coverage = read_review_state(workbench_db, scan.scan_dir)
        assert any(
            surface.get("candidateId") == "candidate-rejected"
            and surface.get("disposition") == "rejected"
            for surface in coverage["surfaces"]
        )


def save_disposition(scan, directory, disposition, *, title=None):
    directory.mkdir(parents=True, exist_ok=True)
    finding = copy.deepcopy(scan.findings[0])
    if title is not None:
        finding["title"] = title
    finding["extensions"] = {"candidateId": "candidate-disposition"}
    draft = scan.worker_draft(
        [finding] if disposition == "reported" else [],
        surfaces=[
            {
                "candidateId": "candidate-disposition",
                "label": "Validated candidate disposition",
                "disposition": disposition,
                "receiptRefs": [],
            }
        ],
    )
    checkpoint = write_checkpoint(directory / "checkpoints", draft)
    head = select_checkpoint(directory, checkpoint)
    result = directory / "result.json"
    observed = (
        max(
            checkpoint.stat().st_mtime_ns,
            result.stat().st_mtime_ns if result.exists() else 0,
        )
        + 1
    )
    os.utime(head, ns=(observed, observed))
    return draft


@pytest.mark.parametrize("legacy_publication", [False, True], ids=["observation", "payload"])
def test_recovery_needed_compares_checkpoint_observation(
    workbench_api,
    publication_scan,
    monkeypatch,
    legacy_publication,
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    os.utime(result, ns=(200, 200))
    save_disposition(scan, result.parent, "rejected")
    head = result.parent / "checkpoint-head.json"
    os.utime(head, ns=(100, 100))
    directory = result.parent.relative_to(scan.scan_dir).as_posix()
    saved = workbench_api["saved_results"]
    capture = saved._capture_saved_source

    def capture_legacy_head(scan_dir, relative, scan_id, **kwargs):
        captured = capture(scan_dir, relative, scan_id, **kwargs)
        heads = kwargs.get("checkpoint_heads")
        if heads is not None and relative == f"{directory}/checkpoint-head.json":
            # Legacy writers selected the payload while retaining every observation.
            heads[directory] = next(
                path for path in captured if Path(path).parent.name == "checkpoints"
            )
        return captured

    with monkeypatch.context() as patch:
        if legacy_publication:
            patch.setattr("workbench.retained_coverage._capture_saved_source", capture_legacy_head)
            patch.setattr(saved, "_capture_saved_source", capture_legacy_head)
        stopped = scan.fail()
        assert stopped["findingCount"] == 1
        os.utime(head, ns=(300, 300))
        published = scan.recover()
        assert published["findingCount"] == 0

    manifest = scan.manifest()
    sources = manifest["preservedSources"]
    assert sorted(
        int(json.loads((scan.scan_dir / path).read_text())["observedAtNs"])
        for path in sources
        if Path(path).parent.as_posix() == f"{directory}/checkpoint-heads"
    ) == [100, 300]
    assert Path(manifest["preservedCheckpointHeads"][directory]).parent.name == (
        "checkpoints" if legacy_publication else "checkpoint-heads"
    )
    assert not scan.needs_recovery()
    os.utime(head, ns=(100, 100))
    assert scan.needs_recovery()
    recovered = scan.recover()
    assert recovered["findingCount"] == 1
    assert not recovered["resultsRecoveryNeeded"]
    final = scan.manifest()
    assert final["preservedSources"] == sources
    assert final["preservedCheckpointHeads"][directory] == captured_head(scan.scan_dir, directory)


@pytest.mark.parametrize("archived", [False, True], ids=["current-head", "newer-archive"])
@pytest.mark.parametrize("disposition", ["reported", "rejected"])
def test_newer_checkpoint_disposition_precedes_older_archived_head(
    workbench_db, publication_scan, archived, disposition
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET attempt = 3 WHERE scan_id = ?", (scan.scan_id,)
        )
    old = result.parent / "attempts" / "attempt-2"
    save_disposition(scan, old, "rejected" if disposition == "reported" else "reported")
    current = result.parent / "attempts" / "attempt-10" if archived else result.parent
    draft = save_disposition(scan, current, disposition)
    (current / "result.json").write_text(json.dumps(draft))

    stopped = scan.fail("Audit stopped.")

    assert stopped["findingCount"] == (1 if disposition == "reported" else 0)


@pytest.mark.parametrize(
    "head_change,root_head",
    [
        ("replaced", False),
        ("removed", True),
        ("missing-checkpoint", False),
        ("newer-report", False),
    ],
)
def test_frozen_stopped_replay_ignores_later_worker_head_changes(
    publication_scan, monkeypatch, head_change, root_head
):
    import finalize_scan_contract

    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.scan_dir / "result.json" if root_head else scan.add_worker(status="canceled")
    previous = save_disposition(scan, result.parent, "reported")
    result.write_text(json.dumps(previous))
    if head_change == "newer-report":
        save_disposition(scan, result.parent, "reported", title="Captured worker report")
    else:
        save_disposition(scan, result.parent, "rejected")
    directory = result.parent.relative_to(scan.scan_dir).as_posix()
    head = result.parent / "checkpoint-head.json"
    original_head = (head.read_bytes(), head.stat().st_mtime_ns)
    original_outputs = outputs(scan)
    write_bytes = finalize_scan_contract.write_scan_local_bytes
    failed_writes = []

    def fail_manifest_write(directory, relative, payload, **kwargs):
        if relative != "scan-manifest.json" or failed_writes:
            return write_bytes(directory, relative, payload, **kwargs)
        failed_writes.append(json.loads((directory / "findings.json").read_text())["scanId"])
        raise OSError("Failed to publish manifest")

    with monkeypatch.context() as patch:
        patch.setattr(finalize_scan_contract, "write_scan_local_bytes", fail_manifest_write)
        scan.fail("Audit stopped.")
    row = scan.scan_row()
    if not root_head:
        assert (head.read_bytes(), head.stat().st_mtime_ns) == original_head
    expected_heads = {directory: captured_head(scan.scan_dir, directory)}
    assert failed_writes == [scan.scan_id]
    assert row["status"] == "failed"
    assert row["failure_message"] == "Audit stopped."
    assert row["retained_source_digests_json"]
    assert row["seal_manifest_digest"] is None
    assert outputs(scan) == original_outputs
    original_sources = row["retained_source_digests_json"]
    original_run = dict(scan.run_row())
    if head_change == "replaced":
        save_disposition(scan, result.parent, "reported")
    elif head_change == "newer-report":
        save_disposition(scan, result.parent, "reported", title="Later worker report")
    elif head_change == "removed":
        head.unlink()
    else:
        head.write_text(json.dumps({"checkpoint": "a" * 64 + ".json"}))

    replayed = scan.preserve()

    expected = ["Captured worker report"] if head_change == "newer-report" else []
    assert replayed["findingCount"] == len(expected)
    assert [finding["title"] for finding in scan.published_findings()] == expected
    assert json.loads(result.read_text()) == previous
    row = scan.scan_row()
    assert row["failure_message"] == "Audit stopped."
    assert row["retained_source_digests_json"] == original_sources
    assert json.loads(row["retained_checkpoint_heads_json"]) == expected_heads
    assert row["seal_manifest_digest"]
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["preservedCheckpointHeads"] == expected_heads
    assert dict(scan.run_row()) == original_run


def test_legacy_frozen_publication_keeps_result_fallback_without_saved_heads(
    workbench_api, publication_scan, monkeypatch
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    previous = save_disposition(scan, result.parent, "reported")
    result.write_text(json.dumps(previous))
    save_disposition(scan, result.parent, "rejected")
    (result.parent / "checkpoint-head.json").unlink()

    with monkeypatch.context() as patch:
        patch.setattr(
            workbench_api["saved_results"],
            "_write_prepared_scan_finalization",
            interrupt_publication,
        )
        scan.fail("Audit stopped.")
    clear_recorded_heads(scan)
    save_disposition(scan, result.parent, "rejected")

    replayed = scan.preserve()

    assert replayed["findingCount"] == 1


@pytest.mark.parametrize("head_time,root_head", [(0, False), (-1, True), (1, False), (-1, False)])
def test_recovery_uses_live_selection_regardless_of_head_timestamp(
    publication_scan, head_time, root_head
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.scan_dir / "result.json" if root_head else scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    save_disposition(scan, result.parent, "rejected")
    head = result.parent / "checkpoint-head.json"
    observed = head.stat().st_mtime_ns
    assert scan.fail()["findingCount"] == 0
    assert not scan.needs_recovery()
    save_disposition(scan, result.parent, "reported")
    os.utime(head, ns=(observed + head_time, observed + head_time))
    assert scan.needs_recovery()
    recovered = scan.recover()
    assert recovered["findingCount"] == 1
    assert recovered["resultsRecoveryNeeded"] is False


@pytest.mark.parametrize("pending_offset", [-100, 0, 100])
@pytest.mark.parametrize(
    "head_time,root_head,reverse_order",
    [(100, False, False), (100, True, True), (300, True, False), (300, False, True)],
)
def test_head_reselection_preserves_equal_or_newer_pending_evidence(
    workbench_db,
    publication_scan,
    monkeypatch,
    pending_offset,
    head_time,
    reverse_order,
    root_head,
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.scan_dir / "result.json" if root_head else scan.add_worker(status="canceled")
    if root_head:
        date_parent(scan, 0)
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    os.utime(result, ns=(50, 50))
    head = result.parent / "checkpoint-head.json"
    os.utime(head, ns=(300, 300))
    observe_head(scan, head)
    selected = save_disposition(scan, result.parent, "rejected")
    selected["coverage"]["resolvedDeferred"] = [
        {"id": "review-task", "reason": "Review completed."}
    ]
    checkpoint = write_checkpoint(result.parent / "checkpoints", selected)
    select_checkpoint(result.parent, checkpoint, mtime_ns=head_time)
    pending = write_checkpoint(
        result.parent / "checkpoints",
        {
            "scanId": scan.scan_id,
            "complete": False,
            "findings": [],
            "coverage": {
                **scan.coverage,
                "deferred": [
                    {
                        "candidateId": "candidate-disposition",
                        "reason": "Validation remains pending.",
                        "paths": ["app.py"],
                    },
                    {
                        "id": "review-task",
                        "reason": "Review remains pending.",
                        "paths": ["other.py"],
                    },
                ],
            },
        },
    )
    pending_time = head_time + pending_offset
    os.utime(pending, ns=(pending_time, pending_time))
    sort_checkpoint_entries(monkeypatch, reverse=reverse_order)

    scan.fail("Audit stopped.")

    coverage = read_review_state(workbench_db, scan.scan_dir)
    reasons = {row["reason"] for row in coverage["deferred"]}
    assert ("Validation remains pending." in reasons) == (pending_offset >= 0)
    assert ("Review remains pending." in reasons) == (pending_offset >= 0)


@pytest.mark.parametrize(
    "head_time,result_time,reverse_order",
    [(100, 50, True), (100, 400, False), (300, 50, False), (300, 400, True)],
)
def test_reselection_keeps_the_selected_model_and_newer_result_precedence(
    publication_scan,
    monkeypatch,
    head_time,
    result_time,
    reverse_order,
):
    scan = publication_scan()
    result = scan.add_worker(status="canceled")
    head = result.parent / "checkpoint-head.json"
    draft = save_disposition(scan, result.parent, "reported")
    draft["threatModel"] = {"summary": "The current result model."}
    write_result_draft(result, draft, mtime_ns=result_time)
    for summary, observed in (("The earlier model.", 300), ("The selected model.", head_time)):
        draft["threatModel"] = {"summary": summary}
        checkpoint = write_checkpoint(result.parent / "checkpoints", draft)
        select_checkpoint(result.parent, checkpoint, mtime_ns=observed)
        if summary == "The earlier model.":
            observe_head(scan, head)
    sort_checkpoint_entries(monkeypatch, reverse=reverse_order)

    scan.fail("Audit stopped.")

    manifest = scan.manifest()
    expected = "The current result model." if result_time > head_time else "The selected model."
    assert manifest["threatModel"]["summary"] == expected


@pytest.mark.parametrize("head_time,reverse_order", [(100, True), (300, False)])
def test_partial_reselection_keeps_independent_accepted_dispositions(
    publication_scan, monkeypatch, head_time, reverse_order
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    os.utime(result, ns=(50, 50))
    selected = save_disposition(scan, result.parent, "rejected")
    head = result.parent / "checkpoint-head.json"
    os.utime(head, ns=(300, 300))
    observe_head(scan, head)
    selected["complete"] = False
    selected["coverage"]["surfaces"][0]["candidateId"] = "independent-candidate"
    checkpoint = write_checkpoint(result.parent / "checkpoints", selected)
    select_checkpoint(result.parent, checkpoint, mtime_ns=head_time)
    sort_checkpoint_entries(monkeypatch, reverse=reverse_order)

    stopped = scan.fail("Audit stopped.")

    assert stopped["findingCount"] == 0


@pytest.mark.parametrize("root_head", [False, True], ids=["worker", "root"])
def test_publication_metadata_uses_the_captured_head(
    workbench_api, publication_scan, monkeypatch, root_head
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.scan_dir / "result.json" if root_head else scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    saved = workbench_api["saved_results"]
    capture = saved._capture_saved_source
    relative_head = (result.parent / "checkpoint-head.json").relative_to(scan.scan_dir).as_posix()

    changed = False

    def replace_before_capture(directory, relative, *args, **kwargs):
        nonlocal changed
        if relative == relative_head and not changed:
            changed = True
            save_disposition(scan, result.parent, "rejected")
        return capture(directory, relative, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr("workbench.retained_coverage._capture_saved_source", replace_before_capture)
        stopped = scan.fail("Audit stopped.")
    manifest = scan.manifest()
    directory = result.parent.relative_to(scan.scan_dir).as_posix()
    assert manifest["preservedCheckpointHeads"] == {
        directory: captured_head(scan.scan_dir, directory)
    }
    assert stopped["findingCount"] == 0
    assert scan.needs_recovery() is False


@pytest.mark.cross_platform
@pytest.mark.parametrize("explicit", [False, True], ids=["cancel", "recover"])
def test_captured_result_keeps_the_shared_receipt_recorded_after_enumeration(
    publication_scan, monkeypatch, explicit
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True)
    output = result.parent
    receipt = "artifacts/evidence.txt"
    for directory, contents in ((scan.scan_dir, "Shared"), (output, "Unrelated")):
        (directory / receipt).parent.mkdir(exist_ok=True)
        (directory / receipt).write_text(contents)
    surface = {
        **review_surface("entry", "Entry", "no_issue_found", receipts=[receipt]),
        "provenance": {"scanReceiptRefs": [receipt]},
    }

    if explicit:
        scan.fail()

    def publish(note, time):
        draft = saved_draft(scan.scan_id, complete=True, surfaces=[{**surface, "notes": note}])
        draft["reviewState"] = draft.pop("coverage")
        checkpoint = write_checkpoint(output / "checkpoints", draft, mtime_ns=time)
        select_checkpoint(output, checkpoint, mtime_ns=time)
        write_result_draft(result, draft, mtime_ns=time)
        return checkpoint

    publish("Earlier", 100)
    saved = scan.api["saved_results"]
    read = saved._read_saved_result
    published = []

    def replace_before_result_read(directory, relative, *args, **kwargs):
        if directory / relative == result and not published:
            # The result advances twice after checkpoint enumeration. Only the
            # second update is reachable from the live head.
            published.extend([publish("Middle", 200), publish("Latest", 300)])
        return read(directory, relative, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr("workbench.saved_sources._read_saved_result", replace_before_result_read)
        patch.setattr("workbench.retained_coverage._read_saved_result", replace_before_result_read)
        if explicit:
            scan.recover()
        else:
            scan.cancel()

    frozen = scan.manifest()["preservedSources"]
    assert len(published) == 2
    for checkpoint in published:
        assert checkpoint.relative_to(scan.scan_dir).as_posix() in frozen
    (entry,) = scan.review()["surfaces"]
    assert entry["notes"] == "Latest"
    assert entry["receiptRefs"] == [receipt]
    assert entry["disposition"] == "no_issue_found"

    published[-1].write_text("{}")
    with pytest.raises(
        saved.ContractError, match="Frozen stopped-scan checkpoint set is incomplete"
    ):
        saved._recovery_source_digests(
            scan.api["_WORKBENCH_DB_CONTEXT"], scan.connection, scan.scan_row()
        )


@pytest.mark.parametrize("legacy_state", ["published", "failed-publication"])
def test_legacy_checkpoint_selection_is_reconstructed_from_frozen_sources(
    workbench_api, workbench_db, publication_scan, monkeypatch, legacy_state
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    save_disposition(scan, result.parent, "rejected")
    saved = workbench_api["saved_results"]
    with monkeypatch.context() as patch:
        if legacy_state == "published":
            omit_saved_heads(scan, patch)
        else:
            patch.setattr(saved, "_write_prepared_scan_finalization", interrupt_publication)
        scan.fail("Audit stopped.")
    clear_recorded_heads(scan)
    if legacy_state == "failed-publication":
        scan.preserve()
    context = workbench_api["scan_context"](workbench_db, scan.scan_id)["scan"]
    assert context["findingCount"] == 0
    assert context["resultsRecoveryNeeded"] is False


def test_legacy_omitted_root_head_does_not_require_recovery(
    workbench_api, publication_scan, monkeypatch
):
    scan = publication_scan()
    result = scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    saved = workbench_api["saved_results"]
    _, parent = saved._read_saved_parent_result(scan.scan_dir, scan.scan_id)
    checkpoint = write_checkpoint(scan.scan_dir / "checkpoints", parent)
    head = select_checkpoint(scan.scan_dir, checkpoint)
    prepare = saved._prepare_scan_finalization

    def legacy_documents(*args, **kwargs):
        heads = kwargs["draft_documents"][0]["scan"]["preservedCheckpointHeads"]
        heads.pop(".")
        for directory, snapshot in heads.items():
            checkpoint = json.loads((scan.scan_dir / snapshot).read_text())["checkpoint"]
            heads[directory] = (Path(directory) / "checkpoints" / checkpoint).as_posix()
        return prepare(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(saved, "_prepare_scan_finalization", legacy_documents)
        scan.fail()
    manifest_path = scan.scan_dir / "scan-manifest.json"
    original = manifest_path.read_bytes()
    manifest = json.loads(original)["scan"]
    assert "." not in manifest["preservedCheckpointHeads"]
    assert captured_head(scan.scan_dir, ".") in manifest["preservedSources"]
    assert not scan.needs_recovery()
    preserved = scan.preserve()
    assert not preserved["resultsRecoveryNeeded"]
    assert manifest_path.read_bytes() == original
    observed = head.stat().st_mtime_ns + 1_000_000
    os.utime(head, ns=(observed, observed))
    assert scan.needs_recovery()
    assert manifest_path.read_bytes() == original


@pytest.mark.parametrize("change", ["new-checkpoint", "identical-result-rewrite"])
def test_explicit_recovery_preserves_database_only_source_times(
    workbench_api, publication_scan, monkeypatch, change
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    os.utime(result, ns=(100, 100))
    saved = workbench_api["saved_results"]
    write = saved.write_scan_local_bytes

    def fail_source_order(root, relative, contents):
        if relative.startswith("source-order/"):
            raise OSError("Synthetic ordering snapshot failure")
        return write(root, relative, contents)

    with monkeypatch.context() as patch:
        patch.setattr("workbench.saved_sources.write_scan_local_bytes", fail_source_order)
        scan.fail()
    retained = json.loads(scan.scan_row()["retained_source_digests_json"])
    relative_result = result.relative_to(scan.scan_dir).as_posix()
    assert retained["sourceTimes"][relative_result] == 100
    assert not any(path.startswith("source-order/") for path in retained["sources"])
    if change == "new-checkpoint":
        save_disposition(scan, result.parent, "rejected")
    else:
        result.write_bytes(result.read_bytes())
        os.utime(result, ns=(300, 300))
    recovered = scan.recover()
    assert recovered["findingCount"] == (0 if change == "new-checkpoint" else 1)
    assert not recovered["resultsRecoveryNeeded"]
    manifest = scan.manifest()
    sources = manifest["preservedSources"]
    times = saved._frozen_source_times(scan.scan_dir, scan.scan_id, sources)
    for relative, digest in retained["sources"].items():
        assert sources[relative] == digest
        assert times[relative] == retained["sourceTimes"][relative]
    assert len(sources) > len(retained["sources"])


@pytest.mark.parametrize(
    "retry,failure,root_head",
    [
        ("preserve", "publication", True),
        ("recover", "source-order", False),
        ("preserve", "checkpoint-heads", False),
        ("recover", "checkpoint-heads", True),
    ],
)
def test_failed_explicit_recovery_replays_its_frozen_selection(
    workbench_api, publication_scan, monkeypatch, retry, failure, root_head
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.scan_dir / "result.json" if root_head else scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    save_disposition(scan, result.parent, "rejected")
    scan.fail("Audit stopped.")
    original = outputs(scan)
    original_digest = scan.scan_row()["seal_manifest_digest"]
    save_disposition(scan, result.parent, "reported")
    saved = workbench_api["saved_results"]

    head = result.parent / "checkpoint-head.json"
    selected_head, selected_time = head.read_bytes(), head.stat().st_mtime_ns
    fail_recovery(scan, monkeypatch, failure)
    assert outputs(scan) == original
    assert scan.scan_row()["seal_manifest_digest"] == original_digest
    # The live head returns to the prior published disposition; pending recovery
    # still needs to publish the selection made before the failed write.
    save_disposition(scan, result.parent, "rejected")
    assert scan.needs_recovery() is True
    replay = scan.preserve if retry == "preserve" else scan.recover
    if failure == "checkpoint-heads":
        with pytest.raises(
            saved.ContractError,
            match="changed after the scan stopped|Frozen stopped-scan checkpoint set is incomplete",
        ):
            replay()
        head.write_bytes(selected_head)
        os.utime(head, ns=(selected_time, selected_time))
    recovered = replay()
    assert recovered["findingCount"] == 1
    assert recovered["failureMessage"] == "Audit stopped."
    retained = json.loads(scan.scan_row()["retained_checkpoint_heads_json"])
    assert "recoveryBaseDigest" not in retained


@pytest.mark.parametrize("failure", ["publication", "source-order", "checkpoint-heads"])
def test_failed_recovery_keeps_model_when_worker_registers_an_unselected_checkpoint(
    publication_scan, monkeypatch, failure
):
    scan = publication_scan()
    result = scan.add_worker(status="canceled")
    original = save_disposition(scan, result.parent, "reported")
    result.write_text(json.dumps(original))
    scan.fail("Audit stopped.")
    head = result.parent / "checkpoint-head.json"
    unselected = write_checkpoint(
        result.parent / "checkpoints",
        {**original, "threatModel": {"summary": "Unselected worker model."}},
        mtime_ns=400,
    )
    accepted = write_checkpoint(
        result.parent / "checkpoints",
        {**original, "threatModel": {"summary": "Latest accepted model."}},
        mtime_ns=200,
    )
    select_checkpoint(result.parent, accepted, mtime_ns=200)
    observe_head(scan, head)
    selected = write_checkpoint(result.parent / "checkpoints", original)
    select_checkpoint(result.parent, selected, mtime_ns=300)
    fail_recovery(scan, monkeypatch, failure)
    retained = scan.scan_row()["retained_source_digests_json"]
    assert (
        json.loads(retained)["threatModelSource"] == accepted.relative_to(scan.scan_dir).as_posix()
    )

    register_result(scan, result, unselected)
    scan.recover()
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["threatModel"]["summary"] == "Latest accepted model."
    published_sources = json.loads(scan.scan_row()["retained_source_digests_json"])
    assert published_sources["threatModelSource"] == json.loads(retained)["threatModelSource"]


@pytest.mark.parametrize(
    "bad_head,prior_disposition",
    [("missing-checkpoint", "rejected"), ("malformed", "reported"), ("missing-head", "rejected")],
)
def test_unreadable_worker_head_does_not_hide_other_recoverable_evidence(
    publication_scan, bad_head, prior_disposition
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    bad = scan.add_worker(status="canceled")
    bad.write_text(json.dumps(save_disposition(scan, bad.parent, "reported")))
    save_disposition(scan, bad.parent, prior_disposition)
    head = bad.parent / "checkpoint-head.json"
    original_head = (head.read_bytes(), head.stat().st_mtime_ns)
    good = add_independent_worker(scan)
    save_disposition(scan, good.parent, "rejected")
    scan.fail("Audit stopped.")
    assert (head.read_bytes(), head.stat().st_mtime_ns) == original_head
    directory = bad.parent.relative_to(scan.scan_dir).as_posix()
    prior_head = captured_head(scan.scan_dir, directory)
    if bad_head == "missing-head":
        head.unlink()
    else:
        head.write_text(
            "{" if bad_head == "malformed" else json.dumps({"checkpoint": "a" * 64 + ".json"})
        )
    assert scan.needs_recovery() is False
    save_disposition(scan, good.parent, "reported")
    assert scan.needs_recovery() is True
    recovered = scan.recover()
    assert recovered["findingCount"] == (2 if prior_disposition == "reported" else 1)
    assert recovered["resultsRecoveryNeeded"] is False
    manifest = scan.manifest()
    assert manifest["preservedCheckpointHeads"][directory] == prior_head


@pytest.mark.parametrize("root_head", [False, True], ids=["worker", "root"])
def test_legacy_recovery_can_reselect_an_already_frozen_head(
    publication_scan, monkeypatch, root_head
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.scan_dir / "result.json" if root_head else scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    head = result.parent / "checkpoint-head.json"
    original_head, original_time = head.read_bytes(), head.stat().st_mtime_ns
    scan.fail("Audit stopped.")
    save_disposition(scan, result.parent, "rejected")
    with monkeypatch.context() as patch:
        omit_saved_heads(scan, patch)
        rejected = scan.recover()
    assert rejected["findingCount"] == 0
    clear_recorded_heads(scan)
    head.write_bytes(original_head)
    os.utime(head, ns=(original_time, original_time))
    assert scan.needs_recovery() is True
    recovered = scan.recover()
    assert recovered["findingCount"] == 1
    assert recovered["resultsRecoveryNeeded"] is False


def test_recovery_keeps_newer_result_with_legacy_frozen_live_head(
    workbench_api, workbench_db, publication_scan
):
    scan = publication_scan()
    result = scan.add_worker(status="canceled")
    reported = save_disposition(scan, result.parent, "reported")
    save_disposition(scan, result.parent, "rejected")
    head = result.parent / "checkpoint-head.json"
    checkpoint = result.parent / "checkpoints" / json.loads(head.read_text())["checkpoint"]
    os.utime(checkpoint, ns=(100, 100))
    os.utime(head, ns=(200, 200))
    write_result_draft(result, reported, mtime_ns=300)
    saved = workbench_api["saved_results"]
    sources = {
        path.relative_to(scan.scan_dir).as_posix(): saved._read_saved_result(
            scan.scan_dir, path.relative_to(scan.scan_dir).as_posix(), scan.scan_id
        )[1]
        for path in (checkpoint, head, result)
    }
    with workbench_db:
        workbench_db.execute(
            "UPDATE scans SET status = 'failed', completed_at = ?, "
            "retained_source_digests_json = ?, retained_checkpoint_heads_json = NULL "
            "WHERE id = ?",
            (scan.timestamp, json.dumps(sources), scan.scan_id),
        )
    recovered = scan.recover()
    assert recovered["findingCount"] == 1
    assert recovered["resultsRecoveryNeeded"] is False


@pytest.mark.parametrize("directory_name", ["recoveryBaseDigest", "heads"])
def test_worker_directory_does_not_collide_with_recovery_metadata(
    workbench_db, publication_scan, directory_name
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    original = scan.add_worker(status="canceled")
    directory = scan.scan_dir / directory_name
    result = directory / "result.json"
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET artifact_dir = ?, result_manifest_path = ? "
            "WHERE scan_id = ? AND artifact_dir = ?",
            (str(directory), str(result), scan.scan_id, str(original.parent)),
        )
    result.write_text(json.dumps(save_disposition(scan, directory, "reported")))
    stopped = scan.fail("Audit stopped.")
    assert stopped["findingCount"] == 1
    preserved = scan.preserve()
    assert preserved["findingCount"] == 1
    save_disposition(scan, directory, "rejected")
    recovered = scan.recover()
    assert recovered["findingCount"] == 0
    assert recovered["resultsRecoveryNeeded"] is False


@pytest.mark.parametrize(
    "legacy_heads,reverse_order,bad_head",
    [
        ("ambiguous", True, "missing-checkpoint"),
        ("ambiguous", False, "malformed"),
        ("headless", False, "malformed"),
    ],
)
def test_unreadable_heads_preserve_legacy_accepted_results(
    workbench_api,
    workbench_db,
    publication_scan,
    monkeypatch,
    reverse_order,
    bad_head,
    legacy_heads,
):
    scan = publication_scan()
    result = scan.add_worker(status="canceled")
    saved = workbench_api["saved_results"]
    sources = {}
    for disposition in ("reported", "rejected"):
        draft = save_disposition(scan, result.parent, disposition)
        if disposition == "reported":
            write_result_draft(result, draft, mtime_ns=300)
        head = result.parent / "checkpoint-head.json"
        os.utime(head, ns=(300, 300))
        sources.update({path: digest for path, (digest, _) in observe_head(scan, head).items()})
    if legacy_heads == "headless":
        for relative in list(sources):
            if "/checkpoint-heads/" in relative:
                (scan.scan_dir / relative).unlink()
                del sources[relative]
    head.unlink()
    # Content-addressed filenames can place either disposition first.
    sort_checkpoint_entries(monkeypatch, reverse=reverse_order)
    relative = result.relative_to(scan.scan_dir).as_posix()
    sources[relative] = saved._read_saved_result(scan.scan_dir, relative, scan.scan_id)[1]
    with workbench_db:
        workbench_db.execute(
            "UPDATE scans SET status = 'failed', completed_at = ?, "
            "retained_source_digests_json = ?, retained_checkpoint_heads_json = NULL "
            "WHERE id = ?",
            (scan.timestamp, json.dumps(sources), scan.scan_id),
        )
    replayed = scan.preserve()
    assert replayed["findingCount"] == 1
    assert replayed["resultsRecoveryNeeded"] is False

    clear_recorded_heads(scan)
    head.write_text(
        "{" if bad_head == "malformed" else json.dumps({"checkpoint": "a" * 64 + ".json"})
    )
    assert scan.needs_recovery() is False
    good = add_independent_worker(scan)
    save_disposition(scan, good.parent, "reported")
    recovered = scan.recover()
    assert recovered["findingCount"] == 2
    assert recovered["resultsRecoveryNeeded"] is False


@pytest.mark.parametrize("snapshot_failure", [None, "source-order", "checkpoint-heads"])
def test_invalid_explicit_recovery_does_not_freeze_unpublishable_selection(
    publication_scan, snapshot_failure, monkeypatch
):
    scan = publication_scan()
    result = scan.add_worker(status="canceled")
    original = save_disposition(scan, result.parent, "reported")
    result.write_text(json.dumps(original))
    scan.fail("Audit stopped.")
    prior = scan.scan_row()
    candidate = {
        **original,
        "threatModel": {"summary": "Valid first model."},
    }
    checkpoint = write_checkpoint(result.parent / "checkpoints", candidate)
    select_checkpoint(result.parent, checkpoint)
    saved = scan.api["saved_results"]
    prepare = saved._prepare_scan_finalization

    def mismatched_binding(directory, **kwargs):
        kwargs["expected_coverage_mode"] = "scoped_path"
        return prepare(directory, **kwargs)

    with monkeypatch.context() as patch:
        if snapshot_failure:
            reject_snapshot_write(scan, patch, snapshot_failure)
        patch.setattr(saved, "_prepare_scan_finalization", mismatched_binding)
        with pytest.raises(saved.ContractError, match="completion binding coverage mode"):
            scan.recover()
    row = scan.scan_row()
    for key in ("retained_source_digests_json", "retained_checkpoint_heads_json"):
        assert row[key] == prior[key]
    corrected = write_checkpoint(
        result.parent / "checkpoints",
        {**original, "threatModel": {"summary": "Corrected selected model."}},
    )
    select_checkpoint(result.parent, corrected)
    recovered = scan.recover()
    assert recovered["resultsRecoveryNeeded"] is False
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["threatModel"]["summary"] == "Corrected selected model."


@pytest.mark.parametrize(
    "selected_model,result_model", [(False, True), (False, False), (True, False)]
)
def test_model_less_selected_head_keeps_latest_accepted_model(
    publication_scan, selected_model, result_model
):
    scan = publication_scan()
    result = scan.add_worker(status="canceled")
    original = save_disposition(scan, result.parent, "reported")
    modeled = {}
    for summary in ("First synthetic accepted model.", "Second synthetic accepted model."):
        draft = {**original, "threatModel": {"summary": summary}}
        checkpoint = write_checkpoint(result.parent / "checkpoints", draft)
        modeled[checkpoint] = summary
    older, newer = sorted(modeled)
    head = result.parent / "checkpoint-head.json"
    for checkpoint, observed in ((older, 100), (newer, 200)):
        os.utime(checkpoint, ns=(observed, observed))
        select_checkpoint(result.parent, checkpoint, mtime_ns=observed)
        observe_head(scan, head)
    selected = {
        **original,
        **({"threatModel": {"summary": "Selected replacement model."}} if selected_model else {}),
    }
    checkpoint = write_checkpoint(result.parent / "checkpoints", selected, mtime_ns=300)
    select_checkpoint(result.parent, checkpoint, mtime_ns=300)
    result.write_text(
        json.dumps(
            {
                **original,
                **({"threatModel": {"summary": "Older result model."}} if result_model else {}),
            }
        )
    )
    os.utime(result, ns=(150, 150) if result_model else (400, 400))
    originals = {path: path.read_bytes() for path in [result, older, newer, checkpoint, head]}
    scan.fail("Audit stopped.")
    expected = "Selected replacement model." if selected_model else modeled[newer]
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["threatModel"]["summary"] == expected
    scan.recover()
    assert scan.manifest()["threatModel"]["summary"] == expected
    assert all(path.read_bytes() == contents for path, contents in originals.items())


@pytest.mark.parametrize(
    "checkpoint_result", [False, True], ids=["ordinary-result", "registered-checkpoint"]
)
def test_registered_checkpoint_result_keeps_newer_accepted_outcome(
    workbench_api, publication_scan, checkpoint_result
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker()
    reported = {
        **save_disposition(scan, result.parent, "reported"),
        "threatModel": {"summary": "Newer accepted model."},
    }
    head = result.parent / "checkpoint-head.json"
    accepted = write_checkpoint(result.parent / "checkpoints", reported)
    select_checkpoint(result.parent, accepted)
    os.utime(accepted, ns=(300, 300))
    os.utime(head, ns=(300, 300))
    workbench_api["saved_results"]._capture_saved_source(
        scan.scan_dir, head.relative_to(scan.scan_dir).as_posix(), scan.scan_id
    )
    if checkpoint_result:
        register_result(scan, result, accepted)
    else:
        write_result_draft(result, reported, mtime_ns=300)
    rejected = {
        **save_disposition(scan, result.parent, "rejected"),
        "threatModel": {"summary": "Older selected model."},
    }
    older = write_checkpoint(result.parent / "checkpoints", rejected, mtime_ns=200)
    select_checkpoint(result.parent, older, mtime_ns=200)
    stopped = scan.fail("Audit stopped.")
    assert stopped["findingCount"] == 1
    assert stopped["resultsRecoveryNeeded"] is False

    assert scan.manifest()["threatModel"]["summary"] == "Newer accepted model."
    replayed = scan.preserve()
    assert replayed["findingCount"] == 1
    assert scan.manifest()["threatModel"]["summary"] == "Newer accepted model."


@pytest.mark.parametrize("registered", [False, True])
def test_restored_observation_keeps_independent_registered_result(
    workbench_db, publication_scan, monkeypatch, registered
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="succeeded")
    reported = {
        **save_disposition(scan, result.parent, "reported"),
        "threatModel": {"summary": "Registered reporting model."},
    }
    surface = review_surface("registered-surface", "Synthetic reviewed surface", "no_issue_found")
    reported["coverage"]["surfaces"].append(surface)
    accepted = write_checkpoint(result.parent / "checkpoints", reported, mtime_ns=50)
    stale = {
        **save_disposition(scan, result.parent, "rejected"),
        "threatModel": {"summary": "Stale result model."},
    }
    stale["coverage"]["surfaces"].append({**surface, "disposition": "needs_follow_up"})
    stale["coverage"]["openQuestions"] = [{"question": "Obsolete synthetic question."}]
    stale["coverage"]["explicitExclusions"] = [
        {"pattern": "old-scope/**", "reason": "Obsolete synthetic exclusion."}
    ]
    write_result_draft(result, stale, mtime_ns=200)
    head = result.parent / "checkpoint-head.json"

    select_checkpoint(result.parent, accepted, mtime_ns=100)
    observe_head(scan, head)
    select_checkpoint(result.parent, accepted, mtime_ns=300)
    if registered:
        register_result(scan, result, accepted)
    stopped = scan.fail()
    assert stopped["findingCount"] == 1
    sources = scan.manifest()["preservedSources"]
    prior_coverage = read_review_state(workbench_db, scan.scan_dir)
    assert not prior_coverage.get("openQuestions")
    assert not prior_coverage["explicitExclusions"]
    original = {path: (scan.scan_dir / path).read_bytes() for path in sources}
    select_checkpoint(result.parent, accepted, mtime_ns=100)
    assert scan.needs_recovery()
    interrupt_retry(monkeypatch, scan, scan.recover)
    recovered = scan.preserve()
    assert recovered["findingCount"] == int(registered)
    assert not recovered["resultsRecoveryNeeded"]
    manifest = scan.manifest()
    assert manifest["preservedSources"] == sources
    assert manifest["threatModel"]["summary"] == (
        "Registered reporting model." if registered else "Stale result model."
    )
    coverage = read_review_state(workbench_db, scan.scan_dir)
    if registered:
        for field in ("surfaces", "openQuestions", "explicitExclusions"):
            assert coverage.get(field) == prior_coverage.get(field)
    else:
        assert coverage["openQuestions"] == [
            {**row, "provenance": {"workerId": result.parent.name, "attempt": 1}}
            for row in stale["coverage"]["openQuestions"]
        ]
        assert any(row["pattern"] == "old-scope/**" for row in coverage["explicitExclusions"])
    assert all((scan.scan_dir / path).read_bytes() == content for path, content in original.items())


def competing_root_models(scan, monkeypatch, model_choice):
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    manifest_path = scan.scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["threatModel"] = {"summary": "Old canonical model."}
    manifest_path.write_text(json.dumps(manifest))
    date_parent(scan, 150)
    draft = saved_draft(scan.scan_id, complete=True)
    draft["coverage"] = {**scan.coverage, **draft["coverage"]}
    if model_choice == "selected-head":
        draft["threatModel"] = {"summary": "Selected root model."}
    selected = write_checkpoint(scan.scan_dir / "checkpoints", draft, mtime_ns=50)

    select_checkpoint(scan.scan_dir, selected, mtime_ns=200)
    observe_head(scan, scan.scan_dir / "checkpoint-head.json")
    unaccepted = write_checkpoint(
        scan.scan_dir / "checkpoints",
        {**draft, "threatModel": {"summary": "Unaccepted model."}},
        mtime_ns=50,
    )
    sort_checkpoint_entries(monkeypatch, key=lambda name: name != unaccepted.name)
    if model_choice != "canonical-fallback":
        modeled = write_checkpoint(
            scan.scan_dir / "checkpoints",
            {**draft, "threatModel": {"summary": "Latest accepted model."}},
            mtime_ns=50,
        )
        select_checkpoint(
            scan.scan_dir, modeled, mtime_ns=100 if model_choice == "older-accepted" else 300
        )
        observe_head(scan, scan.scan_dir / "checkpoint-head.json")
        select_checkpoint(scan.scan_dir, selected, mtime_ns=200)
    return {
        "canonical-fallback": "Old canonical model.",
        "latest-accepted": "Latest accepted model.",
        "selected-head": "Selected root model.",
        "older-accepted": "Old canonical model.",
    }[model_choice]


@pytest.mark.parametrize(
    "mode,model_choice,legacy",
    [
        ("standard", "latest-accepted", True),
        ("deep", "latest-accepted", False),
        ("deep", "selected-head", True),
        ("standard", "selected-head", False),
        ("deep", "canonical-fallback", True),
        ("standard", "canonical-fallback", False),
        ("standard", "older-accepted", True),
        ("deep", "older-accepted", False),
    ],
)
def test_stopped_scan_publishes_the_selected_root_model(
    publication_scan, monkeypatch, mode, model_choice, legacy
):
    scan = publication_scan(mode=mode)
    expected = competing_root_models(scan, monkeypatch, model_choice)
    with monkeypatch.context() as patch:
        reject_snapshot_write(scan, patch, "publication")
        scan.fail()
    retained = json.loads(scan.scan_row()["retained_source_digests_json"])
    assert scan.scan_row()["seal_manifest_digest"] is None
    if legacy:
        with scan.connection:
            scan.connection.execute(
                "UPDATE scans SET retained_source_digests_json=? WHERE id=?",
                (json.dumps(retained["sources"]), scan.scan_id),
            )
        scan.recover()
    preserved = scan.preserve()
    assert scan.manifest()["threatModel"]["summary"] == expected
    assert not preserved["resultsRecoveryNeeded"]


@pytest.mark.parametrize(
    "prepare_only,model_choice",
    [
        (False, "canonical-fallback"),
        (True, "latest-accepted"),
        (False, "selected-head"),
        (False, "older-accepted"),
    ],
)
def test_successful_completion_keeps_accepted_root_model_fallback(
    publication_scan, monkeypatch, prepare_only, model_choice
):
    scan = publication_scan(mode="standard")
    expected = competing_root_models(scan, monkeypatch, model_choice)
    original = {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for directory in ("checkpoints", "checkpoint-heads")
        for path in (scan.scan_dir / directory).glob("*.json")
    }
    completed = scan.complete(prepare_only=prepare_only)
    published = scan.manifest()
    assert published["threatModel"]["summary"] == expected
    assert published["artifacts"]
    assert completed["threatModelAvailable"]
    assert completed["progress"]["status"] == ("running" if prepare_only else "complete")
    assert all(
        (path.read_bytes(), path.stat().st_mtime_ns) == value for path, value in original.items()
    )


@pytest.mark.parametrize(
    "duplicate_order,new_model,legacy_model_source",
    [("first", False, False), ("last", False, True), ("first", True, True), ("last", True, False)],
)
def test_recovery_keeps_known_model_source_with_equal_model_duplicates(
    workbench_api,
    workbench_db,
    publication_scan,
    monkeypatch,
    duplicate_order,
    new_model,
    legacy_model_source,
):
    scan = publication_scan(mode="standard")
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    manifest_path = scan.scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"].update(complete=True, threatModel={"summary": "Canonical model."})
    manifest_path.write_text(json.dumps(manifest))
    date_parent(scan, 150)
    saved = workbench_api["saved_results"]
    _, canonical = saved._read_saved_parent_result(scan.scan_dir, scan.scan_id)
    older = write_checkpoint(
        scan.scan_dir / "checkpoints",
        {**canonical, "threatModel": {"summary": "Older model."}},
        mtime_ns=50,
    )
    duplicate = copy.deepcopy(canonical)
    duplicate["reviewState"]["openQuestions"] = [{"question": "Earlier synthetic review."}]
    duplicate_path = write_checkpoint(scan.scan_dir / "checkpoints", duplicate, mtime_ns=50)
    sort_checkpoint_entries(
        monkeypatch,
        key=lambda name: name == duplicate_path.name,
        reverse=duplicate_order == "first",
    )

    select_checkpoint(scan.scan_dir, older, mtime_ns=100)
    observe_head(scan, scan.scan_dir / "checkpoint-head.json")
    empty = {key: value for key, value in canonical.items() if key != "threatModel"}
    selected = write_checkpoint(scan.scan_dir / "checkpoints", empty, mtime_ns=50)
    select_checkpoint(scan.scan_dir, selected, mtime_ns=200)
    scan.fail()
    retained = json.loads(scan.scan_row()["retained_source_digests_json"])
    assert json.loads((scan.scan_dir / retained["threatModelSource"]).read_text()) == canonical
    assert (
        json.loads(manifest_path.read_text())["scan"]["threatModel"]["summary"]
        == "Canonical model."
    )
    if legacy_model_source:
        with workbench_db:
            workbench_db.execute(
                "UPDATE scans SET retained_source_digests_json = ? WHERE id = ?",
                (json.dumps(retained["sources"]), scan.scan_id),
            )
    if new_model:
        newer = write_checkpoint(
            scan.scan_dir / "checkpoints",
            {**canonical, "threatModel": {"summary": "New model."}},
            mtime_ns=50,
        )
        select_checkpoint(scan.scan_dir, newer, mtime_ns=250)
        observe_head(scan, scan.scan_dir / "checkpoint-head.json")
    select_checkpoint(scan.scan_dir, selected, mtime_ns=300)
    interrupt_retry(monkeypatch, scan, scan.recover)
    expected = "New model." if new_model else "Canonical model."
    scan.preserve()
    assert json.loads(manifest_path.read_text())["scan"]["threatModel"]["summary"] == expected


@pytest.mark.parametrize("flow", ["interrupted-stop", "complete"])
def test_skipped_canonical_checkpoint_keeps_valid_model_and_findings(
    workbench_api, publication_scan, monkeypatch, flow
):
    scan = publication_scan(mode="standard")
    manifest_path = scan.scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"].update(complete=True, threatModel={"summary": "Canonical model."})
    manifest_path.write_text(json.dumps(manifest))
    date_parent(scan, 150)
    saved = workbench_api["saved_results"]
    _, canonical = saved._read_saved_parent_result(scan.scan_dir, scan.scan_id)
    checkpoint_dir = scan.scan_dir / "checkpoints"
    canonical_path = write_frozen_source(checkpoint_dir, canonical)
    canonical_path.write_text("{")
    selected = write_checkpoint(
        scan.scan_dir / "checkpoints",
        {key: value for key, value in canonical.items() if key != "threatModel"},
        mtime_ns=50,
    )
    head = select_checkpoint(scan.scan_dir, selected, mtime_ns=200)
    if flow == "complete":
        published = scan.complete()
    else:
        with monkeypatch.context() as patch:
            patch.setattr(saved, "_write_prepared_scan_finalization", interrupt_publication)
            scan.fail()
        published = scan.preserve()
        os.utime(head, ns=(300, 300))
        published = scan.recover()
    assert len(json.loads((scan.scan_dir / "findings.json").read_text())["findings"]) == 1
    assert published["findingCount"] == 1
    final = json.loads(manifest_path.read_text())["scan"]
    assert final["artifacts"]
    assert final["threatModel"]["summary"] == "Canonical model."
    assert canonical_path.read_text() == "{"
    assert canonical_path.relative_to(scan.scan_dir).as_posix() not in final["preservedSources"]
    if flow == "interrupted-stop":
        warnings = json.loads(scan.scan_row()["completion_warnings_json"])
        assert any("Preserved unreadable checkpoint" in warning for warning in warnings)


@pytest.mark.parametrize(
    "mode,layout,modelless_time,newer_sorts_first",
    [
        ("standard", "root", 50, True),
        ("deep", "root", 400, False),
        ("deep", "worker", 200, False),
        ("deep", "worker", 50, True),
    ],
)
def test_selected_model_identity_survives_restore_then_modelless_head(
    publication_scan,
    monkeypatch,
    mode,
    layout,
    newer_sorts_first,
    modelless_time,
):
    scan = publication_scan(mode=mode)
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    date_parent(scan, 0)
    directory = scan.scan_dir if layout == "root" else scan.add_worker(status="canceled").parent
    draft = saved_draft(scan.scan_id, complete=True)
    draft["coverage"] = {**scan.coverage, **draft["coverage"]}
    checkpoints = {
        name: write_checkpoint(
            directory / "checkpoints", {**draft, "threatModel": {"summary": name}}
        )
        for name in ("A", "B")
    }
    checkpoints["empty"] = write_checkpoint(directory / "checkpoints", draft)
    for checkpoint in checkpoints.values():
        os.utime(checkpoint, ns=(50, 50))
    older, newer = sorted(("A", "B"), key=checkpoints.get, reverse=newer_sorts_first)
    head = select_checkpoint(directory, checkpoints["empty"], mtime_ns=modelless_time)
    if modelless_time == 50:
        observe_head(scan, head)
    select_checkpoint(directory, checkpoints[older], mtime_ns=100)
    scan.fail()
    assert scan.manifest()["threatModel"]["summary"] == older
    select_checkpoint(directory, checkpoints[newer], mtime_ns=300)
    scan.recover()
    assert scan.manifest()["threatModel"]["summary"] == newer
    sources = scan.manifest()["preservedSources"]
    before = {scan.scan_dir / path: (scan.scan_dir / path).read_bytes() for path in sources}
    for name, observed, expected in ((older, 100, older), ("empty", modelless_time, newer)):
        select_checkpoint(directory, checkpoints[name], mtime_ns=observed)
        interrupt_retry(monkeypatch, scan, scan.recover)
        assert not scan.preserve()["resultsRecoveryNeeded"]
        assert scan.manifest()["threatModel"]["summary"] == expected
        assert head.stat().st_mtime_ns == observed
    assert all(path.read_bytes() == value for path, value in before.items())
    retained = json.loads(scan.scan_row()["retained_source_digests_json"])
    assert retained["threatModelSource"] == checkpoints[newer].relative_to(scan.scan_dir).as_posix()


@pytest.mark.parametrize(
    "mode,layout,terminal,registered",
    [
        ("standard", "root", False, None),
        ("standard", "root", True, None),
        ("deep", "root", True, None),
        ("deep", "worker", True, None),
        ("deep", "worker", False, None),
        ("deep", "worker", True, "A"),
        ("deep", "worker", True, "B"),
    ],
)
def test_selected_terminal_coverage_has_root_worker_parity(
    workbench_db, publication_scan, monkeypatch, mode, layout, terminal, registered
):
    scan = publication_scan(mode=mode)
    directory, _ = empty_parent(scan, layout)
    checkpoints = {}
    for name in ("A", "B"):
        draft = saved_draft(scan.scan_id, complete=terminal if name == "A" else True)
        draft["coverage"] = {**scan.coverage, **draft["coverage"]}
        draft["coverage"].update(
            surfaces=[review_surface(f"surface-{name}", name, "no_issue_found")],
            explicitExclusions=[{"pattern": f"{name}/**", "reason": f"{name} exclusion"}],
            openQuestions=[{"question": f"{name} question"}],
        )
        draft["threatModel"] = {"summary": f"{name} model"}
        checkpoints[name] = write_checkpoint(directory / "checkpoints", draft, mtime_ns=50)
    head = directory / "checkpoint-head.json"
    for name, observed in (("A", 100), ("B", 200), ("A", 300)):
        select_checkpoint(directory, checkpoints[name], mtime_ns=observed)
        observe_head(scan, head)
    if registered:
        register_result(scan, directory / "result.json", checkpoints[registered])
    scan.fail()
    assert scan.manifest()["threatModel"]["summary"] == "A model"
    if terminal:
        assert [
            row["label"] for row in read_review_state(workbench_db, scan.scan_dir)["surfaces"]
        ] == ["A"]
    select_checkpoint(directory, checkpoints["A"], mtime_ns=100)
    interrupt_retry(monkeypatch, scan, scan.recover)
    replayed = scan.preserve()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    selected = "B" if registered == "B" else "A"
    expected = {selected} if terminal else {"A", "B"}
    assert {row["label"] for row in coverage["surfaces"]} == expected
    assert {row["pattern"] for row in coverage["explicitExclusions"]} == {
        f"{name}/**" for name in expected
    }
    assert {row["question"] for row in coverage["openQuestions"]} == {
        f"{name} question" for name in expected
    }
    assert scan.manifest()["threatModel"]["summary"] == f"{selected} model"
    assert not replayed["resultsRecoveryNeeded"]


@pytest.mark.parametrize(
    "archived_terminal,current_terminal,registered",
    [
        (True, False, False),
        (True, False, True),
        (False, True, False),
        (False, False, True),
        (True, True, True),
    ],
)
def test_terminal_coverage_replacement_does_not_cross_into_a_partial_attempt(
    workbench_db,
    publication_scan,
    monkeypatch,
    archived_terminal,
    current_terminal,
    registered,
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    directory = result.parent
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET attempt = 2 WHERE scan_id = ?", (scan.scan_id,)
        )
    archive = directory / "attempts" / "attempt-1"
    old = scan.checkpoint(archive, complete=archived_terminal, mtime_ns=50)
    select_checkpoint(archive, old, mtime_ns=100)
    accepted = saved_draft(scan.scan_id, complete=True)
    accepted["coverage"].update(
        surfaces=[review_surface("accepted-surface", "Accepted", "no_issue_found")],
        explicitExclusions=[{"pattern": "accepted/**", "reason": "Accepted exclusion"}],
        openQuestions=[{"question": "Accepted question"}],
    )
    accepted_path = write_checkpoint(directory / "checkpoints", accepted, mtime_ns=200)
    select_checkpoint(directory, accepted_path, mtime_ns=200)
    if registered:
        register_result(scan, result, accepted_path)
    scan.fail()
    current = scan.checkpoint(directory, complete=current_terminal, mtime_ns=300)
    select_checkpoint(directory, current, mtime_ns=300)

    interrupt_retry(monkeypatch, scan, scan.recover)
    replayed = scan.preserve()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    expected = [] if current_terminal else ["Accepted"]
    assert [row["label"] for row in coverage["surfaces"]] == expected
    assert [row["pattern"] for row in coverage["explicitExclusions"]] == (
        [] if current_terminal else ["accepted/**"]
    )
    assert [row["question"] for row in coverage["openQuestions"]] == (
        [] if current_terminal else ["Accepted question"]
    )
    if not current_terminal:
        assert "completeness" not in coverage
    assert not replayed["resultsRecoveryNeeded"]


@pytest.mark.parametrize("valid_rejection", [False, True], ids=["malformed", "valid"])
def test_tied_rejection_requires_valid_surface_before_removing_finding(
    publication_scan, valid_rejection
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    os.utime(result, ns=(300, 300))
    rejected = save_disposition(scan, result.parent, "rejected")
    if not valid_rejection:
        rejected["coverage"]["surfaces"][0].pop("label")
        checkpoint = write_checkpoint(result.parent / "checkpoints", rejected)
        select_checkpoint(result.parent, checkpoint)
    os.utime(result.parent / "checkpoint-head.json", ns=(300, 300))
    original = result.read_bytes()
    stopped = scan.fail("Audit stopped.")
    assert stopped["findingCount"] == (0 if valid_rejection else 1)
    assert result.read_bytes() == original


@pytest.mark.parametrize(
    "receipt_state,head_time",
    [
        ("missing", 300),
        ("missing", 400),
        ("present", 300),
        ("present-relative", 400),
        ("shared", 300),
        ("shared-collision", 400),
    ],
)
def test_rejection_receipt_is_verified_before_suppressing_accepted_finding(
    workbench_db, publication_scan, receipt_state, head_time
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled", canonical=True)
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    os.utime(result, ns=(300, 300))
    rejected = save_disposition(scan, result.parent, "rejected")
    rejected["coverage"]["surfaces"][0]["receiptRefs"] = [
        "./artifacts/review.txt" if receipt_state == "present-relative" else "artifacts/review.txt"
    ]
    if receipt_state.startswith("shared"):
        prior_ref = (
            "artifacts/Review.txt"
            if receipt_state == "shared-collision"
            else "artifacts/review.txt"
        )
        parent_surface = review_surface(
            "earlier-review", "Earlier review", "no_issue_found", receipts=[prior_ref]
        )
        (scan.scan_dir / "coverage.json").write_text(
            json.dumps({**scan.coverage, "surfaces": [parent_surface]})
        )
        (scan.scan_dir / prior_ref).write_text("Synthetic parent review.")
    if receipt_state.startswith(("present", "shared")):
        receipt_dir = scan.scan_dir if receipt_state.startswith("shared") else result.parent
        receipt = receipt_dir / "artifacts" / "review.txt"
        receipt.parent.mkdir(exist_ok=True)
        receipt.write_text("Synthetic rejected candidate review.")
    checkpoint = write_checkpoint(result.parent / "checkpoints", rejected)
    select_checkpoint(result.parent, checkpoint)
    os.utime(result.parent / "checkpoint-head.json", ns=(head_time, head_time))
    originals = {
        path: path.read_bytes() for path in (result, result.parent / "checkpoint-head.json")
    }
    stopped = scan.fail("Audit stopped.")
    unverified = receipt_state in {"missing", "shared-collision"}
    assert stopped["findingCount"] == int(unverified)
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert ("needs_follow_up" if unverified else "rejected") in {
        surface["disposition"] for surface in coverage["surfaces"]
    }
    replayed = scan.preserve()
    assert replayed["findingCount"] == stopped["findingCount"]
    assert all(path.read_bytes() == value for path, value in originals.items())


def test_checkpoint_registered_as_result_keeps_its_own_finding(publication_scan):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker()
    draft = save_disposition(scan, result.parent, "reported")
    draft["coverage"]["surfaces"][0]["disposition"] = "rejected"
    checkpoint = write_checkpoint(result.parent / "checkpoints", draft)
    select_checkpoint(result.parent, checkpoint)
    register_result(scan, result, checkpoint)
    original = checkpoint.read_bytes()
    stopped = scan.fail("Audit stopped.")
    assert stopped["findingCount"] == 1
    assert checkpoint.read_bytes() == original


def test_cancellation_snapshot_failure_keeps_the_original_source_boundary(
    workbench_api, publication_scan
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="running")
    draft = save_disposition(scan, result.parent, "reported")
    result.write_text(json.dumps(draft))
    head = result.parent / "checkpoint-head.json"
    original_head = head.read_bytes()
    original_head_time = head.stat().st_mtime_ns
    with blocked_snapshots(result):
        scan.cancel()
    late = copy.deepcopy(draft)
    late["findings"][0]["identity"]["anchor"] = "written-after-cancellation"
    late["findings"][0]["extensions"]["candidateId"] = "post-cancellation-candidate"
    late["coverage"]["surfaces"][0]["candidateId"] = "post-cancellation-candidate"
    checkpoint = write_checkpoint(result.parent / "checkpoints", late)
    select_checkpoint(result.parent, checkpoint)
    saved = workbench_api["saved_results"]
    with pytest.raises(
        saved.ContractError, match="Frozen stopped-scan checkpoint set is incomplete"
    ):
        scan.preserve()
    head.write_bytes(original_head)
    os.utime(head, ns=(original_head_time, original_head_time))
    retained = scan.preserve()
    assert retained["findingCount"] == 1
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert all(item["identity"]["anchor"] != "written-after-cancellation" for item in findings)
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert (
        checkpoint.relative_to(scan.scan_dir).as_posix() not in manifest["scan"]["preservedSources"]
    )


@contextmanager
def blocked_snapshots(result):
    if os.name == "nt":
        pytest.skip("POSIX directory write permission fixture")
    snapshots = result.parent / "checkpoint-heads"
    snapshots.mkdir(mode=0o500)
    try:
        if os.access(snapshots, os.W_OK):
            pytest.skip("Current user can write through POSIX directory permissions")
        yield
    finally:
        snapshots.chmod(0o700)


def test_snapshot_write_failure_keeps_stopped_publication_pending(publication_scan):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text('{"findings":[]}')
    result = scan.add_worker(status="canceled")
    write_result_draft(result, save_disposition(scan, result.parent, "reported"), mtime_ns=100)
    save_disposition(scan, result.parent, "rejected")
    head = result.parent / "checkpoint-head.json"
    os.utime(head, ns=(200, 200))
    before = outputs(scan)
    directory = result.parent.relative_to(scan.scan_dir).as_posix()
    relative = f"{directory}/checkpoint-head.json"
    with blocked_snapshots(result):
        stopped = scan.fail()
    row = scan.scan_row()
    assert stopped["resultsRecoveryNeeded"]
    assert row["seal_manifest_digest"] is None
    assert json.loads(row["retained_checkpoint_heads_json"])[directory] == relative
    times = json.loads(row["retained_source_digests_json"])["sourceTimes"]
    assert times[relative] == 200
    assert times[f"{directory}/result.json"] == 100
    assert any(
        "result publication needs follow-up" in warning
        for warning in json.loads(row["completion_warnings_json"])
    )
    assert outputs(scan) == before
    assert scan.preserve()["findingCount"] == 0
    assert scan.scan_row()["seal_manifest_digest"]


@pytest.mark.parametrize("snapshot_failure", [False, True])
def test_cancellation_captures_each_remaining_workers_current_head(
    workbench_api,
    workbench_db,
    publication_scan,
    monkeypatch,
    snapshot_failure,
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    first = scan.add_worker(status="running")
    first.write_text(json.dumps(save_disposition(scan, first.parent, "reported")))
    second = scan.add_worker(status="running")
    scan.findings[0]["identity"]["anchor"] = "second-original"
    second.write_text(json.dumps(save_disposition(scan, second.parent, "reported")))
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET created_at = ? WHERE artifact_dir = ?",
            ("2026-01-01T00:00:00Z", str(first.parent)),
        )
        workbench_db.execute(
            "UPDATE deep_scan_workers SET created_at = ? WHERE artifact_dir = ?",
            ("2026-01-02T00:00:00Z", str(second.parent)),
        )
    saved = workbench_api["saved_results"]
    write = saved.write_scan_local_bytes
    first_directory = first.parent.relative_to(scan.scan_dir).as_posix()
    raced = False

    def publish_second_during_first_snapshot(root, relative, contents):
        nonlocal raced
        if relative.startswith(first_directory + "/checkpoint-heads/") and not raced:
            raced = True
            scan.findings[0]["identity"]["anchor"] = "second-selected-before-cancel"
            save_disposition(scan, second.parent, "reported")
            if snapshot_failure:
                raise OSError("Synthetic first worker snapshot failure")
        return write(root, relative, contents)

    with monkeypatch.context() as patch:
        patch.setattr(
            "workbench.saved_sources.write_scan_local_bytes", publish_second_during_first_snapshot
        )
        scan.cancel()
    assert raced
    scan.findings[0]["identity"]["anchor"] = "second-selected-after-cancel"
    save_disposition(scan, second.parent, "reported")
    retained = scan.preserve()
    assert retained["findingCount"] >= 2
    anchors = {
        finding["identity"]["anchor"]
        for finding in json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    }
    assert "second-selected-before-cancel" in anchors
    assert "second-selected-after-cancel" not in anchors


@pytest.mark.parametrize("head_state", ["malformed", "missing-checkpoint", "missing-head", "valid"])
def test_first_stop_keeps_registered_result_when_head_is_unreadable(publication_scan, head_state):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker()
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    head = result.parent / "checkpoint-head.json"
    if head_state == "missing-head":
        head.unlink()
    elif head_state != "valid":
        head.write_text(
            "{" if head_state == "malformed" else json.dumps({"checkpoint": "a" * 64 + ".json"})
        )
    original = result.read_bytes()
    stopped = scan.fail()
    assert stopped["findingCount"] == 1
    assert not stopped["resultsRecoveryNeeded"]
    replayed = scan.preserve()
    assert replayed["findingCount"] == 1
    assert result.read_bytes() == original


@pytest.mark.parametrize("missing", ["checkpoint", "ordering", "malformed-ordering"])
def test_corrupt_legacy_source_does_not_hide_new_worker_evidence(
    workbench_api, publication_scan, monkeypatch, missing
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    saved = workbench_api["saved_results"]
    with monkeypatch.context() as patch:
        omit_saved_heads(scan, patch)
        scan.fail()
    clear_recorded_heads(scan)
    assert not scan.needs_recovery()
    ordering_path = next((scan.scan_dir / "source-order").glob("*.json"))
    if missing == "checkpoint":
        head = json.loads((result.parent / "checkpoint-head.json").read_text())
        (result.parent / "checkpoints" / head["checkpoint"]).unlink()
    elif missing == "ordering":
        ordering_path.unlink()
    else:
        ordering_path.write_text("{")
    original = outputs(scan)
    scan.findings[0]["identity"]["anchor"] = "independent-new-worker"
    other = scan.add_worker(status="canceled")
    save_disposition(scan, other.parent, "reported")
    assert scan.needs_recovery()
    assert outputs(scan) == original
    with pytest.raises(saved.ContractError):
        scan.recover()
    assert outputs(scan) == original


@pytest.mark.parametrize("canceled", [False, True], ids=["failed", "canceled"])
def test_legacy_retained_heads_survive_loss_after_terminal_output(
    workbench_api, workbench_db, publication_scan, tmp_path, canceled
):
    scan = publication_scan()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    result = scan.add_worker(status="canceled")
    result.write_text(json.dumps(save_disposition(scan, result.parent, "reported")))
    scan.fail()
    with workbench_db:
        workbench_db.execute(
            "UPDATE scans SET retained_checkpoint_heads_json = NULL, seal_manifest_digest = NULL, "
            "canceled_at = ? WHERE id = ?",
            (scan.timestamp if canceled else None, scan.scan_id),
        )
    for name in ("scan-manifest.json", "findings.json", "report.md"):
        (scan.scan_dir / name).unlink()
    database = tmp_path / "legacy-stop.sqlite3"
    with sqlite3.connect(database) as connection:
        workbench_db.backup(connection)
    child_program = """
import json, os, runpy, sqlite3, sys
from argparse import Namespace
from types import SimpleNamespace
api = runpy.run_path(sys.argv[1], run_name="legacy_stopped_publication_loss")
api["deep_scan"].configure(SimpleNamespace(**{**api, "preserve_stopped_results": api["preserve_stopped_results_after_transition"]}))
saved = api["saved_results"]
write = saved._write_prepared_scan_finalization
def lose_process(*args, **kwargs):
    write(*args, **kwargs)
    os._exit(73)
saved._write_prepared_scan_finalization = lose_process
connection = sqlite3.connect(sys.argv[2])
connection.row_factory = sqlite3.Row
connection.execute("PRAGMA foreign_keys = ON")
saved.preserve_scan_results(api["_WORKBENCH_DB_CONTEXT"], connection, Namespace(scan_id=sys.argv[3], claim_token=None, thread_id=None, coordinator_generation=None))
raise AssertionError("terminal write was not reached")
"""
    child = subprocess.run(
        [
            sys.executable,
            "-c",
            child_program,
            workbench_api["__file__"],
            str(database),
            scan.scan_id,
        ],
        capture_output=True,
        text=True,
    )
    assert child.returncode == 73, child.stderr
    assert len(json.loads((scan.scan_dir / "findings.json").read_text())["findings"]) == 1
    with sqlite3.connect(database) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        replayed = scan.preserve(connection)
        assert replayed["findingCount"] == 1
        assert not replayed["resultsRecoveryNeeded"]
        assert (
            connection.execute(
                "SELECT retained_checkpoint_heads_json FROM scans WHERE id = ?", (scan.scan_id,)
            ).fetchone()[0]
            is not None
        )
