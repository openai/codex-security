"""Reconcile saved parent and worker results across stops, reopened findings, and publication retries."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from workbench_test_support import (
    BUDGET_COST,
    archive_finding,
    call_workbench,
    cancel_scan,
    empty_target_paths,
    empty_target_scan,
    fail_deep_scan,
    fail_scan,
    finish_deep_scan,
    get_deep_scan,
    get_scan,
    interrupt_publication,
    merge_interrupted,
    pending_review,
    preserve_scan_results,
    read_review_state,
    replay_saved_results,
    repository_recipe,
    retained_source_json,
    review_drafts,
    review_surface,
    run_workbench,
    saved_binding,
    saved_coverage,
    saved_discovery_worker,
    saved_draft,
    scan_command,
    seal_legacy_reducer,
    seed_legacy_reducer,
    select_checkpoint,
    upsert_deep_worker,
    workbench_transaction,
    worker_paths,
    workspace_command,
    write_checkpoint,
    write_completed_contract,
    write_deep_contract,
    write_draft_checkpoint,
    write_frozen_source,
    write_result_draft,
    write_selected_checkpoint,
)

scripts_dir = Path(__file__).resolve().parents[1] / "scripts"
if str(scripts_dir) not in sys.path:
    sys.path.insert(0, str(scripts_dir))
import workbench_saved_results


@pytest.fixture
def accepted_scan(tmp_path):
    state, home, target, output, scan_id = deep_scan_fixture(tmp_path, run=call_workbench)
    worker, result = accepted_standard_worker(state, home, output, scan_id, run=call_workbench)
    return state, home, target, output, scan_id, worker, result


@pytest.mark.cross_platform
@pytest.mark.parametrize("termination", ["failed", "interrupted", "canceled"])
def test_stopped_deep_scan_ignores_late_worker_checkpoints_without_reducer(
    accepted_scan,
    termination: str,
) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, worker_id, result_path = accepted_scan
    finding = archive_finding("app.py")
    checkpoint = {
        "scanId": scan_id,
        "complete": False,
        "threatModel": {
            "summary": "Queue producers cross a service boundary.",
            "scope": {"includePaths": ["app.py"]},
            "origin": "generated",
        },
        "findings": [finding],
        "coverage": saved_coverage(
            deferred=[
                {
                    "candidateId": "pending-query",
                    "reason": "Query validation remains pending.",
                    "paths": ["app.py"],
                }
            ]
        ),
    }
    checkpoint_dir = result_path.parent / "checkpoints"
    write_checkpoint(checkpoint_dir, checkpoint)
    revised = copy.deepcopy(checkpoint)
    revised["threatModel"]["summary"] = "Queue consumers cross a service boundary."
    head = write_checkpoint(checkpoint_dir, revised)
    latest_model = revised["threatModel"]
    select_checkpoint(result_path.parent, head)
    # The latest incomplete attempt need not be parseable for a saved checkpoint to survive.
    result_path.write_text("{incomplete")
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_workers SET status = 'running' WHERE id = ?", (worker_id,)
        )
    environment = {"CODEX_HOME": str(codex_home)}
    if termination == "canceled":
        cancel_scan(state_dir, scan_id, "standard-worker-thread", environment=environment)
    else:
        fail_deep_scan(state_dir, codex_home, scan_id, deep_status=termination)

    stopped = get_scan(state_dir, scan_id[:12])["scan"]
    assert stopped["progress"]["status"] == ("canceled" if termination == "canceled" else "failed")
    assert "threatModel" not in stopped
    assert manifest(scan_dir)["threatModel"] == {
        **latest_model,
        "origin": "recovered",
    }
    assert stopped["threatModelProvenance"]["provisional"] is True
    model_document = (scan_dir / "threatmodel.md").read_text()
    assert latest_model["summary"] in model_document
    assert "Model scope: app.py" in model_document
    assert "Model origin: recovered" in model_document
    assert stopped["findingCount"] == 1
    coverage = read_review_state(state_dir, scan_dir)

    assert any(item.get("candidateId") == "pending-query" for item in coverage["deferred"])
    assert (
        next(item for item in coverage["deferred"] if item.get("candidateId") == "pending-query")[
            "sourceWorkerId"
        ]
        == worker_id
    )
    assert stopped["progress"]["candidates"]["unresolved"] == 1
    history = run_workbench(state_dir, "list-scans")["scans"]
    assert "unresolved" not in history[0]["progress"]["candidates"]
    assert result_path.read_text() == "{incomplete"
    assert manifest(scan_dir)["status"] == termination
    first_seal = (scan_dir / "scan-manifest.json").read_bytes()
    first_findings = (scan_dir / "findings.json").read_bytes()
    directory = result_path.parent
    if termination == "canceled":
        directory /= "attempts/attempt-01"
    late = saved_draft(scan_id, findings=[finding, new_finding("Late")])
    write_checkpoint(directory / "checkpoints", late)
    recovery_needed = get_scan(state_dir, scan_id)["scan"]
    assert recovery_needed["resultsRecoveryNeeded"] is (termination != "canceled")
    if termination == "canceled":
        rejected = scan_command(state_dir, "recover-scan-results", scan_id, check=False)
        assert rejected["returncode"] != 0
        assert "Canceled scans cannot recover" in str(rejected["stderr"])
    wrong_owner = preserve_scan_results(state_dir, scan_id, "not-the-owner", check=False)
    assert wrong_owner["returncode"] != 0
    assert (scan_dir / "scan-manifest.json").read_bytes() == first_seal
    refreshed = preserve_scan_results(
        state_dir, scan_id, "standard-worker-thread", environment=environment
    )["scan"]
    assert refreshed["findingCount"] == 1
    assert len({finding["occurrenceId"] for finding in refreshed["findings"]}) == 1
    assert refreshed["findings"][0]["title"] == finding["title"]
    seal = (scan_dir / "scan-manifest.json").read_bytes()
    assert seal == first_seal
    assert get_scan(state_dir, scan_id)["scan"]["findingCount"] == 1
    assert (scan_dir / "scan-manifest.json").read_bytes() == seal
    assert (scan_dir / "findings.json").read_bytes() == first_findings


@pytest.mark.parametrize(
    ("head_available", "legacy_retry", "result_state"),
    [
        (True, False, "incomplete"),
        (True, True, "complete"),
        (True, True, "unreadable"),
        (False, True, "unreadable"),
        (False, False, "complete"),
        (False, True, "incomplete"),
    ],
)
def test_stopped_model_selection_survives_publication_retry(
    interrupt_stop, accepted_scan, head_available: bool, legacy_retry: bool, result_state: str
) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, result_path = accepted_scan
    checkpoint = json.loads(result_path.read_text())
    checkpoint["complete"] = result_state == "complete"
    checkpoint["findings"] = [archive_finding("app.py")]
    checkpoint_dir = result_path.parent / "checkpoints"
    for summary in ("Queue producers cross a boundary.", "Queue consumers cross a boundary."):
        checkpoint["threatModel"] = {"summary": summary}
        write_checkpoint(checkpoint_dir, checkpoint)
    selected = (max if head_available else min)(checkpoint_dir.glob("*.json"))
    head_path = result_path.parent / "checkpoint-head.json"
    if head_available:
        select_checkpoint(result_path.parent, selected)
    if result_state != "unreadable":
        stale = {**checkpoint, "threatModel": {"summary": "The earlier worker model."}}
        result_path.write_text(json.dumps(stale))
        if not head_available:
            selected = result_path
    else:
        result_path.write_text("{incomplete")
    if head_available and result_state == "complete":
        os.utime(result_path, ns=(1_000_000_000, 1_000_000_000))
        os.utime(head_path, ns=(2_000_000_000, 2_000_000_000))
    expected_model = {**json.loads(selected.read_text())["threatModel"], "origin": "recovered"}

    interrupt_stop(state_dir, codex_home, scan_id, "fail-deep-scan", "--message", "Worker stopped.")
    frozen = stored_sources(state_dir, scan_id)
    assert frozen["threatModelSource"] == selected.relative_to(scan_dir).as_posix()
    if legacy_retry:
        restore_plain_source_map(state_dir, scan_id, frozen["sources"])
        with pytest.raises(
            (OSError, workbench_saved_results.ContractError),
            match="Synthetic publication interruption",
        ):
            interrupt_stop(
                state_dir,
                codex_home,
                scan_id,
                "preserve-scan-results",
                "--thread-id",
                "standard-worker-thread",
            )
        with workbench_transaction(state_dir) as connection:
            assert json.loads(retained_source_json(connection, scan_id)) == frozen

    checkpoint["threatModel"] = {"summary": "The later worker model."}
    late = write_checkpoint(checkpoint_dir, checkpoint)
    select_checkpoint(result_path.parent, late)
    environment = {"CODEX_HOME": str(codex_home)}
    retried = preserve_scan_results(
        state_dir, scan_id, "standard-worker-thread", environment=environment
    )["scan"]
    manifest_path = scan_dir / "scan-manifest.json"
    published = json.loads(manifest_path.read_text())["scan"]
    assert published["threatModel"] == expected_model
    assert expected_model["summary"] in (scan_dir / "threatmodel.md").read_text()
    assert published["preservedSources"] == frozen["sources"]
    assert late.relative_to(scan_dir).as_posix() not in published["preservedSources"]
    assert retried["findingCount"] == 1

    # Older plain-map rows still refresh the existing sealed result unchanged.
    first_seal = manifest_path.read_bytes()
    restore_plain_source_map(state_dir, scan_id, frozen["sources"])
    preserve_scan_results(state_dir, scan_id, "standard-worker-thread", environment=environment)
    assert manifest_path.read_bytes() == first_seal
    recovered = scan_command(state_dir, "recover-scan-results", scan_id, environment=environment)[
        "scan"
    ]
    published = json.loads(manifest_path.read_text())["scan"]
    assert published["threatModel"] == {**checkpoint["threatModel"], "origin": "recovered"}
    assert late.relative_to(scan_dir).as_posix() in published["preservedSources"]
    assert recovered["findingCount"] == 1


def test_scan_reads_require_explicit_late_result_recovery(accepted_scan) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, result_path = accepted_scan
    finding = archive_finding("app.py")
    checkpoint = saved_draft(scan_id, findings=[finding])
    write_checkpoint(result_path.parent / "checkpoints", checkpoint)
    fail_deep_scan(state_dir, codex_home, scan_id, deep_status="failed")
    stopped = get_scan(state_dir, scan_id)["scan"]
    assert stopped["resultsRecoveryNeeded"] is False
    late = copy.deepcopy(checkpoint)
    late["findings"][0]["locations"][0]["startLine"] = 91
    late["findings"][0]["locations"][0]["endLine"] = 92
    late_path = write_checkpoint(
        result_path.parent / "attempts" / "attempt-01" / "checkpoints", late
    )
    manifest_path = scan_dir / "scan-manifest.json"
    published_after_checkpoint = late_path.stat().st_mtime_ns + 1_000_000
    os.utime(manifest_path, ns=(published_after_checkpoint, published_after_checkpoint))
    with workbench_transaction(state_dir) as connection:
        workspace_id = connection.execute(
            "SELECT workspace_id FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()[0]

    reopened = workspace_command(
        state_dir, "get-workspace", workspace_id, environment={"CODEX_HOME": str(codex_home)}
    )
    assert reopened["results"]["findingCount"] == 1
    stale = get_scan(state_dir, scan_id)["scan"]
    assert stale["findingCount"] == 1
    assert stale["resultsRecoveryNeeded"] is True
    assert scan_command(state_dir, "list-findings", scan_id)["findingsPage"]["total"] == 1

    (summary,) = run_workbench(state_dir, "list-scans")["scans"]
    assert summary["findingCount"] == 1
    (finding,) = run_workbench(state_dir, "list-global-findings")["findings"]
    assert finding["scanId"] == scan_id
    (repo,) = run_workbench(state_dir, "list-repositories")["repositories"]
    assert repo["openFindingsCount"] == 1
    recovered = scan_command(
        state_dir, "recover-scan-results", scan_id, environment={"CODEX_HOME": str(codex_home)}
    )

    assert recovered["scan"]["findingCount"] == 2
    assert recovered["scan"]["resultsRecoveryNeeded"] is False
    assert len(json.loads((scan_dir / "findings.json").read_text())["findings"]) == 2


def test_explicit_recovery_preserves_unfrozen_parent_with_late_checkpoint(
    interrupt_stop,
    accepted_scan,
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id, _, result_path = accepted_scan
    contract = write_parent_contract(scan_dir, scan_id, target)
    parent_finding = contract["findings"]["findings"][0]

    interrupt_stop(
        state_dir,
        codex_home,
        scan_id,
        "fail-deep-scan",
        "--message",
        "Worker stopped.",
        before_freeze=True,
    )
    with workbench_transaction(state_dir) as connection:
        assert retained_source_json(connection, scan_id) is None

    late_finding = new_finding("Late")
    late = json.loads(result_path.read_text())
    late["complete"] = False
    late["findings"] = [late_finding]
    write_checkpoint(result_path.parent / "checkpoints", late)

    assert recovered_titles(state_dir, codex_home, scan_id) == {parent_finding["title"], "Late"}


def install_sealed_parent(tmp_path, state_dir, scan_dir, scan_id, target, *, empty_map=False):
    contract = sealed_deep_contract(tmp_path, scan_id, target)
    for name in ("findings.json", "coverage.json", "scan-manifest.json"):
        (scan_dir / name).write_bytes((contract / name).read_bytes())
    path = scan_dir / "scan-manifest.json"
    if empty_map:
        document = json.loads(path.read_bytes())
        document["scan"]["preservedSources"] = {}
        path.write_text(json.dumps(document))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE scans SET seal_manifest_digest=? WHERE id=?", ("sha256:" + digest, scan_id)
        )
    return json.loads((scan_dir / "findings.json").read_bytes())["findings"][0]


def test_explicit_recovery_preserves_sealed_parent_with_empty_source_map(
    accepted_scan,
    tmp_path: Path,
    monkeypatch,
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id, _, result_path = accepted_scan
    result_path.unlink()
    parent_finding = install_sealed_parent(tmp_path, state_dir, scan_dir, scan_id, target)
    fail_deep_scan(state_dir, codex_home, scan_id)
    assert manifest(scan_dir)["preservedSources"] == {}

    late_finding = new_finding("Late")
    late = saved_draft(scan_id, findings=[late_finding])
    write_checkpoint(result_path.parent / "checkpoints", late)

    before = sealed_files(scan_dir)
    from workbench import retained_coverage

    write = retained_coverage.write_scan_local_bytes

    def fail_parent_checkpoint(root, path, payload, **kwargs):
        if path.startswith("checkpoints/"):
            raise OSError("injected parent checkpoint failure")
        return write(root, path, payload, **kwargs)

    with monkeypatch.context() as patch:
        for module in (workbench_saved_results, retained_coverage):
            patch.setattr(module, "write_scan_local_bytes", fail_parent_checkpoint)
        with pytest.raises(
            (OSError, workbench_saved_results.ContractError, SystemExit),
            match="injected parent checkpoint failure",
        ):
            call_workbench(
                state_dir,
                "recover-scan-results",
                "--scan-id",
                scan_id,
                environment={"CODEX_HOME": str(codex_home)},
            )
    assert sealed_files(scan_dir) == before
    assert recovered_titles(state_dir, codex_home, scan_id) == {parent_finding["title"], "Late"}

    archive = result_path.parent / "attempts" / "attempt-02"
    write_draft_checkpoint(archive, scan_id, findings=[new_finding("Later")])
    assert recovered_titles(state_dir, codex_home, scan_id) == {
        parent_finding["title"],
        "Late",
        "Later",
    }


@pytest.mark.parametrize(
    "published_sources",
    [None, {}],
    ids=["missing-source-map", "empty-source-map"],
)
def test_explicit_recovery_retries_frozen_parent_after_write_failure(
    accepted_scan,
    interrupt_stop,
    tmp_path: Path,
    published_sources: dict[str, str] | None,
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id, _, result_path = accepted_scan
    parent_finding = install_sealed_parent(
        tmp_path, state_dir, scan_dir, scan_id, target, empty_map=published_sources is not None
    )
    assert manifest(scan_dir).get("preservedSources") == published_sources
    parent_manifest = (scan_dir / "scan-manifest.json").read_bytes()
    late_finding = new_finding("Late")
    late = json.loads(result_path.read_text())
    late["complete"] = False
    late["findings"] = [late_finding]
    result_path.write_text(json.dumps(late))
    interrupt_stop(state_dir, codex_home, scan_id, "fail-deep-scan", "--message", "Worker stopped.")
    assert (scan_dir / "scan-manifest.json").read_bytes() == parent_manifest
    with workbench_transaction(state_dir) as connection:
        seal_digest, frozen_before = connection.execute(
            "SELECT seal_manifest_digest, retained_source_digests_json FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
    assert seal_digest is not None
    assert json.loads(frozen_before)
    assert get_scan(state_dir, scan_id)["scan"]["resultsRecoveryNeeded"] is True

    assert recovered_titles(state_dir, codex_home, scan_id) == {parent_finding["title"], "Late"}
    published_scan = manifest(scan_dir)
    published_sources = published_scan["preservedSources"]
    assert published_scan["threatModel"] == {**late["threatModel"], "origin": "recovered"}
    frozen_state = json.loads(frozen_before)
    frozen_sources = frozen_state["sources"]
    model_source = result_path.relative_to(scan_dir).as_posix()
    assert frozen_state["threatModelSource"] == model_source
    assert published_sources.items() >= frozen_sources.items()
    assert stored_sources(state_dir, scan_id) == {
        "sources": published_sources,
        "threatModelSource": model_source,
    }
    # A subsequent recovery must still have both the parent and the late finding.
    write_draft_checkpoint(result_path.parent, scan_id, findings=[new_finding("Later")])
    assert recovered_titles(state_dir, codex_home, scan_id) == {
        parent_finding["title"],
        "Late",
        "Later",
    }


def test_unsealed_manifest_without_saved_results_does_not_offer_recovery(
    tmp_path: Path,
) -> None:
    state_dir, _, _, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    (scan_dir / "scan-manifest.json").write_text(json.dumps({"scan": {"status": "failed"}}))
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE scans SET status = 'failed', failure_message = 'Worker stopped.' WHERE id = ?",
            (scan_id,),
        )

    failed = get_scan(state_dir, scan_id)["scan"]

    assert failed["resultsRecoveryNeeded"] is False


def test_unreadable_only_checkpoint_records_recovery_warning(accepted_scan) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, result_path = accepted_scan
    result_path.write_text("{not-json")

    fail_deep_scan(state_dir, codex_home, scan_id, deep_status="failed")
    failed = get_scan(state_dir, scan_id)["scan"]

    assert any("Preserved unreadable checkpoint" in warning for warning in failed["warnings"])


def test_malformed_current_finding_does_not_override_worker_rejection(accepted_scan) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, result_path = accepted_scan
    finding = archive_finding("app.py")
    finding["provenance"]["candidateId"] = "rejected-candidate"
    checkpoint = json.loads(result_path.read_text())
    checkpoint["complete"] = False
    checkpoint["findings"] = [copy.deepcopy(finding)]
    write_checkpoint(result_path.parent / "checkpoints", checkpoint)
    finding["summary"] = ""
    current = json.loads(result_path.read_text())
    current["findings"] = [finding]
    current["coverage"]["surfaces"] = [
        {
            "label": "Rejected candidate",
            "candidateId": "rejected-candidate",
            "disposition": "rejected",
            "notes": "The completed worker rejected this checkpointed candidate.",
        }
    ]
    result_path.write_text(json.dumps(current))

    fail_deep_scan(
        state_dir,
        codex_home,
        scan_id,
        message="Stopped after rejecting a malformed current finding.",
    )
    failed = get_scan(state_dir, scan_id)["scan"]

    assert failed["findingCount"] == 0
    coverage = read_review_state(state_dir, scan_dir)
    assert coverage["surfaces"][0]["disposition"] == "rejected"
    history = coverage["surfaces"][0]["previousFindings"]
    assert len(history) == 2
    assert checkpoint["findings"][0] in history
    assert current["findings"][0] in history


def test_stopped_recovery_accepts_trailing_slash_scope(accepted_scan) -> None:
    state_dir, codex_home, target, scan_dir, scan_id, _, result_path = accepted_scan
    checkpoint = saved_draft(scan_id, findings=[archive_finding("src/app.py")])
    checkpoint["coverage"].update(
        mode="scoped_path", inventoryStrategy="scoped_path", includePaths=["src/"], excludePaths=[]
    )
    write_checkpoint(result_path.parent / "checkpoints", checkpoint)
    result_path.write_text("{incomplete")
    with workbench_transaction(state_dir) as connection:
        connection.execute("UPDATE scans SET scope = 'src/' WHERE id = ?", (scan_id,))

    fail_deep_scan(state_dir, codex_home, scan_id)
    failed = get_scan(state_dir, scan_id)["scan"]

    assert failed["findingCount"] == 1
    assert failed["findings"][0]["locations"][0]["path"] == "src/app.py"


def test_canonical_finding_validation_survives_frozen_publication_retry(
    interrupt_stop, tmp_path: Path
) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())
    finding = findings["findings"][0]
    finding["severity"]["level"] = "informational"
    stronger = copy.deepcopy(finding)
    stronger["severity"]["level"] = "critical"
    malformed_identity = copy.deepcopy(finding)
    malformed_identity["identity"] = {"anchor": []}
    findings["findings"].extend([stronger, malformed_identity])
    findings_path.write_text(json.dumps(findings))
    original = findings_path.read_bytes()

    interrupt_stop(
        state_dir,
        tmp_path / "codex-home",
        scan_id,
        "fail-scan",
        "--message",
        "Finding repair was interrupted.",
    )
    assert findings_path.read_bytes() == original
    assert get_scan(state_dir, scan_id)["scan"]["resultsRecoveryNeeded"] is True
    frozen = {path: path.read_bytes() for path in (scan_dir / "checkpoints").glob("*.json")}
    assert frozen

    recovered = scan_command(state_dir, "recover-scan-results", scan_id)["scan"]

    assert recovered["resultsRecoveryNeeded"] is False
    assert recovered["findingCount"] == 1
    finding = json.loads(findings_path.read_text())["findings"][0]
    assert finding["severity"]["level"] == "critical"
    assert any(
        previous["severity"]["level"] == "informational"
        for previous in finding["provenance"]["previousFindings"]
    )
    assert any("duplicate logical finding" in warning for warning in recovered["warnings"])
    assert any("identity" in warning for warning in recovered["warnings"])
    assert all(path.read_bytes() == content for path, content in frozen.items())


@pytest.mark.cross_platform
def test_canceled_scan_retries_failed_publication_from_frozen_sources(
    interrupt_stop,
    accepted_scan,
) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, worker_id, result_path = accepted_scan
    finding = archive_finding("app.py")
    finding["severity"]["changeConditions"] = ["Raise if the service becomes internet-reachable."]
    checkpoint = saved_draft(scan_id, findings=[finding])
    write_checkpoint(result_path.parent / "checkpoints", checkpoint)
    result_path.write_text("{incomplete")
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_workers SET status = 'running' WHERE id = ?", (worker_id,)
        )

    interrupt_stop(
        state_dir, codex_home, scan_id, "cancel-scan", "--thread-id", "standard-worker-thread"
    )
    with workbench_transaction(state_dir) as connection:
        row = connection.execute(
            "SELECT retained_source_digests_json, completion_warnings_json FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
    assert row[0]
    assert "Synthetic publication interruption" in row[1]

    late = copy.deepcopy(checkpoint)
    late["findings"][0]["locations"][0]["startLine"] = 91
    late["findings"][0]["locations"][0]["endLine"] = 92
    archived = result_path.parent / "attempts" / "attempt-01" / "checkpoints"
    write_checkpoint(archived, late)

    preserved = preserve_scan_results(
        state_dir, scan_id, "standard-worker-thread", environment={"CODEX_HOME": str(codex_home)}
    )["scan"]
    assert preserved["findingCount"] == 1
    assert preserved["findings"][0]["locations"][0]["startLine"] != 91
    assert preserved["findings"][0]["severity"]["changeConditions"] == (
        "Raise if the service becomes internet-reachable."
    )
    assert manifest(scan_dir)["status"] == "canceled"
    with workbench_transaction(state_dir) as connection:
        warnings = json.loads(
            connection.execute(
                "SELECT completion_warnings_json FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()[0]
        )
    assert not any("result publication needs follow-up" in warning for warning in warnings)
    assert "Recovered finding 1: normalized severity change conditions." in warnings
    assert preserved["warnings"] == warnings
    assert manifest(scan_dir)["warnings"] == warnings
    sarif = json.loads((scan_dir / "exports/results.sarif").read_text())
    invocation = sarif["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert all(
        {"level": "warning", "message": {"text": warning}}
        in invocation["toolExecutionNotifications"]
        for warning in warnings
    )


@pytest.mark.parametrize("deep_status", ["failed", "interrupted"])
def test_existing_non_canceled_output_recovers_structured_publication_failure(
    accepted_scan,
    deep_status: str,
) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, _ = accepted_scan
    original = "Saved result publication failed: genuine worker failure"
    publication = "Saved result publication failed: stale publication timeout"
    environment = {"CODEX_HOME": str(codex_home)}
    fail_deep_scan(state_dir, codex_home, scan_id, message=original, deep_status=deep_status)

    if deep_status == "failed":
        scan_command(
            state_dir,
            "record-deep-scan-publication-failure",
            scan_id,
            "--message",
            publication,
            environment=environment,
        )
        after_race = get_deep_scan(
            state_dir, scan_id, "standard-worker-thread", environment=environment
        )["deepScan"]
        assert after_race["error"] == original

    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_runs SET publication_error_message = ? WHERE scan_id = ?",
            (publication, scan_id),
        )
    before_recovery = get_deep_scan(
        state_dir, scan_id, "standard-worker-thread", environment=environment
    )["deepScan"]
    assert publication in before_recovery["error"]
    assert original in before_recovery["error"]

    scan_command(state_dir, "recover-scan-results", scan_id, environment=environment)
    recovered = get_deep_scan(
        state_dir, scan_id, "standard-worker-thread", environment=environment
    )["deepScan"]
    assert recovered["error"] == original
    with workbench_transaction(state_dir) as connection:
        assert (
            connection.execute(
                "SELECT publication_error_message FROM deep_scan_runs WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()[0]
            is None
        )


def test_canceled_scan_reports_noop_coordinator_publication(interrupt_stop, accepted_scan) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, result_path = accepted_scan
    result_path.write_text("{incomplete")

    interrupt_stop(
        state_dir,
        codex_home,
        scan_id,
        "cancel-scan",
        "--thread-id",
        "standard-worker-thread",
        before_freeze=True,
    )
    with workbench_transaction(state_dir) as connection:
        assert retained_source_json(connection, scan_id) is None

    preserved = preserve_scan_results(
        state_dir,
        scan_id,
        "standard-worker-thread",
        environment={"CODEX_HOME": str(codex_home)},
        check=False,
    )
    assert preserved["returncode"] != 0
    assert "could not be published or verified" in preserved["stderr"]


@pytest.mark.parametrize("cancel", [True, False])
def test_stopped_scan_reseals_prepared_completion(
    interrupt_stop,
    cancel,
    accepted_scan,
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id, _, result_path = accepted_scan
    result = json.loads(result_path.read_text())
    result["findings"] = [archive_finding("app.py")]
    result_path.write_text(json.dumps(result))
    write_parent_contract(scan_dir, scan_id, target)
    manifest_path = scan_dir / "scan-manifest.json"
    if cancel:
        manifest = json.loads(manifest_path.read_text())
        relative_result_path = result_path.relative_to(scan_dir).as_posix()
        manifest["scan"]["preservedSources"] = {
            relative_result_path: hashlib.sha256(
                json.dumps(
                    result,
                    ensure_ascii=True,
                    allow_nan=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
            ).hexdigest()
        }
        manifest_path.write_text(json.dumps(manifest))
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_runs SET status = 'succeeded', phase = 'terminal', "
            "terminal_reason = 'saturated', manifest_path = ?, completed_at = updated_at "
            "WHERE scan_id = ?",
            (str(manifest_path), scan_id),
        )
    scan_command(state_dir, "prepare-scan-completion", scan_id)
    assert json.loads(manifest_path.read_text())["scan"]["status"] == "completed"

    if cancel:
        interrupt_stop(
            state_dir, codex_home, scan_id, "cancel-scan", "--thread-id", "standard-worker-thread"
        )
        assert json.loads(manifest_path.read_text())["scan"]["status"] == "completed"
        preserve_scan_results(
            state_dir,
            scan_id,
            "standard-worker-thread",
            environment={"CODEX_HOME": str(codex_home)},
        )
    else:
        fail_scan(
            state_dir,
            scan_id,
            "Completion was not accepted.",
            environment={"CODEX_HOME": str(codex_home)},
        )
    assert json.loads(manifest_path.read_bytes())["scan"]["status"] == (
        "canceled" if cancel else "failed"
    )
    assert_seal_matches_manifest(state_dir, scan_id, scan_dir)


@pytest.mark.cross_platform
def test_legacy_parent_is_captured_when_retrying_a_failed_terminal_publication(
    accepted_scan, monkeypatch
):
    state, home, _, scan_dir, scan_id, _, worker = accepted_scan
    finding = archive_finding("app.py")
    finding["provenance"]["candidateId"] = "original-worker"
    worker.write_text(json.dumps(saved_draft(scan_id, findings=[finding], complete=True)))
    fail_deep_scan(state, home, scan_id)
    shutil.rmtree(worker.parent)

    # The only remaining copy is a completed seal from before retained sources were recorded.
    example = scripts_dir.parent / "examples/legacy-completed-scan"
    legacy = json.loads((example / "scan-manifest.json").read_bytes())
    current = manifest(scan_dir)
    for key in ("id", "target", "scope", "startedAt", "completedAt"):
        legacy["scan"][key] = current[key]
    coverage = json.loads((example / "coverage.json").read_bytes())
    deferred = {"id": "pending", "candidateId": "pending", "reason": "Validation stopped."}
    coverage.update(
        scanId=scan_id,
        mode="deep_repository",
        completeness="partial",
        surfaces=[],
        deferred=[deferred],
    )
    (scan_dir / "coverage.json").write_text(json.dumps(coverage))
    for artifact in legacy["scan"]["artifacts"]:
        artifact["sha256"] = hashlib.sha256((scan_dir / artifact["path"]).read_bytes()).hexdigest()
    (scan_dir / "scan-manifest.json").write_text(json.dumps(legacy))
    with workbench_transaction(state) as connection:
        connection.execute(
            "UPDATE scans SET seal_manifest_digest=NULL, retained_source_digests_json=NULL WHERE id=?",
            (scan_id,),
        )

    def preserve():
        return call_workbench(
            state,
            "preserve-scan-results",
            "--scan-id",
            scan_id,
            "--thread-id",
            "standard-worker-thread",
            environment={"CODEX_HOME": str(home)},
        )["scan"]

    with monkeypatch.context() as patch:
        patch.setattr(
            workbench_saved_results, "_write_prepared_scan_finalization", interrupt_publication
        )
        with pytest.raises(OSError, match="Synthetic publication interruption"):
            preserve()
    assert stored_sources(state, scan_id) == {}
    assert manifest(scan_dir) == legacy["scan"]
    assert preserve()["findingCount"] == 1
    assert manifest(scan_dir)["status"] == "failed"
    assert_seal_matches_manifest(state, scan_id, scan_dir)

    retained = stored_sources(state, scan_id)
    sources = retained.get("sources", retained)
    (head,) = [path for path in sources if path.startswith("checkpoint-heads/")]

    def read_frozen(path):
        content = (scan_dir / path).read_bytes()
        assert sources[path] == Path(path).stem == hashlib.sha256(content).hexdigest()
        return json.loads(content)

    draft = read_frozen("checkpoints/" + read_frozen(head)["checkpoint"])
    assert draft["scanId"] == scan_id
    assert draft["findings"][0]["provenance"]["candidateId"] == "original-worker"
    assert draft["reviewState"]["deferred"][0]["candidateId"] == "pending"


def test_stopped_deep_scan_recovers_when_parent_manifest_has_no_scan(accepted_scan) -> None:
    state_dir, codex_home, target, scan_dir, scan_id, _, result_path = accepted_scan
    result = json.loads(result_path.read_text())
    result["findings"] = [archive_finding("app.py")]
    result_path.write_text(json.dumps(result))
    write_parent_contract(scan_dir, scan_id, target)
    (scan_dir / "scan-manifest.json").write_text(json.dumps({"documentType": "broken-parent"}))

    fail_deep_scan(state_dir, codex_home, scan_id, deep_status="failed")

    stopped = get_scan(state_dir, scan_id)["scan"]
    assert stopped["findingCount"] == 1
    assert any("has no scan object" in warning for warning in stopped["warnings"])
    assert manifest(scan_dir)["status"] == ("failed")


@pytest.fixture
def interrupt_stop(monkeypatch):
    def stop(state, home, scan_id, command, *args, before_freeze=False):
        with monkeypatch.context() as patch:
            target = "merge_saved_results" if before_freeze else "_write_prepared_scan_finalization"
            patch.setattr(workbench_saved_results, target, interrupt_publication)
            return call_workbench(
                state, command, "--scan-id", scan_id, *args, environment={"CODEX_HOME": str(home)}
            )

    return stop


def manifest(scan_dir):
    return json.loads((scan_dir / "scan-manifest.json").read_bytes())["scan"]


def sealed_files(scan_dir):
    return {
        name: (scan_dir / name).read_bytes() for name in ("scan-manifest.json", "findings.json")
    }


def stored_sources(state, scan_id):
    with workbench_transaction(state) as db:
        return json.loads(retained_source_json(db, scan_id))


def restore_plain_source_map(state, scan_id, sources):
    with workbench_transaction(state) as db:
        db.execute(
            "UPDATE scans SET retained_source_digests_json=? WHERE id=?",
            (json.dumps(sources), scan_id),
        )


def assert_seal_matches_manifest(state, scan_id, scan_dir):
    with workbench_transaction(state) as db:
        digest = db.execute(
            "SELECT seal_manifest_digest FROM scans WHERE id=?", (scan_id,)
        ).fetchone()[0]
    assert (
        digest
        == "sha256:" + hashlib.sha256((scan_dir / "scan-manifest.json").read_bytes()).hexdigest()
    )


def new_finding(title):
    return {
        **archive_finding("app.py", title.lower()),
        "title": title,
        "ruleId": title.lower() + ".checkpoint",
    }


def recovered_titles(state, home, scan_id):
    recovered = scan_command(
        state, "recover-scan-results", scan_id, environment={"CODEX_HOME": str(home)}
    )["scan"]
    assert recovered["resultsRecoveryNeeded"] is False
    titles = {row["title"] for row in recovered["findings"]}
    assert len(titles) == recovered["findingCount"]
    return titles


def sealed_deep_contract(tmp_path: Path, scan_id: str, target: Path) -> Path:
    contract_dir = tmp_path / "contract"
    contract_dir.mkdir()
    write_deep_contract(contract_dir, scan_id, target, relative_path="app.py")
    subprocess.run(
        [
            sys.executable,
            str(scripts_dir / "finalize_scan_contract.py"),
            "--scan-dir",
            str(contract_dir),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return contract_dir


def write_parent_contract(scan_dir: Path, scan_id: str, target: Path) -> dict:
    return write_completed_contract(
        scan_dir, scan_id, target, relative_path="app.py", write_report=False
    )


def deep_scan_fixture(
    tmp_path: Path,
    *,
    budget: bool = False,
    workers: int = 1,
    include_paths: list[str] | None = None,
    run=run_workbench,
) -> tuple[Path, Path, Path, Path, str]:
    codex_home = tmp_path / "codex-home"
    state_dir, target = empty_target_paths(tmp_path)
    (target / "app.py").write_text("value = request.args['value']\n")
    for relative in include_paths or []:
        included = target / relative
        if not included.exists():
            included.write_text("value = 1\n")
    config_path = codex_home / "codex-security" / "config.toml"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(f"[deep_scan]\nworkers = {workers}\nmax_discovery_runs = {workers}\n")
    environment = {"CODEX_HOME": str(codex_home)}

    if budget or include_paths is not None:
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir(mode=0o700)
        registered = run(
            state_dir,
            "register-cli-scan",
            "--scan-dir",
            str(scan_dir),
            "--repository",
            str(target),
            "--recipe-json",
            json.dumps(
                {
                    **repository_recipe(target, "deep", include_paths),
                    **({"maxCostUsd": 0.005} if budget else {}),
                }
            ),
        )
        scan_id = str(registered["scanId"])
        run(
            state_dir,
            "begin-deep-scan",
            "--thread-id",
            "standard-worker-thread",
            "--scan-id",
            scan_id,
            environment=environment,
        )
    else:
        begun = run(
            state_dir,
            "begin-deep-scan",
            "--thread-id",
            "standard-worker-thread",
            "--target-path",
            str(target),
            "--scope",
            ".",
            "--scan-root",
            str(tmp_path / "scans"),
            environment=environment,
        )["deepScan"]
        scan_id = str(begun["scanId"])
        scan_dir = Path(str(begun["scanDir"]))

    return state_dir, codex_home, target, scan_dir, scan_id


def accepted_standard_worker(
    state_dir: Path,
    codex_home: Path,
    scan_dir: Path,
    scan_id: str,
    *,
    name: str = "standard-worker",
    run=run_workbench,
) -> tuple[str, Path]:
    worker_id = str(uuid.uuid4())
    prompt_path, artifact_dir, result_path = worker_paths(scan_dir, name)
    base_args = (
        "upsert-deep-scan-worker",
        "--scan-id",
        scan_id,
        "--worker-id",
        worker_id,
        "--kind",
        "discovery",
        "--prompt-path",
        str(prompt_path),
        "--artifact-dir",
        str(artifact_dir),
        "--attempt",
        "1",
    )
    environment = {"CODEX_HOME": str(codex_home)}
    run(state_dir, *base_args, "--status", "running", environment=environment)
    result_path.write_text(
        json.dumps(
            {
                "scanId": scan_id,
                "findings": [],
                "coverage": saved_coverage(),
                "threatModel": {"summary": "The ordinary Standard worker threat model."},
            }
        )
    )
    run(
        state_dir,
        *base_args,
        "--status",
        "succeeded",
        "--result-manifest-path",
        str(result_path),
        environment=environment,
    )
    return worker_id, result_path


def running_standard_reducer(
    state_dir: Path,
    codex_home: Path,
    scan_dir: Path,
    scan_id: str,
    discovery_worker_id: str,
    *,
    name: str = "standard-reducer",
    attempt: str = "1",
    additional_worker_ids: tuple[str, ...] = (),
) -> tuple[str, Path]:
    reducer_id = str(uuid.uuid4())
    prompt_path, artifact_dir, result_path = worker_paths(scan_dir, name)
    environment = {"CODEX_HOME": str(codex_home)}
    seed_legacy_reducer(
        state_dir,
        scan_id,
        reducer_id,
        str(prompt_path),
        str(artifact_dir),
        discovery_worker_id,
        *additional_worker_ids,
    )
    upsert_deep_worker(
        state_dir,
        scan_id,
        reducer_id,
        "dedup",
        "running",
        str(prompt_path),
        str(artifact_dir),
        "--attempt",
        attempt,
        environment=environment,
    )
    return reducer_id, result_path


def committed_standard_reducer(
    state_dir: Path,
    codex_home: Path,
    scan_dir: Path,
    scan_id: str,
    discovery_worker_id: str,
    discovery_result: Path,
    *,
    additional_worker_ids: tuple[str, ...] = (),
) -> tuple[str, Path]:
    reducer_id, result_path = running_standard_reducer(
        state_dir,
        codex_home,
        scan_dir,
        scan_id,
        discovery_worker_id,
        additional_worker_ids=additional_worker_ids,
    )
    result_path.write_text(discovery_result.read_text())
    seal_legacy_reducer(state_dir, scan_id, reducer_id, str(result_path), 0)
    return reducer_id, result_path


def standard_parent_results_fixture(
    tmp_path: Path, *, budget: bool = False
) -> tuple[Path, Path, Path, Path, str]:
    state_dir, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path, budget=budget)
    worker_id, worker_result = accepted_standard_worker(state_dir, codex_home, scan_dir, scan_id)
    committed_standard_reducer(
        state_dir,
        codex_home,
        scan_dir,
        scan_id,
        worker_id,
        worker_result,
    )
    write_deep_contract(scan_dir, scan_id, target, relative_path="app.py")
    return state_dir, codex_home, target, scan_dir, scan_id


@pytest.mark.parametrize("with_coverage", [False, True])
def test_failure_preserves_last_committed_reducer_without_parent_draft(
    accepted_scan, with_coverage: bool
) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, worker_id, result_path = accepted_scan
    draft = json.loads(result_path.read_text())
    draft["findings"] = [archive_finding("app.py")]
    result_path.write_text(json.dumps(draft))
    _, reducer_path = committed_standard_reducer(
        state_dir, codex_home, scan_dir, scan_id, worker_id, result_path
    )
    reduced = json.loads(reducer_path.read_text())
    reduced["findings"][0]["summary"] = (
        "The reducer retained additional independently reviewed evidence."
    )
    if not with_coverage:
        reduced.pop("coverage")
    reducer_path.write_text(json.dumps(reduced))
    fail_deep_scan(state_dir, codex_home, scan_id, message="Later reducer failed.")
    failed = get_scan(state_dir, scan_id)["scan"]
    assert failed["progress"]["status"] == "failed"
    assert failed["findingCount"] == 1
    assert failed["findings"][0]["summary"] == reduced["findings"][0]["summary"]
    assert read_review_state(state_dir, scan_dir)["mode"] == "deep_repository"


@pytest.mark.parametrize("tied_head", [False, True])
def test_stopped_rejection_recovers_malformed_parent_surfaces(
    accepted_scan, tied_head: bool
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id, worker_id, result_path = accepted_scan
    contract = write_parent_contract(scan_dir, scan_id, target)
    finding = contract["findings"]["findings"][0]
    finding["extensions"] = {"candidateId": "rejected-candidate"}
    finding["provenance"]["candidateId"] = "rejected-candidate"
    finding["provenance"]["workerId"] = worker_id
    (scan_dir / "findings.json").write_text(json.dumps({"scanId": scan_id, "findings": [finding]}))
    malformed_coverage = contract["coverage"]
    malformed_coverage["surfaces"] = None
    (scan_dir / "coverage.json").write_text(json.dumps(malformed_coverage))
    if tied_head:
        write_selected_checkpoint(
            scan_dir,
            {
                "scanId": scan_id,
                "complete": True,
                "findings": [finding],
                "coverage": {**malformed_coverage, "surfaces": []},
            },
            head_mtime_ns=200,
        )
        os.utime(scan_dir / "coverage.json", ns=(200, 200))
    current = json.loads(result_path.read_text())
    checkpoint = copy.deepcopy(current)
    checkpoint["complete"] = False
    checkpoint["findings"] = [copy.deepcopy(finding)]
    write_checkpoint(result_path.parent / "checkpoints", checkpoint)
    current["coverage"]["surfaces"] = [
        {
            "label": "Rejected candidate",
            "candidateId": "rejected-candidate",
            "disposition": "rejected",
            "notes": "The completed worker rejected this checkpointed candidate.",
        }
    ]
    result_path.write_text(json.dumps(current))

    fail_deep_scan(
        state_dir, codex_home, scan_id, message="Stopped after rejecting a checkpointed candidate."
    )

    failed = get_scan(state_dir, scan_id)["scan"]
    assert failed["progress"]["status"] == "failed"
    assert failed["findingCount"] == 1
    coverage = read_review_state(state_dir, scan_dir)
    assert isinstance(coverage["surfaces"], list)


def test_stopped_findings_cannot_enter_remediation(accepted_scan) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, result_path = accepted_scan
    result = json.loads(result_path.read_text())
    result["findings"] = [archive_finding("app.py")]
    result_path.write_text(json.dumps(result))
    fail_deep_scan(state_dir, codex_home, scan_id, message="Stopped with a provisional finding.")
    failed = get_scan(state_dir, scan_id)["scan"]
    assert failed["remediationAvailable"] is False
    assert failed["remediationUnavailableReason"] == (
        "Remediation is available only for successfully completed scans."
    )
    occurrence_id = failed["findings"][0]["occurrenceId"]

    commands = (
        ("request-finding-remediation",),
        ("request-finding-remediation-action", "--expected-version", "1", "--action", "apply"),
        ("claim-finding-remediation-resend",),
        ("mark-finding-remediation-delivered",),
        ("release-finding-remediation-claim",),
        ("cancel-finding-remediation-request",),
        ("set-finding-remediation", "--expected-version", "1", "--state", "failed"),
    )
    with workbench_transaction(state_dir) as connection:
        for command in commands:
            blocked = run_workbench(
                state_dir,
                *command,
                "--occurrence-id",
                occurrence_id,
                "--request-id",
                str(uuid.uuid4()),
                "--action-token",
                str(uuid.uuid4()),
                check=False,
            )

            assert blocked["returncode"] != 0, command[0]
            assert "successfully completed scans" in blocked["stderr"], command[0]
            attempt = connection.execute(
                "SELECT 1 FROM finding_remediation_attempts WHERE occurrence_id = ?",
                (occurrence_id,),
            ).fetchone()
            assert attempt is None, command[0]


@pytest.mark.parametrize(
    ("head_time", "explicit_complete"),
    [(3_000_000_000, False), (2_000_000_000, True), (1_000_000_000, True)],
)
def test_complete_worker_model_uses_latest_terminal_source(
    accepted_scan, head_time: int, explicit_complete: bool
) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, result_path = accepted_scan
    result = json.loads(result_path.read_text())
    checkpoint = copy.deepcopy(result)
    if explicit_complete:
        checkpoint["complete"] = True
    checkpoint["threatModel"] = {"summary": "The revised completed worker model."}
    head = write_checkpoint(result_path.parent / "checkpoints", checkpoint)
    head_path = select_checkpoint(result_path.parent, head)
    # Timestamp ordering represents an interruption between head and result publication,
    # or a successfully replaced result whose older head remains available.
    os.utime(result_path, ns=(2_000_000_000, 2_000_000_000))
    newer_head = head_time >= 2_000_000_000
    os.utime(head_path, ns=(head_time, head_time))

    scan_command(
        state_dir,
        "fail-deep-scan",
        scan_id,
        "--message",
        "Stopped after the worker completed.",
        environment={"CODEX_HOME": str(codex_home)},
    )

    expected = checkpoint["threatModel"] if newer_head else result["threatModel"]
    published = manifest(scan_dir)
    assert published["threatModel"] == {**expected, "origin": "recovered"}
    assert expected["summary"] in (scan_dir / "threatmodel.md").read_text()
    if newer_head:
        frozen = stored_sources(state_dir, scan_id)
        assert frozen["threatModelSource"] == head.relative_to(scan_dir).as_posix()
        assert frozen["sources"] == published["preservedSources"]


def test_complete_worker_supersedes_obsolete_checkpoint_coverage(accepted_scan) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, _, result_path = accepted_scan
    completed_model = json.loads(result_path.read_text())["threatModel"]
    checkpoint = {
        "scanId": scan_id,
        "complete": False,
        "threatModel": {"summary": "An obsolete worker model."},
        "findings": [],
        "coverage": saved_coverage(
            surfaces=[review_surface("obsolete-surface", "Obsolete review")],
            deferred=[{"id": "obsolete-work", "reason": "This was later completed."}],
        ),
    }
    checkpoints = result_path.parent / "checkpoints"
    head = write_checkpoint(checkpoints, checkpoint)
    select_checkpoint(result_path.parent, head)

    # This accepted checkpoint predates the successful result; a newer head reopens work.
    for path in (head, result_path.parent / "checkpoint-head.json"):
        os.utime(path, ns=(100, 100))
    os.utime(result_path, ns=(200, 200))

    fail_deep_scan(state_dir, codex_home, scan_id, message="Stopped after the worker completed.")

    coverage = read_review_state(state_dir, scan_dir)
    assert not any(item.get("label") == "Obsolete review" for item in coverage["surfaces"])
    assert not any(
        item.get("reason") == "This was later completed." for item in coverage["deferred"]
    )
    model = manifest(scan_dir)["threatModel"]
    assert model == {**completed_model, "origin": "recovered"}


def test_complete_partial_parent_supersedes_obsolete_checkpoint_questions(
    tmp_path: Path,
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    write_deep_contract(scan_dir, scan_id, target, relative_path="app.py")
    coverage_path = scan_dir / "coverage.json"
    final_coverage = json.loads(coverage_path.read_text())

    final_coverage["openQuestions"] = []
    coverage_path.write_text(json.dumps(final_coverage))
    draft = saved_draft(scan_id)
    draft["coverage"]["openQuestions"] = ["This question was answered by the final parent draft."]
    checkpoint = write_checkpoint(scan_dir / "checkpoints", draft)

    os.utime(checkpoint, (1, 1))
    os.utime(coverage_path, (2, 2))

    fail_deep_scan(
        state_dir, codex_home, scan_id, message="Stopped after the final partial parent draft."
    )

    recovered = read_review_state(state_dir, scan_dir)
    assert recovered.get("openQuestions", []) == []


@pytest.mark.parametrize(
    ("archived", "saved_deferred"),
    [
        (False, Ellipsis),
        (True, Ellipsis),
        (False, None),
        (False, 1),
        (False, {"legacy": "annotation"}),
        (False, []),
    ],
)
def test_canceled_reducer_checkpoint_supersedes_discovery_result(
    accepted_scan, archived, saved_deferred
) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, worker_id, worker_result = accepted_scan
    baseline = archive_finding("app.py")
    baseline["extensions"] = {"candidateId": "candidate-reducer"}
    baseline["provenance"]["candidateId"] = "candidate-reducer"
    discovery = json.loads(worker_result.read_text())
    discovery["findings"] = [baseline]
    discovery["coverage"]["surfaces"] = [
        {
            "id": "reducer-surface",
            "label": "Reducer-reviewed route",
            "disposition": "reported",
            "notes": "Discovery evidence only.",
            "receiptRefs": [],
        }
    ]
    worker_result.write_text(json.dumps(discovery))

    reducer_id, reducer_result = running_standard_reducer(
        state_dir,
        codex_home,
        scan_dir,
        scan_id,
        worker_id,
        name="canceled-reducer",
        attempt="2" if archived else "1",
    )
    reduced = copy.deepcopy(discovery)
    reduced["findings"][0]["summary"] = "The reducer retained stronger merged evidence."
    reduced["coverage"]["surfaces"][0]["notes"] = "Reducer-validated merged evidence."
    if saved_deferred is not Ellipsis:
        reduced["unresolvedCandidates"] = [
            {
                "candidateId": "pending-reducer",
                "sourceWorkerId": worker_id,
                "candidate": {"title": "Review parser bounds"},
                "reason": "The parser route still needs validation.",
            }
        ]
        reduced["coverage"]["deferred"] = saved_deferred
    output = reducer_result.parent
    if archived:
        reducer_result.write_text("{incomplete current reducer")
        output = output / "attempts" / "attempt-01"
        output.mkdir(parents=True)
    (output / "result.json").write_text(json.dumps(reduced))
    write_checkpoint(output / "checkpoints", reduced)
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_workers SET status = 'canceled', completed_at = ? WHERE id = ?",
            (datetime.now(timezone.utc).isoformat(), reducer_id),
        )

    fail_deep_scan(state_dir, codex_home, scan_id, message="Canceled after reducer validation.")

    findings = json.loads((scan_dir / "findings.json").read_text())["findings"]
    coverage = read_review_state(state_dir, scan_dir)
    assert findings[0]["summary"] == reduced["findings"][0]["summary"]
    assert coverage["surfaces"][0]["notes"] == "Reducer-validated merged evidence."
    if saved_deferred is not Ellipsis:
        pending = [item for item in coverage["deferred"] if item.get("candidateId")]
        assert len(pending) == 1
        assert pending[0]["candidateId"] == "pending-reducer"
        assert pending[0]["sourceWorkerId"] == worker_id
        assert "| Unresolved candidates | 1 |" in (scan_dir / "report.md").read_text()


def test_stopped_scan_recovers_latest_numbered_iteration_after_upgrade(tmp_path: Path) -> None:
    state_dir, codex_home, _, scan_dir, scan_id = deep_scan_fixture(tmp_path, workers=2)
    first_id, _ = accepted_standard_worker(state_dir, codex_home, scan_dir, scan_id)
    # Flat legacy and nested worker outputs identify the iteration in different directories.
    legacy_id, legacy = running_standard_reducer(
        state_dir, codex_home, scan_dir, scan_id, first_id, name="dedup-10001/dedup-9999"
    )
    old = saved_draft(
        scan_id, findings=[{**archive_finding("app.py"), "summary": "Obsolete iteration"}]
    )
    old["threatModel"] = {"summary": "Obsolete iteration"}
    legacy.write_text(json.dumps(old))
    write_checkpoint(legacy.parent / "checkpoints", old)
    seal_legacy_reducer(state_dir, scan_id, legacy_id, str(legacy), "0")

    worker_id, _ = accepted_standard_worker(
        state_dir, codex_home, scan_dir, scan_id, name="second-worker"
    )
    finding = archive_finding("app.py")
    finding["provenance"]["deepScanRepairGroups"] = [{"order": 0, "sources": [f"{worker_id}:1"]}]
    _, _, result = worker_paths(scan_dir, "dedup-10000/output")
    model = {"summary": "The most recent scan found another trust boundary."}
    result.write_text(json.dumps({"scanId": scan_id, "findings": [finding], "threatModel": model}))
    scan_command(
        state_dir,
        "record-deep-scan-iteration",
        scan_id,
        "--worker-id",
        str(uuid.UUID(int=1)),
        "--result-manifest-path",
        str(result),
        "--input-worker-id",
        worker_id,
        "--no-new-streak",
        "0",
        "--consecutive-errors",
        "0",
    )
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_workers SET completed_at = ? WHERE scan_id = ? AND kind = 'dedup'",
            ("2026-10-27T00:00:00Z", scan_id),
        )
    fail_deep_scan(state_dir, codex_home, scan_id)
    assert manifest(scan_dir)["threatModel"] == model
    retained = json.loads((scan_dir / "findings.json").read_text())["findings"]
    assert len(retained) == 1
    assert retained[0]["summary"] == finding["summary"]
    assert "deepScanRepairGroups" not in retained[0]["provenance"]
    assert json.loads(result.read_text())["findings"] == [finding]


def test_recovery_selects_strongest_same_finding_checkpoint(accepted_scan) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, worker_id, result_path = accepted_scan
    weak = archive_finding("app.py")
    weak["severity"]["level"] = "low"
    weak["confidence"]["level"] = "low"
    weak["summary"] = "Earlier weak checkpoint evidence."
    strong = copy.deepcopy(weak)
    strong["severity"]["level"] = "high"
    strong["confidence"]["level"] = "high"
    strong["summary"] = "Later strong checkpoint evidence."
    checkpoint_dir = result_path.parent / "checkpoints"
    checkpoint_dir.mkdir()
    for name, finding in (("0" * 64, weak), ("f" * 64, strong)):
        (checkpoint_dir / f"{name}.json").write_text(
            json.dumps(saved_draft(scan_id, findings=[finding]))
        )
    result_path.write_text("{incomplete")
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_workers SET status = 'running' WHERE id = ?", (worker_id,)
        )

    fail_deep_scan(state_dir, codex_home, scan_id, message="Stopped between checkpoints.")

    retained = json.loads((scan_dir / "findings.json").read_text())["findings"][0]
    assert retained["severity"]["level"] == "high"
    assert retained["confidence"]["level"] == "high"
    assert retained["summary"] == "Later strong checkpoint evidence."
    assert any(
        finding.get("summary") == "Earlier weak checkpoint evidence."
        for finding in retained["provenance"]["previousFindings"]
    )


def test_failed_reducer_preserves_later_successful_worker_findings(tmp_path: Path) -> None:
    state_dir, codex_home, _, scan_dir, scan_id = deep_scan_fixture(tmp_path, workers=3)
    baseline = archive_finding("app.py")
    environment = {"CODEX_HOME": str(codex_home)}

    first_worker_id, first_result = accepted_standard_worker(
        state_dir, codex_home, scan_dir, scan_id, name="first-worker"
    )
    first_document = json.loads(first_result.read_text())
    first_document["findings"] = [baseline]
    first_result.write_text(json.dumps(first_document))
    empty_worker_id, _ = accepted_standard_worker(
        state_dir, codex_home, scan_dir, scan_id, name="empty-worker"
    )
    committed_standard_reducer(
        state_dir,
        codex_home,
        scan_dir,
        scan_id,
        first_worker_id,
        first_result,
        additional_worker_ids=(empty_worker_id,),
    )

    second_worker_id, second_result = accepted_standard_worker(
        state_dir, codex_home, scan_dir, scan_id, name="later-worker"
    )
    later = copy.deepcopy(baseline)
    later["identity"]["anchor"] = "later-successful-worker-finding"
    later["title"] = "Later successful worker finding"
    later["summary"] = "This finding completed after the last successful reduction."
    second_document = json.loads(second_result.read_text())
    second_document["findings"] = [later]
    second_result.write_text(json.dumps(second_document))

    reducer_id, reducer_result = running_standard_reducer(
        state_dir, codex_home, scan_dir, scan_id, second_worker_id, name="failed-reducer"
    )
    output = reducer_result.parent
    prompt = output / "prompt.md"
    upsert_deep_worker(
        state_dir,
        scan_id,
        reducer_id,
        "dedup",
        "failed",
        str(prompt),
        str(output),
        "--attempt",
        "1",
        "--error-message",
        "Reducer failed.",
        environment=environment,
    )

    fail_deep_scan(state_dir, codex_home, scan_id, message="Later reducers failed.")

    failed = get_scan(state_dir, scan_id)["scan"]
    assert failed["progress"]["status"] == "failed"
    assert failed["findingCount"] == 2
    assert {finding["identity"]["anchor"] for finding in failed["findings"]} == {
        baseline["identity"]["anchor"],
        later["identity"]["anchor"],
    }


@pytest.mark.cross_platform
@pytest.mark.parametrize("current", [0, 1], ids=["first-digest", "last-digest"])
def test_refined_worker_checkpoints_preserve_history_and_distinct_instances(accepted_scan, current):
    state, home, _, scan_dir, scan_id, _, worker = accepted_scan
    finding = archive_finding("app.py")
    finding["provenance"]["candidateId"] = "one-worker-candidate"
    finding["identity"] = {"anchor": "worker-finding", "instance": "first"}
    sibling = {**finding, "identity": {"anchor": "worker-finding", "instance": "second"}}
    rows = []
    for line in (21, 24):
        revision = copy.deepcopy(finding)
        revision["locations"][0].update(startLine=line, endLine=26)
        draft = saved_draft(scan_id, findings=[revision, sibling])
        rows.append(write_checkpoint(worker.parent / "checkpoints", draft))
    # Pick the current result by filename to exercise both orders of content hashes.
    worker.write_bytes(sorted(rows)[current].read_bytes())
    fail_deep_scan(state, home, scan_id)
    assert get_scan(state, scan_id)["scan"]["findingCount"] == 2
    findings = json.loads((scan_dir / "findings.json").read_bytes())["findings"]
    versions = {item["identity"]["instance"]: item for item in findings}
    assert set(versions) == {"first", "second"}
    latest = versions["first"]
    (previous,) = latest["provenance"]["previousFindings"]
    assert {item["locations"][0]["startLine"] for item in [latest, previous]} == {21, 24}


@pytest.mark.parametrize("already_retained", [True, False])
def test_recovery_keeps_refined_location_and_earlier_version_as_history(
    accepted_scan,
    already_retained,
) -> None:
    state_dir, codex_home, _, scan_dir, scan_id, worker_id, worker_result = accepted_scan
    historical = archive_finding("app.py")
    historical["extensions"] = {"candidateId": "candidate-refined-location"}
    historical["provenance"]["candidateId"] = "candidate-refined-location"
    historical["locations"][0]["startLine"] = 1
    historical["locations"][0]["endLine"] = 2
    historical["severity"]["level"] = "critical"
    historical["confidence"]["level"] = "high"
    historical.pop("identity")
    checkpoint_historical = copy.deepcopy(historical)
    current = copy.deepcopy(historical)
    current["locations"][0]["startLine"] = 2
    current["severity"]["level"] = "medium"
    current["confidence"]["level"] = "medium"
    if already_retained:
        historical["provenance"]["originalCandidates"] = [
            {"candidateId": "candidate-refined-location", "title": historical["title"]}
        ]
        current["identity"] = {"anchor": "refined-location-finding"}
        current["provenance"].update(
            originalCandidates=historical["provenance"]["originalCandidates"],
            previousFindings=[historical],
        )
    else:
        checkpoint_historical["provenance"]["previousFindings"] = [
            None,
            "malformed checkpoint history",
        ]
        current["provenance"]["previousFindings"] = [17]
    current["provenance"]["sourceFindings"] = [
        {"id": f"{worker_id}:0", "finding": copy.deepcopy(current)}
    ]
    worker_document = json.loads(worker_result.read_text())
    worker_document["findings"] = [current]
    worker_result.write_text(json.dumps(worker_document))
    checkpoint = copy.deepcopy(worker_document)
    checkpoint["complete"] = False
    checkpoint["findings"] = [checkpoint_historical]
    write_checkpoint(worker_result.parent / "checkpoints", checkpoint)
    committed_standard_reducer(state_dir, codex_home, scan_dir, scan_id, worker_id, worker_result)

    fail_deep_scan(
        state_dir, codex_home, scan_id, message="Stopped after the canonical result was retained."
    )

    failed = get_scan(state_dir, scan_id)["scan"]
    assert failed["findingCount"] == 1
    retained = json.loads((scan_dir / "findings.json").read_text())["findings"][0]
    assert retained["locations"][0]["startLine"] == 2
    assert retained["severity"]["level"] == "medium"
    assert retained["confidence"]["level"] == "medium"
    assert retained["provenance"]["previousFindings"] == [historical]
    if not already_retained:
        assert retained["identity"] == {"anchor": "candidate-refined-location"}


def test_independent_worker_candidate_ids_do_not_share_rejection(tmp_path: Path) -> None:
    state_dir, codex_home, _, scan_dir, scan_id = deep_scan_fixture(tmp_path, workers=2)
    finding = archive_finding("app.py")
    finding["extensions"] = {"candidateId": "candidate-1"}
    environment = {"CODEX_HOME": str(codex_home)}
    for ordinal, name in enumerate(("rejecting", "reporting"), 1):
        prompt, output, result = worker_paths(scan_dir, name)
        upsert_deep_worker(
            state_dir,
            scan_id,
            f"00000000-0000-4000-8000-{ordinal:012}",
            "discovery",
            "running",
            str(prompt),
            str(output),
            "--attempt",
            "1",
            environment=environment,
        )
        result.write_text(
            json.dumps(
                {
                    "scanId": scan_id,
                    "findings": [finding] if name == "reporting" else [],
                    "coverage": saved_coverage(
                        surfaces=[]
                        if name == "reporting"
                        else [
                            {
                                "label": "Safe route",
                                "candidateId": "candidate-1",
                                "disposition": "rejected",
                                "notes": "This route enforces containment.",
                            }
                        ]
                    ),
                }
            )
        )
    fail_deep_scan(state_dir, codex_home, scan_id, message="Stopped.")
    failed = get_scan(state_dir, scan_id)["scan"]
    assert failed["findingCount"] == 1
    canonical_findings = json.loads((scan_dir / "findings.json").read_text())["findings"]
    assert canonical_findings[0]["extensions"]["candidateId"] == "candidate-1"
    coverage = read_review_state(state_dir, scan_dir)
    rejected = next(item for item in coverage["surfaces"] if item["disposition"] == "rejected")
    assert "previousFindings" not in rejected


@pytest.mark.parametrize("artifacts", ["absent", "legacy", "symlinks"])
def test_standard_worker_results_are_independent_of_discovery_ledgers(tmp_path, artifacts):
    state_dir, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    directory = scan_dir / "artifacts" / "02_discovery"
    files = [directory / "in_scope_files.txt", directory / "candidate_ledger.jsonl"]
    if artifacts != "absent":
        directory.mkdir(parents=True)
        for path in files:
            if artifacts == "symlinks":
                outside = tmp_path / path.name
                outside.write_text(path.name)
                path.symlink_to(outside)
            else:
                path.write_text(path.name)
    worker_id, worker_result = accepted_standard_worker(state_dir, codex_home, scan_dir, scan_id)
    reducer_id, reducer_result = committed_standard_reducer(
        state_dir,
        codex_home,
        scan_dir,
        scan_id,
        worker_id,
        worker_result,
    )

    environment = {"CODEX_HOME": str(codex_home)}
    committed = get_deep_scan(
        state_dir, scan_id, "standard-worker-thread", environment=environment
    )["deepScan"]
    assert committed["canonicalArtifacts"] is None
    assert committed["completionSequence"] == 1
    workers = {worker["id"]: worker for worker in committed["workers"]}
    assert workers[worker_id]["mergeState"] == "merged"
    assert workers[worker_id]["resultManifestPath"] == str(worker_result)
    assert workers[reducer_id]["resultManifestPath"] == str(reducer_result)
    write_deep_contract(scan_dir, scan_id, target, relative_path="app.py")
    manifest_path = scan_dir / "scan-manifest.json"

    finished = finish_deep_scan(
        state_dir, scan_id, "capped", str(manifest_path), environment=environment
    )["deepScan"]

    assert finished["status"] == "succeeded"
    assert finished["manifestPath"] == str(manifest_path)
    assert finished["canonicalArtifacts"] is None
    inspected = get_deep_scan(
        state_dir, scan_id, "standard-worker-thread", environment=environment
    )["deepScan"]
    assert inspected["canonicalArtifacts"] is None
    if artifacts == "absent":
        assert not directory.exists()
    else:
        for path in files:
            assert path.is_symlink() == (artifacts == "symlinks")
            assert path.read_text() == path.name


def test_standard_worker_deadline_can_finish_without_any_completed_worker(
    tmp_path: Path,
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    write_deep_contract(scan_dir, scan_id, target, relative_path="app.py")
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())
    findings["findings"] = []
    findings_path.write_text(json.dumps(findings))
    coverage_path = scan_dir / "coverage.json"
    coverage = json.loads(coverage_path.read_text())

    coverage["surfaces"] = []
    coverage["deferred"] = [
        {
            "reason": "The configured discovery time limit elapsed before any source review completed."
        }
    ]
    coverage_path.write_text(json.dumps(coverage))
    manifest_path = scan_dir / "scan-manifest.json"
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_runs SET created_at = ? WHERE scan_id = ?",
            ((datetime.now(timezone.utc) - timedelta(hours=97)).isoformat(), scan_id),
        )

    finished = finish_deep_scan(
        state_dir,
        scan_id,
        "capped",
        str(manifest_path),
        environment={"CODEX_HOME": str(codex_home)},
    )["deepScan"]

    assert finished["status"] == "succeeded"
    assert finished["completionSequence"] == 0
    assert finished["canonicalArtifacts"] is None
    assert not (scan_dir / "artifacts" / "02_discovery").exists()


def test_budget_exhaustion_preserves_validated_standard_results_without_candidate_ledgers(
    tmp_path: Path,
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id = standard_parent_results_fixture(
        tmp_path, budget=True
    )
    manifest_path = scan_dir / "scan-manifest.json"
    finish_args = (state_dir, scan_id, "capped", str(manifest_path))
    findings = scan_dir / "findings.json"
    raw = findings.read_bytes()
    findings.unlink()
    env = {"CODEX_HOME": str(codex_home)}
    rejected = finish_deep_scan(*finish_args, environment=env, check=False)
    assert rejected["returncode"] != 0
    assert "Canonical parent findings.json must be an existing path" in rejected["stderr"]
    with workbench_transaction(state_dir) as db:
        assert db.execute(
            "SELECT status, manifest_path FROM deep_scan_runs WHERE scan_id=?", (scan_id,)
        ).fetchone() == ("running", None)
    findings.write_bytes(raw)
    finish_deep_scan(*finish_args, environment=env)

    raw = findings.read_bytes()
    findings.unlink()
    args = (
        state_dir,
        "complete-budget-exhausted-scan",
        scan_id,
        "--cost-json",
        json.dumps(BUDGET_COST),
    )
    rejected = scan_command(*args, check=False)
    assert rejected["returncode"] != 0
    assert "incomplete canonical scan draft" in rejected["stderr"]
    findings.write_bytes(raw)
    warning = "Scan stopped: estimated cost $0.00625 exceeded the $0.005 cost limit."

    completed = scan_command(*args, "--message", warning)["scan"]
    assert completed["progress"]["status"] == "complete"
    assert completed["findingCount"] == 1
    assert "Unsafe archive extraction" in completed["findings"][0]["title"]
    assert completed["warnings"] == [warning]
    coverage = read_review_state(state_dir, scan_dir)

    assert coverage["deferred"] == [
        {
            "id": "scan-cost-limit",
            "reason": "Validation was deferred because the scan reached its cost limit.",
        }
    ]
    sarif = json.loads((scan_dir / "exports/results.sarif").read_text())
    assert sarif["runs"][0]["invocations"] == [
        {
            "executionSuccessful": True,
            "toolExecutionNotifications": [
                {"level": "warning", "message": {"text": "Deferred review items: 1"}},
                {"level": "warning", "message": {"text": warning}},
            ],
        }
    ]
    assert not (scan_dir / "artifacts" / "02_discovery").exists()


def test_merge_saved_results_deduplicates_open_questions(tmp_path):
    linux = {"question": "Which tests remain?", "followUpPrompt": "Run Linux tests"}
    windows = {**linux, "followUpPrompt": "Run Windows tests"}
    draft = saved_draft("questions")
    draft["coverage"]["openQuestions"] = ["Who owns the API?", linux]
    write_saved_parent(tmp_path, draft, 100)
    draft["coverage"]["openQuestions"] = [linux, windows]
    write_checkpoint(tmp_path / "checkpoints", draft, mtime_ns=200)
    _, _, coverage = merge_interrupted(
        workbench_saved_results,
        tmp_path,
        "questions",
        saved_binding(status="in_progress"),
        stopped=False,
    )
    assert coverage["openQuestions"] == [{"question": "Who owns the API?"}, linux, windows]


@pytest.mark.parametrize(
    "canonical_state",
    ["missing", "incomplete", "terminal", "implicit", "reopened", "checkpoint_reopened"],
)
def test_recovery_retains_generic_closures_without_a_canonical_write(
    tmp_path: Path, canonical_state: str
) -> None:
    scan_dir = tmp_path
    scan_id = "generic-closure-recovery"
    pending_closeout = {
        "id": "review-closeout",
        "reason": "Final submission remains.",
        "paths": ["src/example.py"],
    }
    closure = {
        "id": "review-closeout",
        "reason": "All review decisions are recorded.",
    }
    unresolved = {"id": "unavailable-library", "reason": "Source is unavailable."}
    candidate = {"candidateId": "pending-candidate", "reason": "Validation remains."}
    initial = saved_draft(scan_id, deferred=[pending_closeout, unresolved, candidate])
    if canonical_state != "missing":
        scan = (
            {} if canonical_state == "implicit" else {"complete": canonical_state != "incomplete"}
        )
        (scan_dir / "scan-manifest.json").write_text(json.dumps({"scan": scan}))
        (scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
        (scan_dir / "coverage.json").write_text(json.dumps(initial["coverage"]))
        os.utime(scan_dir / "coverage.json", ns=(100, 100))
    original = write_checkpoint(scan_dir / "checkpoints", initial, mtime_ns=100)
    original_bytes = original.read_bytes()
    write_draft_checkpoint(
        scan_dir,
        scan_id,
        complete=True,
        deferred=[unresolved, candidate],
        closures=[closure],
        mtime_ns=200,
    )
    if canonical_state == "reopened":
        os.utime(scan_dir / "coverage.json", ns=(300, 300))
    if canonical_state == "checkpoint_reopened":
        # A matching checkpoint can be a newer observation of reopened work.
        # Recovery must preserve its existing time when snapshotting the parent.
        existing_checkpoint = write_frozen_source(
            scan_dir / "checkpoints", {**initial, "complete": True}, mtime_ns=300
        )
    binding = saved_binding()
    result = merge_interrupted(workbench_saved_results, scan_dir, scan_id, binding)
    assert result is not None
    recovered = result[2]
    reopened = canonical_state in {"reopened", "checkpoint_reopened"}
    assert recovered.get("resolvedDeferred", []) == ([] if reopened else [closure])
    assert {row.get("candidateId") or row["id"] for row in recovered["deferred"]} == {
        unresolved["id"],
        candidate["candidateId"],
        "scan-stopped",
    } | ({closure["id"]} if reopened else set())

    assert original.read_bytes() == original_bytes
    if canonical_state == "checkpoint_reopened":
        assert existing_checkpoint.stat().st_mtime_ns == 300
    if canonical_state == "terminal":
        # Publication can fail after snapshotting the old canonical state. A later
        # recovery may have only that frozen checkpoint set left to work with.
        for name in ("scan-manifest.json", "findings.json", "coverage.json"):
            (scan_dir / name).unlink()
        replay = replay_saved_results(
            workbench_saved_results, result, scan_dir, scan_id, binding, [], stopped=True
        )
        assert replay is not None
        assert replay[2]["resolvedDeferred"] == [closure]
        assert closure["id"] not in {row.get("id") for row in replay[2]["deferred"]}


@pytest.mark.parametrize("closure_time", [100, 200])
def test_recovered_generic_closure_cannot_close_another_workers_same_id(
    tmp_path: Path, closure_time: int
) -> None:
    scan_dir = tmp_path
    scan_id = "worker-closure-recovery"
    workers = []
    for worker_id in ("worker-one", "worker-two"):
        output = scan_dir / "workers" / worker_id
        output.mkdir(parents=True)
        workers.append(saved_discovery_worker(output, worker_id))
        draft = saved_draft(
            scan_id, deferred=[{"id": "shared-review", "reason": f"Pending in {worker_id}."}]
        )
        write_checkpoint(output / "checkpoints", draft, mtime_ns=100)
        if worker_id == "worker-one":
            # Recover the accepted final checkpoint after an interrupted result write.
            write_draft_checkpoint(
                output,
                scan_id,
                complete=True,
                closures=[{"id": "shared-review", "reason": "Review completed."}],
                mtime_ns=closure_time,
            )
        else:
            (output / "result.json").write_text(json.dumps(draft))
    binding = saved_binding("deep_repository")
    result = merge_interrupted(workbench_saved_results, scan_dir, scan_id, binding, workers)
    assert result is not None
    coverage = result[2]
    expected = {"Pending in worker-two."}
    if closure_time == 100:
        expected.add("Pending in worker-one.")
    assert {
        row["reason"] for row in coverage["deferred"] if row["id"] != "scan-stopped"
    } == expected

    assert coverage.get("resolvedDeferred", []) == (
        [
            {
                "id": "worker-one-attempt-1-resolved-shared-review",
                "reason": "Review completed.",
            }
        ]
        if closure_time == 200
        else []
    )


@pytest.mark.parametrize("canonical_time", [100, 200, 300])
def test_recovery_keeps_latest_generic_closure_reason(tmp_path: Path, canonical_time: int) -> None:
    scan_dir = tmp_path.resolve()
    scan_id = "closure-reason-recovery"
    closure = {"id": "review-closeout", "reason": "Review and follow-up are complete."}
    coverage = {**saved_coverage(), "resolvedDeferred": [closure]}
    (scan_dir / "scan-manifest.json").write_text(
        json.dumps({"scan": {"complete": True, "artifacts": [{"path": "findings.json"}]}})
    )
    (scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    (scan_dir / "coverage.json").write_text(json.dumps(coverage))
    os.utime(scan_dir / "coverage.json", ns=(canonical_time, canonical_time))
    write_draft_checkpoint(
        scan_dir,
        scan_id,
        complete=True,
        closures=[{**closure, "reason": "Initial review completed."}],
        mtime_ns=200,
    )
    binding = saved_binding()
    result = merge_interrupted(workbench_saved_results, scan_dir, scan_id, binding)
    assert result is not None
    expected = (
        closure if canonical_time >= 200 else {**closure, "reason": "Initial review completed."}
    )
    assert result[2]["resolvedDeferred"] == [expected]


@pytest.mark.parametrize(
    "case", ["candidate", "finding", "extra_property", "mixed_closures", "duplicate_closures"]
)
def test_recovery_rejects_closures_that_would_discard_saved_evidence(
    tmp_path: Path, case: str
) -> None:
    scan_dir = tmp_path.resolve()
    scan_id = "retained-evidence-recovery"
    pending = {"id": "pending-review", "reason": "Validation remains.", "paths": ["src/example.py"]}
    if case in {"candidate", "finding"}:
        pending[case] = {
            "title": "Retained review evidence",
            "evidence": "Unverified source trace.",
        }
    original = write_draft_checkpoint(scan_dir, scan_id, deferred=[pending], mtime_ns=100)
    original_bytes = original.read_bytes()
    closure = {"id": pending["id"], "reason": "Review closed."}
    closures = [closure]
    if case == "extra_property":
        closure["evidence"] = "Unsupported closure field."
    elif case == "mixed_closures":
        closures.append({"id": "another-review", "reason": "Done.", "evidence": "Invalid field."})
    elif case == "duplicate_closures":
        closures.append(dict(closure))
    write_draft_checkpoint(scan_dir, scan_id, complete=True, closures=closures, mtime_ns=200)
    binding = {
        "scanId": scan_id,
        "startedAt": "2026-01-01T00:00:00Z",
        "completedAt": "2026-01-01T00:01:00Z",
        "producer": {"name": "codex-security-plugin", "version": "0.1.0"},
        "status": "interrupted",
        "allowedTargetKinds": ["git_revision"],
        "target": {"targetId": "target_sha256_test", "displayName": "test", "revision": "head"},
        "scope": {"includePaths": ["."], "excludePaths": []},
        "coverageMode": "repository",
    }
    documents = merge_interrupted(workbench_saved_results, scan_dir, scan_id, binding)
    assert documents is not None
    prepared = workbench_saved_results._prepare_scan_finalization(
        scan_dir, completion_binding=binding, recover_unsealed=True, draft_documents=documents
    )
    workbench_saved_results._write_prepared_scan_finalization(prepared)
    replay = merge_interrupted(
        workbench_saved_results,
        scan_dir,
        scan_id,
        binding,
        frozen_source_digests=prepared[2]["scan"]["preservedSources"],
    )
    assert replay is not None
    recovered = replay[2]
    assert pending in recovered["deferred"]
    assert not recovered.get("resolvedDeferred")

    assert original.read_bytes() == original_bytes


def test_recovery_restores_work_reopened_after_parent_closure(tmp_path):
    scan_dir = tmp_path.resolve()
    scan_id = "reopened-parent-recovery"
    closure = {"id": "review-closeout", "reason": "Initial review completed."}
    other = {"id": "other-review", "reason": "Separate review completed."}
    write_saved_parent(
        scan_dir, saved_draft(scan_id, complete=True, closures=[closure, other]), 100
    )
    pending = {"id": closure["id"], "reason": "New source evidence needs review."}
    reopened = saved_draft(scan_id, complete=True, deferred=[pending])
    reopened["coverage"]["resolvedDeferred"] = []
    write_checkpoint(scan_dir / "checkpoints", reopened, mtime_ns=200)
    coverage = replayed_review(scan_dir, scan_id)[2]
    assert pending in coverage["deferred"]
    assert coverage["resolvedDeferred"] == [other]


@pytest.mark.parametrize(
    "layout", ["current", "archived", "new_attempt_reopens", "legacy_attempt_reopens"]
)
def test_recovery_uses_frozen_worker_head_for_identical_reclosure(
    tmp_path: Path, layout: str
) -> None:
    scan_dir = tmp_path.resolve()
    scan_id = "replayed-worker-closure"
    worker_root = scan_dir / "workers" / "worker-one"
    output = worker_root / "output"
    output.mkdir(parents=True)
    attempt = output if layout == "current" else worker_root / "attempts" / "attempt-01"
    attempt.mkdir(parents=True, exist_ok=True)
    pending = {"id": "review-closeout", "reason": "Reopened source review."}
    draft = saved_draft(scan_id, complete=True, deferred=[pending])
    closed = write_draft_checkpoint(
        attempt,
        scan_id,
        complete=True,
        closures=[{"id": pending["id"], "reason": "Review completed."}],
        mtime_ns=100,
    )
    reopened = write_checkpoint(attempt / "checkpoints", draft, mtime_ns=200)
    write_result_draft(attempt / "result.json", draft, mtime_ns=200)
    select_checkpoint(attempt, closed, mtime_ns=300)
    if layout != "current":
        current = (
            draft if layout.endswith("attempt_reopens") else saved_draft(scan_id, complete=True)
        )
        write_result_draft(output / "result.json", current, mtime_ns=300)
    workers = [saved_discovery_worker(output, "worker-one", 1 if layout == "current" else 2)]
    if layout == "legacy_attempt_reopens":
        workers[0]["attempt"] = 0
    binding = saved_binding("deep_repository")
    documents = merge_interrupted(workbench_saved_results, scan_dir, scan_id, binding, workers)
    assert documents is not None
    assert (pending in documents[2]["deferred"]) is layout.endswith("attempt_reopens")
    frozen = documents[0]["scan"]["preservedSources"]
    head_path = next(path for path in frozen if "/checkpoint-heads/" in path)
    assert closed.stat().st_mtime_ns == 100
    select_checkpoint(attempt, reopened, mtime_ns=400)
    replay = replay_saved_results(
        workbench_saved_results, documents, scan_dir, scan_id, binding, workers
    )
    assert replay[2] == documents[2]
    # Legacy frozen evidence did not bind a head; a later head cannot change its result.
    select_checkpoint(attempt, closed)
    legacy = merge_interrupted(
        workbench_saved_results,
        scan_dir,
        scan_id,
        binding,
        workers,
        frozen_source_digests={
            path: digest
            for path, digest in frozen.items()
            if path != head_path and not path.startswith("source-order/")
        },
    )
    assert legacy is not None
    assert pending in legacy[2]["deferred"]


@pytest.mark.parametrize("pending_modified", [200, 300])
def test_recovery_keeps_worker_pending_saved_before_head_update(
    tmp_path: Path, pending_modified: int
) -> None:
    scan_dir = tmp_path.resolve()
    scan_id = "worker-head-interruption"
    output = scan_dir / "workers" / "worker-one" / "output"
    draft = saved_draft(
        scan_id,
        complete=True,
        closures=[{"id": "review-closeout", "reason": "Initial review completed."}],
    )
    closed = write_checkpoint(output / "checkpoints", draft, mtime_ns=100)
    write_result_draft(output / "result.json", draft, mtime_ns=200)
    select_checkpoint(output, closed, mtime_ns=200)
    pending = {"id": "review-closeout", "reason": "New evidence needs review."}
    reopened = saved_draft(scan_id, complete=True, deferred=[pending])
    reopened["coverage"]["resolvedDeferred"] = []
    write_checkpoint(output / "checkpoints", reopened, mtime_ns=pending_modified)
    workers = [saved_discovery_worker(output, "worker-one", 1)]
    coverage = replayed_review(scan_dir, scan_id, workers, mode="deep_repository")[2]
    assert pending in coverage["deferred"]


REVIEW_SCAN = "generic-review-recovery"


def review_binding(mode="repository"):
    binding = saved_binding(mode)
    binding["target"].update(targetId="target_sha256_test", displayName="test")
    return binding


def replayed_review(root, scan_id, workers=(), *, mode="repository", stopped=True):
    binding = review_binding(mode)
    initial = merge_interrupted(
        workbench_saved_results, root, scan_id, binding, workers, stopped=stopped
    )
    replay = replay_saved_results(
        workbench_saved_results, initial, root, scan_id, binding, workers, stopped=stopped
    )
    assert replay[1:] == initial[1:]
    return initial


def worker_candidate(row):
    return {**row, "sourceWorkerId": "worker"} if "candidateId" in row else row


def candidate_review(identity):
    pending, closed = review_drafts(REVIEW_SCAN)
    candidate = pending["coverage"]["deferred"][0]
    candidate["candidate"] = {"title": "Caller needs validation."}
    if identity != "id_only":
        candidate["candidateId"] = "review"
    if identity == "alias":
        candidate["id"] = "pending-review"
    return pending, closed, candidate


def write_saved_parent(scan_dir: Path, draft: dict, modified: int) -> None:
    (scan_dir / "scan-manifest.json").write_text(
        json.dumps({"scan": {"complete": draft["complete"]}})
    )
    (scan_dir / "findings.json").write_text(json.dumps({"findings": draft["findings"]}))
    (scan_dir / "coverage.json").write_text(json.dumps(draft["coverage"]))
    os.utime(scan_dir / "coverage.json", ns=(modified, modified))


@pytest.mark.parametrize("reopened", [False, True])
def test_frozen_parent_retains_identical_latest_observation(tmp_path: Path, reopened: bool) -> None:
    pending, closed = review_drafts(REVIEW_SCAN)
    latest, middle = (pending, closed) if reopened else (closed, pending)
    original = write_frozen_source(tmp_path / "checkpoints", latest, mtime_ns=100)
    payload = original.read_bytes()
    write_checkpoint(original.parent, middle, mtime_ns=200)
    write_saved_parent(tmp_path, latest, 300)
    first = merge_interrupted(workbench_saved_results, tmp_path, REVIEW_SCAN, review_binding())
    assert first is not None
    assert (pending["coverage"]["deferred"][0] in first[2]["deferred"]) is reopened
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        (tmp_path / name).unlink()
    replay = replay_saved_results(
        workbench_saved_results, first, tmp_path, REVIEW_SCAN, review_binding(), [], stopped=True
    )
    assert replay is not None
    assert (pending["coverage"]["deferred"][0] in replay[2]["deferred"]) is reopened
    assert replay[2].get("resolvedDeferred", []) == first[2].get("resolvedDeferred", [])
    assert original.read_bytes() == payload
    assert original.stat().st_mtime_ns == 100


@pytest.mark.parametrize(
    "layout",
    [
        "incomplete_parent",
        "terminal_parent",
        "worker",
        "worker_idless_terminal",
        "worker_idless_progress",
        "worker_idless_reopened",
        "worker_idless_shared_pending",
        "worker_idless_other_surface",
        "reopened_parent",
        "mixed_manifest",
    ],
)
def test_recovery_applies_surface_update_with_generic_closure(tmp_path: Path, layout: str) -> None:
    pending, closed = review_drafts(REVIEW_SCAN)
    pending["coverage"]["deferred"][0]["surfaceIds"] = ["api"]
    pending["coverage"]["surfaces"] = [review_surface("api", "API")]
    closed["coverage"]["surfaces"] = [review_surface("api", "API", "no_issue_found")]
    idless = layout.startswith("worker_idless")
    if idless:
        pending["coverage"]["deferred"][0].pop("surfaceIds")
        for draft in (pending, closed):
            draft["coverage"]["surfaces"][0].pop("id")
            draft["coverage"]["surfaces"][0].pop("receiptRefs")
    if layout in {"worker_idless_progress", "worker_idless_other_surface"}:
        pending["complete"] = False
    if layout == "worker_idless_shared_pending":
        remaining = {"id": "other-review", "reason": "Another caller needs review."}
        pending["coverage"]["deferred"].append(remaining)
        closed["coverage"]["deferred"].append(remaining)
        closed["coverage"]["completeness"] = "partial"

    if layout in {"reopened_parent", "worker_idless_reopened"}:
        pending, closed = closed, pending
    output = tmp_path / "worker" if layout.startswith("worker") else tmp_path
    output.mkdir(exist_ok=True)
    workers = []
    if layout.startswith("worker"):
        write_result_draft(output / "result.json", pending, mtime_ns=100)
        workers = [saved_discovery_worker(output, "worker", 1)]
    else:
        pending["complete"] = layout in {"terminal_parent", "reopened_parent"}
        write_saved_parent(tmp_path, pending, 100)
    write_checkpoint(output / "checkpoints", pending, mtime_ns=100)
    terminal_draft = copy.deepcopy(closed)
    if layout == "mixed_manifest":
        terminal_draft["coverage"]["surfaces"][0].pop("receiptRefs")
    write_checkpoint(output / "checkpoints", terminal_draft, mtime_ns=200)
    if layout == "worker_idless_other_surface":
        other = copy.deepcopy(pending)
        other["coverage"]["surfaces"] = [
            {"label": "Other surface", "disposition": "needs_follow_up"}
        ]
        remaining = {"id": "other-review", "reason": "Independent review remains."}
        other["coverage"]["deferred"] = [remaining]
        write_checkpoint(output / "checkpoints", other, mtime_ns=300)
    if layout == "mixed_manifest":
        canonical = {**closed, "complete": False}
        write_saved_parent(tmp_path, canonical, 300)
    first = replayed_review(tmp_path, REVIEW_SCAN, workers)
    if layout == "worker_idless_shared_pending":
        assert any(row["disposition"] == "needs_follow_up" for row in first[2]["surfaces"])
        assert remaining in first[2]["deferred"]
    elif idless:
        # Labels alone cannot replace saved surface evidence.
        old_surface = pending["coverage"]["surfaces"][0]
        assert any(
            {key: value for key, value in row.items() if key not in {"id", "receiptRefs"}}
            == old_surface
            for row in first[2]["surfaces"]
        )
        if layout == "worker_idless_other_surface":
            assert remaining in first[2]["deferred"]
    else:
        assert first[2]["surfaces"] == closed["coverage"]["surfaces"]


@pytest.mark.parametrize(
    ("outcome", "candidate_identity"),
    [
        ("rejected", "id_only"),
        ("rejected", "alias"),
        ("reported", "alias"),
        ("reported", "explicit"),
        ("other_worker", "alias"),
        ("other_worker", "id_only"),
    ],
)
def test_reopened_candidate_respects_current_outcome(
    tmp_path: Path,
    outcome: str,
    candidate_identity: str,
) -> None:
    pending, closed, candidate = candidate_review(candidate_identity)
    for draft, modified in ((closed, 100), (pending, 200)):
        write_checkpoint(tmp_path / "checkpoints", draft, mtime_ns=modified)
    terminal = copy.deepcopy(closed)
    terminal["coverage"].pop("resolvedDeferred")
    terminal["coverage"]["surfaces"] = [
        review_surface("candidate-outcome", "API", "rejected", candidate_id="review")
    ]
    workers = []
    if outcome == "reported":
        finding = archive_finding("app.py")
        finding.setdefault("extensions", {})["candidateId"] = "review"
        terminal["findings"] = [finding]
        terminal["coverage"]["surfaces"] = []
    if outcome == "other_worker":
        output = tmp_path / "worker"
        output.mkdir()
        (output / "result.json").write_text(json.dumps(terminal))
        workers = [saved_discovery_worker(output, "worker", 1)]
        parent = copy.deepcopy(terminal)
        parent["coverage"]["surfaces"] = []
        write_saved_parent(tmp_path, parent, 300)
    else:
        write_saved_parent(tmp_path, terminal, 300)
    first = workbench_saved_results.merge_saved_results(
        tmp_path, REVIEW_SCAN, review_binding(), workers, [], stopped=False, reason=""
    )
    assert first is not None
    assert (candidate in first[2]["deferred"]) is (outcome == "other_worker")
    replay = replay_saved_results(
        workbench_saved_results,
        first,
        tmp_path,
        REVIEW_SCAN,
        review_binding(),
        workers,
        stopped=True,
    )
    assert replay is not None
    assert (candidate in replay[2]["deferred"]) is (outcome == "other_worker")


@pytest.mark.parametrize(
    ("complete", "variant"),
    [(False, "distinct"), (True, "distinct"), (True, "rename"), (False, "identical")],
)
def test_worker_closure_preserves_ambiguous_legacy_surface_ids(
    tmp_path: Path, complete: bool, variant: str
) -> None:
    pending, closed = review_drafts(REVIEW_SCAN)
    pending["complete"] = complete
    pending["coverage"]["deferred"][0]["surfaceIds"] = ["entry"]
    pending["coverage"]["surfaces"] = [
        review_surface("entry", "Previous label" if variant == "rename" else "Entry A")
    ]
    if variant != "rename":
        pending["coverage"]["surfaces"].append(
            {
                **pending["coverage"]["surfaces"][0],
                "label": "Entry B" if variant == "distinct" else "Entry A",
            }
        )
    closed["coverage"]["surfaces"] = [
        review_surface(
            "entry", "Updated label" if variant == "rename" else "Entry A", "no_issue_found"
        )
    ]
    output = tmp_path / "worker"
    output.mkdir()
    result_path = output / "result.json"
    result_path.write_text(json.dumps(pending))
    original = write_checkpoint(output / "checkpoints", pending)
    for path in (result_path, original):
        os.utime(path, ns=(100, 100))
    terminal = write_checkpoint(output / "checkpoints", closed, mtime_ns=200)
    head = select_checkpoint(output, terminal, mtime_ns=200)
    original_bytes = {path: path.read_bytes() for path in (result_path, original, terminal, head)}
    workers = [saved_discovery_worker(output, "worker", 1)]

    surfaces = replayed_review(tmp_path, REVIEW_SCAN, workers)[2]["surfaces"]
    if variant == "distinct":
        assert any(
            row["label"] == "Entry B" and row["disposition"] == "needs_follow_up"
            for row in surfaces
        )
        assert len({row["id"] for row in surfaces}) == len(surfaces)
    else:
        assert surfaces == closed["coverage"]["surfaces"]
    assert all(path.read_bytes() == contents for path, contents in original_bytes.items())


def test_parent_closure_cannot_discard_reopened_worker_same_id(tmp_path: Path) -> None:
    pending, closed = review_drafts(REVIEW_SCAN)
    write_saved_parent(tmp_path, closed, 300)
    output = tmp_path / "worker"
    output.mkdir()
    write_result_draft(output / "result.json", closed, mtime_ns=100)
    for draft, modified in ((closed, 100), (pending, 200)):
        write_checkpoint(output / "checkpoints", draft, mtime_ns=modified)
    workers = [saved_discovery_worker(output, "worker", 1)]
    first = replayed_review(tmp_path, REVIEW_SCAN, workers)
    assert pending["coverage"]["deferred"][0] in first[2]["deferred"]


@pytest.mark.parametrize("layout", ["newer_raw", "newer_head", "legacy", "legacy_parent"])
def test_parent_head_preserves_newer_and_frozen_observations(tmp_path: Path, layout: str) -> None:
    pending, closed = review_drafts(REVIEW_SCAN)
    closed_checkpoint = write_frozen_source(tmp_path / "checkpoints", closed, mtime_ns=100)
    pending_checkpoint = write_frozen_source(tmp_path / "checkpoints", pending, mtime_ns=300)
    selected = pending_checkpoint if layout == "newer_head" else closed_checkpoint
    head_time = 400 if layout == "newer_head" else 200
    head = select_checkpoint(tmp_path, selected, mtime_ns=head_time)
    original_head = head.read_bytes()
    write_saved_parent(tmp_path, closed, 350 if layout.startswith("legacy") else 100)
    frozen = None
    if layout.startswith("legacy"):
        frozen = {
            path.relative_to(tmp_path).as_posix(): path.stem
            for path in (closed_checkpoint, pending_checkpoint)
        }
    first = merge_interrupted(
        workbench_saved_results,
        tmp_path,
        REVIEW_SCAN,
        review_binding(),
        frozen_source_digests=frozen,
        allow_frozen_legacy_parent=layout == "legacy_parent",
    )
    assert first is not None
    expected_pending = layout != "legacy_parent"
    assert (pending["coverage"]["deferred"][0] in first[2]["deferred"]) is expected_pending
    preserved = first[0]["scan"]["preservedSources"]
    assert any(path.startswith("checkpoint-heads/") for path in preserved) is (layout != "legacy")
    replay = merge_interrupted(
        workbench_saved_results,
        tmp_path,
        REVIEW_SCAN,
        review_binding(),
        frozen_source_digests=preserved,
    )
    assert replay is not None
    assert (pending["coverage"]["deferred"][0] in replay[2]["deferred"]) is expected_pending
    if layout != "legacy_parent":
        assert head.read_bytes() == original_head
        assert head.stat().st_mtime_ns == head_time


@pytest.mark.parametrize("later", ["shared_pending", "candidate", "ambiguous", "other_worker"])
@pytest.mark.parametrize("idless", [False, True])
def test_generic_surface_recovery_preserves_unresolved_evidence(
    tmp_path: Path, later: str, idless: bool
) -> None:
    pending, closed = review_drafts(REVIEW_SCAN)
    old_surface = review_surface("api", "API")
    pending["coverage"]["surfaces"] = [old_surface]
    pending["coverage"]["deferred"][0]["surfaceIds"] = ["api"]
    if idless:
        old_surface.pop("id")
        old_surface.pop("receiptRefs")
        pending["coverage"]["deferred"][0].pop("surfaceIds")
    closed["coverage"]["surfaces"] = [{**old_surface, "disposition": "no_issue_found"}]
    for draft, modified in ((pending, 100), (closed, 200)):
        write_checkpoint(tmp_path / "checkpoints", draft, mtime_ns=modified)
    latest = copy.deepcopy(closed)
    latest["coverage"]["surfaces"] = [old_surface]
    workers = []
    if later == "shared_pending":
        latest["coverage"]["deferred"] = [
            pending_review("other-review", "New review remains.", "api")
        ]
    elif later == "candidate":
        old_surface["candidateId"] = "other-candidate"
        latest["coverage"]["deferred"] = [
            {
                "id": "other-candidate",
                "candidateId": "other-candidate",
                "reason": "Validation remains.",
            }
        ]
    elif later == "ambiguous":
        latest["coverage"]["surfaces"].append({**old_surface, "id": "other-api"})
    else:
        output = tmp_path / "worker"
        output.mkdir()
        latest["coverage"].pop("resolvedDeferred")
        latest["coverage"]["deferred"] = pending["coverage"]["deferred"]
        (output / "result.json").write_text(json.dumps(latest))
        workers = [saved_discovery_worker(output, "worker", 1)]
    if later != "other_worker":
        write_checkpoint(tmp_path / "checkpoints", latest, mtime_ns=300)
    coverage = replayed_review(tmp_path, REVIEW_SCAN, workers)[2]
    assert any(
        row["label"] == "API" and row["disposition"] == "needs_follow_up"
        for row in coverage["surfaces"]
    )


@pytest.mark.parametrize(
    ("pending_time", "candidate_identity", "prior_closure"),
    [
        (300, "id_only", True),
        (300, "alias", True),
        (300, "explicit", False),
        (400, "explicit", True),
        (400, "alias", True),
        (200, "alias", True),
    ],
)
def test_worker_head_candidate_outcome_respects_newer_pending(
    tmp_path: Path,
    pending_time: int,
    candidate_identity: str,
    prior_closure: bool,
) -> None:
    pending, closed, candidate = candidate_review(candidate_identity)
    output = tmp_path / "worker"
    output.mkdir()
    observations = [(closed, 100)] if prior_closure else []
    for draft, modified in [*observations, (pending, pending_time)]:
        write_checkpoint(output / "checkpoints", draft, mtime_ns=modified)
    write_result_draft(output / "result.json", pending, mtime_ns=200)
    terminal = copy.deepcopy(closed)
    terminal["coverage"].pop("resolvedDeferred")
    terminal["coverage"]["surfaces"] = [
        review_surface("outcome", "API", "rejected", candidate_id="review")
    ]
    write_selected_checkpoint(output, terminal, mtime_ns=150, head_mtime_ns=300)
    workers = [saved_discovery_worker(output, "worker", 1)]
    first = replayed_review(tmp_path, REVIEW_SCAN, workers)
    assert (worker_candidate(candidate) in first[2]["deferred"]) is (pending_time >= 300)


def test_frozen_parent_keeps_unrelated_candidate_outcome(tmp_path: Path) -> None:
    pending, closed = review_drafts(REVIEW_SCAN)
    candidate = {
        "id": "candidate-review",
        "candidateId": "candidate-review",
        "reason": "Validation remains.",
    }
    pending["coverage"]["deferred"].append(candidate)
    write_checkpoint(tmp_path / "checkpoints", pending, mtime_ns=100)
    closed["coverage"]["surfaces"] = [
        review_surface(
            "candidate-outcome", "Other review", "rejected", candidate_id="candidate-review"
        )
    ]
    write_saved_parent(tmp_path, closed, 300)
    coverage = replayed_review(tmp_path, REVIEW_SCAN)[2]
    assert candidate not in coverage["deferred"]
    assert coverage["surfaces"] == closed["coverage"]["surfaces"]


@pytest.mark.parametrize("canonical_pending", [False, True])
@pytest.mark.parametrize("progress", [False, True])
def test_equal_time_parent_and_head_preserve_pending_on_replay(
    tmp_path: Path, canonical_pending: bool, progress: bool
) -> None:
    pending, closed = review_drafts(REVIEW_SCAN)
    other = {"id": "other-review", "reason": "Independent review remains."}
    closed["coverage"]["deferred"] = [other]

    pending["coverage"]["resolvedDeferred"] = [
        {"id": "other-review", "reason": "Previously reviewed."}
    ]
    if progress:
        pending["complete"] = False
    canonical, previous = (pending, closed) if canonical_pending else (closed, pending)
    old = write_frozen_source(tmp_path / "checkpoints", canonical, mtime_ns=100)
    checkpoint = write_checkpoint(old.parent, previous, mtime_ns=100)
    select_checkpoint(tmp_path, checkpoint, mtime_ns=200)
    write_saved_parent(tmp_path, canonical, 200)
    first = merge_interrupted(workbench_saved_results, tmp_path, REVIEW_SCAN, review_binding())
    assert first is not None
    assert pending["coverage"]["deferred"][0] in first[2]["deferred"]
    replay = replay_saved_results(
        workbench_saved_results, first, tmp_path, REVIEW_SCAN, review_binding(), [], stopped=True
    )
    assert replay is not None
    assert pending["coverage"]["deferred"][0] in replay[2]["deferred"]
    assert old.stat().st_mtime_ns == 100
    assert other in first[2]["deferred"] and other in replay[2]["deferred"]

    assert not replay[2].get("resolvedDeferred")
    assert replay[1:] == first[1:]
    assert replay[0]["scan"].get("complete") == first[0]["scan"].get("complete")
    assert replay[0]["scan"]["preservedSources"] == first[0]["scan"]["preservedSources"]


@pytest.mark.parametrize(
    ("outcome", "stopped", "candidate_identity", "prior_closure"),
    [
        ("rejected", True, "alias", True),
        ("rejected", False, "id_only", True),
        ("rejected", False, "explicit", False),
        ("reported", False, "alias", True),
        ("reported", True, "id_only", True),
        ("reported", True, "explicit", False),
    ],
)
def test_selected_candidate_outcome_keeps_its_evidence(
    tmp_path: Path,
    stopped: bool,
    outcome: str,
    candidate_identity: str,
    prior_closure: bool,
) -> None:
    pending, closed, candidate = candidate_review(candidate_identity)
    output = tmp_path / "worker"
    output.mkdir()
    pending["coverage"]["surfaces"] = [
        {"id": "api", "label": "API", "disposition": "needs_follow_up", "candidateId": "review"}
    ]
    observations = [(closed, 100)] if prior_closure else []
    for draft, modified in [*observations, (pending, 200)]:
        write_checkpoint(output / "checkpoints", draft, mtime_ns=modified)
    write_result_draft(output / "result.json", pending, mtime_ns=200)
    terminal = copy.deepcopy(closed)
    terminal["coverage"].pop("resolvedDeferred")
    rejection = {
        "id": "api",
        "label": "API",
        "disposition": outcome,
        "candidateId": "review",
        "notes": "The reviewed caller has a recorded outcome.",
        "candidate": candidate["candidate"],
        "receiptRefs": [],
    }
    unrelated = review_surface("other", "Other", "no_issue_found")
    terminal["coverage"]["surfaces"] = [rejection, unrelated]
    if outcome == "reported":
        finding = archive_finding("app.py")
        finding.setdefault("extensions", {})["candidateId"] = "review"
        other_finding = copy.deepcopy(finding)
        other_finding["extensions"]["candidateId"] = "other-candidate"
        other_finding["identity"]["anchor"] = "another-entry-point"
        terminal["findings"] = [finding, other_finding]
    write_selected_checkpoint(output, terminal, mtime_ns=300, head_mtime_ns=300)
    workers = [saved_discovery_worker(output, "worker", 1)]
    if not stopped:
        parent = copy.deepcopy(closed)
        parent["coverage"].pop("resolvedDeferred")
        write_saved_parent(tmp_path, parent, 100)
    _, findings, coverage = replayed_review(tmp_path, REVIEW_SCAN, workers, stopped=stopped)
    assert all(row.get("candidateId") != "review" for row in coverage["deferred"])
    assert coverage["surfaces"] == [worker_candidate(rejection), unrelated]
    if outcome == "reported":
        assert {row["extensions"]["candidateId"] for row in findings["findings"]} == {
            "review",
            "other-candidate",
        }


@pytest.mark.parametrize("candidate_identity", ["explicit", "id_only", "alias"])
def test_interrupted_worker_reopening_preserves_candidate_identity(
    tmp_path: Path, candidate_identity: str
) -> None:
    pending, closed, candidate = candidate_review(candidate_identity)
    output = tmp_path / "worker"
    output.mkdir()
    if candidate_identity == "alias":
        pending["coverage"]["deferred"].append(
            {**candidate, "id": "other-pending-review", "reason": "Another caller remains."}
        )
    write_result_draft(output / "result.json", closed, mtime_ns=100)
    for draft, modified in ((closed, 100), (pending, 200)):
        checkpoint = write_checkpoint(output / "checkpoints", draft, mtime_ns=modified)
    select_checkpoint(output, checkpoint, mtime_ns=200)
    workers = [saved_discovery_worker(output, "worker", 1)]
    coverage = replayed_review(tmp_path, REVIEW_SCAN, workers)[2]
    assert all(
        worker_candidate(row) in coverage["deferred"] for row in pending["coverage"]["deferred"]
    )


@pytest.mark.parametrize("valid_label", [False, True])
def test_stopped_parent_validates_terminal_before_removing_saved_gap(
    tmp_path: Path, valid_label: bool
) -> None:
    state, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    contract = tmp_path / "contract"
    contract.mkdir()
    write_completed_contract(contract, scan_id, target, relative_path="app.py")
    manifest = json.loads((contract / "scan-manifest.json").read_text())
    manifest["scan"]["complete"] = False
    coverage = json.loads((contract / "coverage.json").read_text())
    coverage["completeness"] = "partial"
    surface = {
        "id": "saved-terminal",
        "candidateId": "saved-candidate",
        "disposition": "rejected",
        "receiptRefs": [],
    }
    if valid_label:
        surface["label"] = "Valid authored terminal review"
    coverage["surfaces"] = [surface]
    pending = {
        "id": "saved-gap",
        "candidateId": "saved-candidate",
        "reason": "Original saved proof gap.",
    }
    coverage["deferred"] = [pending, {"id": "other-review", "reason": "Independent review."}]
    (scan_dir / "scan-manifest.json").write_text(json.dumps(manifest))
    (scan_dir / "findings.json").write_text(json.dumps({"scanId": scan_id, "findings": []}))
    (scan_dir / "coverage.json").write_text(json.dumps(coverage))
    fail_deep_scan(state, codex_home, scan_id, message="Synthetic interruption.")
    saved = read_review_state(state, scan_dir)
    assert (pending in saved["deferred"]) is not valid_label
    assert any(row.get("id") == "other-review" for row in saved["deferred"])


@pytest.mark.cross_platform
@pytest.mark.parametrize("reopened", [False, True])
@pytest.mark.parametrize("decision", ["pending", "rejected"])
def test_stopped_deep_preserves_published_candidate_state(
    tmp_path: Path, reopened: bool, decision: str
) -> None:
    state_dir, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    contract = tmp_path / "contract"
    contract.mkdir()
    write_completed_contract(contract, scan_id, target, relative_path="app.py")
    finding = json.loads((contract / "findings.json").read_text())["findings"][0]
    finding["provenance"].update(candidateId="review-candidate", candidateReopened=reopened)
    candidate = {
        "id": "review-candidate",
        "candidateId": "review-candidate",
        "reason": "New evidence requires further review.",
    }
    coverage = saved_coverage(deferred=[candidate])
    if decision == "rejected":
        coverage["surfaces"] = [
            {
                "id": "review-decision",
                "candidateId": candidate["candidateId"],
                "label": "Reviewed candidate",
                "disposition": "rejected",
                "receiptRefs": [],
            }
        ]
    staged = scan_dir / "drafts" / f"{uuid.uuid4()}.json"
    staged.parent.mkdir(exist_ok=True)
    staged.write_text(
        json.dumps(
            {
                "manifest": {"scan": {"complete": False}},
                "findings": {"findings": [finding]},
                "coverage": coverage,
            }
        )
    )
    run_workbench(state_dir, "write-scan-draft", "--scan-id", scan_id, "--draft-path", str(staged))
    originals = {file: file.read_bytes() for file in (scan_dir / "checkpoints").glob("*.json")}
    fail_deep_scan(state_dir, codex_home, scan_id)
    expected_pending = reopened and decision == "pending"

    def assert_candidate_state() -> None:
        scan = get_scan(state_dir, scan_id)["scan"]
        assert scan["progress"]["candidates"]["unresolved"] == int(expected_pending)
        saved_coverage = read_review_state(state_dir, scan_dir)
        assert (
            any(
                item.get("candidateId") == candidate["candidateId"]
                for item in saved_coverage["deferred"]
            )
            is expected_pending
        )
        if expected_pending:
            saved_findings = json.loads((scan_dir / "findings.json").read_text())["findings"]
            assert len(saved_findings) == 1
            assert saved_findings[0]["provenance"]["candidateReopened"] is True
        assert all(file.read_bytes() == original for file, original in originals.items())

    assert_candidate_state()
    sealed = (scan_dir / "scan-manifest.json").read_bytes()
    run_workbench(
        state_dir,
        "recover-scan-results",
        "--scan-id",
        scan_id,
        environment={"CODEX_HOME": str(codex_home)},
    )
    assert_candidate_state()
    assert (scan_dir / "scan-manifest.json").read_bytes() == sealed


@pytest.fixture
def generic_review_recovery():
    pending = saved_draft(
        "generic-review-recovery",
        deferred=[{"id": "review", "reason": "Review remains."}],
        complete=True,
    )
    closed = saved_draft(
        "generic-review-recovery",
        closures=[{"id": "review", "reason": "Review completed."}],
        complete=True,
    )
    binding = {
        "status": "interrupted",
        "allowedTargetKinds": ["git_revision"],
        "target": {
            "kind": "git_revision",
            "targetId": "target_sha256_test",
            "displayName": "test",
            "revision": "head",
        },
        "scope": {"includePaths": ["."], "excludePaths": []},
        "coverageMode": "repository",
    }
    return workbench_saved_results, pending, closed, binding
