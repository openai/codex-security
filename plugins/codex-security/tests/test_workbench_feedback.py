"""Project false-positive decisions into later scans and preserve the reasons behind triage changes."""

from __future__ import annotations

import json
import sqlite3
from functools import partial
from pathlib import Path

import pytest
import test_workbench_scan_history as producer
from test_workbench_completion_binding import _seal_draft, register_cli_scan
from workbench_test_support import (
    archive_finding,
    begin_deep_scan,
    close_finding,
    create_saved_workspace,
    empty_target_paths,
    get_scan,
    initialize_git_repository,
    reject,
    run_workbench,
    scan_command,
    set_triage,
    stable_target_id,
    start_scan_command,
    start_workspace_scan,
    write_completed_contract,
)

FEEDBACK = Path("artifacts/01_context/false_positive_feedback.json")


@pytest.fixture
def workspace(tmp_path):
    state, target = empty_target_paths(tmp_path)
    return state, target, create_saved_workspace(state, target)["id"]


def complete(state, target, workspace, *findings):
    scan_id, directory = start_workspace_scan(state, workspace, state.parent / "scans")
    docs = write_completed_contract(directory, scan_id, target)
    if findings:
        docs["findings"]["findings"] = findings
        (directory / "findings.json").write_text(json.dumps(docs["findings"]))
    return scan_command(state, "complete-scan", scan_id)["scan"]


def feedback(state, scan_id):
    return scan_command(state, "get-scan-feedback", scan_id)["falsePositives"]


@pytest.mark.parametrize("headless", [False, True])
def test_deep_launch_materializes_explained_false_positives(workspace, tmp_path, headless):
    state, target, _ = workspace
    previous = complete(*workspace)
    assert not (Path(previous["scanDir"]) / FEEDBACK).exists()
    occurrence = previous["findings"][0]["occurrenceId"]
    reason = "The archive path is normalized before the write."
    close_finding(state, occurrence, "false_positive", reason)
    assert feedback(state, previous["scanId"]) == []
    if headless:
        current = begin_deep_scan(
            state,
            "owner",
            "--target-path",
            str(target),
            "--scan-root",
            str(tmp_path / "scans"),
            environment={"CODEX_HOME": str(tmp_path / "home")},
        )["deepScan"]
    else:
        deep = create_saved_workspace(state, target, mode="deep")
        current = start_scan_command(state, deep["id"])["results"]
    path = Path(current["scanDir"]) / FEEDBACK
    [row] = json.loads(path.read_text())
    assert (row["sourceScanId"], row["reason"]) == (previous["scanId"], reason)
    assert feedback(state, current["scanId"]) == [row]
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.cross_platform
def test_feedback_is_scoped_to_explained_false_positives(workspace, tmp_path):
    state, target, workspace_id = workspace
    root = {"path": "src/guard.py", "startLine": 2, "endLine": 3, "role": "root_control"}
    anchors = ["explained", "already-fixed", "accepted-risk", "no-reason"]
    rows = [archive_finding("src/extract.py", name) for name in anchors]
    rows[0]["locations"].append(root)
    rows[0]["identity"]["instance"] = "upload"
    previous = complete(*workspace, *rows)
    by_name = {row["identity"]["anchor"]: row["occurrenceId"] for row in previous["findings"]}
    reason = "Archive entries are normalized before the write."
    close_finding(state, by_name["explained"], "false_positive", reason)
    close_finding(state, by_name["already-fixed"], "already_fixed", "Fixed in 2.0")
    close_finding(state, by_name["accepted-risk"], "wont_fix", "Accepted risk")
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute(
            "INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at) "
            "VALUES(?,'closed','false_positive','  ','2026-07-26T12:00:00Z')",
            (by_name["no-reason"],),
        )

    unrelated = tmp_path / "other"
    unrelated.mkdir()
    other = complete(state, unrelated, create_saved_workspace(state, unrelated)["id"])
    close_finding(
        state, other["findings"][0]["occurrenceId"], "false_positive", "Another repository"
    )
    current = start_scan_command(state, workspace_id)["results"]
    saved = scan_command(state, "get-scan-feedback", current["scanId"])
    assert (saved["scanId"], saved["targetId"]) == (current["scanId"], stable_target_id(target))
    [row] = saved["falsePositives"]
    assert row["sourceScanId"] == previous["scanId"]
    assert row["locations"] == [root]
    assert row["identity"] == {"anchor": "explained", "instance": "upload"}
    assert row["reason"] == reason
    assert json.loads((Path(current["scanDir"]) / FEEDBACK).read_text()) == [row]

    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE scans SET status='failed' WHERE id=?", (previous["scanId"],))
    assert feedback(state, current["scanId"]) == [row]
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE scans SET seal_manifest_digest=NULL WHERE id=?", (previous["scanId"],))
    assert feedback(state, current["scanId"]) == []


def test_latest_decision_controls_false_positive_feedback(workspace):
    state, _, workspace_id = workspace
    first = complete(*workspace)
    close_finding(
        state, first["findings"][0]["occurrenceId"], "false_positive", "Original rationale"
    )
    second = complete(*workspace)
    assert feedback(state, second["scanId"])[0]["reason"] == "Original rationale"
    occurrence = second["findings"][0]["occurrenceId"]
    assert second["findings"][0]["triage"] == {"status": "open"}
    current = start_scan_command(state, workspace_id)["results"]
    read = partial(feedback, state, current["scanId"])
    assert read() == []
    for args in [(), ("--note", "  \t  ")]:
        reject(
            "Explain why this finding is a false positive",
            set_triage,
            state,
            occurrence,
            "closed",
            "--close-reason",
            "false_positive",
            *args,
        )
    assert get_scan(state, second["scanId"])["scan"]["findings"][0]["triage"] == {"status": "open"}

    close = partial(close_finding, state, occurrence)
    closed = close("false_positive", "Checked current control")["scan"]
    [row] = read()
    assert row["reason"] == "Checked current control"
    assert row["sourceScanId"] == second["scanId"]
    assert row["updatedAt"] == closed["findings"][0]["triage"]["updatedAt"]
    set_triage(state, occurrence, "open")
    assert read() == []
    close("wont_fix", "Accepted risk")
    assert read() == []
    close("false_positive", "Restored dismissal")
    assert read()[0]["reason"] == "Restored dismissal"


def test_standard_context_materializes_every_decision_in_latest_first_order(workspace):
    state, _, workspace_id = workspace
    anchors = [f"false-positive-{index:03}" for index in range(55)]
    previous = complete(
        *workspace, *(archive_finding("src/extract.py", anchor) for anchor in anchors)
    )
    directory = Path(previous["scanDir"])
    assert not (directory / FEEDBACK).exists()
    rows = json.loads((directory / "findings.json").read_text())["findings"]
    by_anchor = {row["identity"]["anchor"]: row["occurrenceId"] for row in rows}
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.executemany(
            "INSERT INTO finding_triage (occurrence_id,status,close_reason,note,updated_at) VALUES (?,'closed','false_positive','Guarded',?)",
            [
                (by_anchor[anchor], f"2026-07-26T12:00:00.{i:06}Z")
                for i, anchor in enumerate(anchors)
            ],
        )
    assert feedback(state, previous["scanId"]) == []
    current = start_scan_command(state, workspace_id)["results"]
    path = Path(current["scanDir"]) / FEEDBACK
    assert get_scan(state, current["scanId"])["reviewerFeedbackPath"] == str(path)
    assert path.stat().st_mode & 0o777 == 0o600
    materialized = json.loads(path.read_text())
    assert feedback(state, current["scanId"]) == materialized
    assert [r["identity"]["anchor"] for r in materialized] == anchors[::-1]


@pytest.mark.parametrize("legacy_first", [True, False])
def test_sealed_same_target_feedback_keeps_latest_decision_across_upgrade(tmp_path, legacy_first):
    state = tmp_path / "state"
    target = tmp_path / "repository"
    revision = initialize_git_repository(target)
    record = partial(
        producer.create_cli_scan,
        state,
        tmp_path / "results",
        target,
        current_timestamps=True,
        target_revision=revision,
    )
    first = record(identity_anchor="rediscovered", extra_anchors=("omitted",))
    original = get_scan(state, first["scanId"])["scan"]["findings"]
    by_anchor = {row["identity"]["anchor"]: row for row in original}
    if legacy_first:
        producer.clear_scan_generation(state, first)
    for anchor in ("rediscovered", "omitted"):
        close_finding(state, by_anchor[anchor]["occurrenceId"], "false_positive", "Checked guard")
    later = record(identity_anchor="rediscovered")
    [found] = get_scan(state, later["scanId"])["scan"]["findings"]
    assert found["findingId"] == by_anchor["rediscovered"]["findingId"]
    assert found["triage"]["status"] == "open"
    current = record(complete=False)
    [dismissed] = feedback(state, current["scanId"])
    assert dismissed["findingId"] == by_anchor["omitted"]["findingId"]
    assert dismissed["sourceScanId"] == first["scanId"]


def test_later_offset_completion_supersedes_false_positive_feedback(tmp_path):
    state, target = empty_target_paths(tmp_path)

    def record(name, finished):
        output = tmp_path / name
        scan_id = register_cli_scan(state, target, output)["scanId"]
        manifest = write_completed_contract(output, scan_id, target)["manifest"]
        manifest["scan"].update(startedAt="2025-02-01T00:00:00Z", completedAt=finished)
        (output / "scan-manifest.json").write_text(json.dumps(manifest))
        _seal_draft(output, target)
        return scan_command(state, "complete-scan", scan_id)["scan"]

    earlier = record("first", "2025-02-01t10:00:00z")
    occurrence = earlier["findings"][0]["occurrenceId"]
    close_finding(state, occurrence, "false_positive", "Prior decision")
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE finding_triage SET updated_at='2025-02-01t10:30:00z'")
    current = register_cli_scan(state, target, tmp_path / "current")["scanId"]
    assert feedback(state, current)[0]["reason"] == "Prior decision"
    later = record("second", "2025-02-01t06:00:00-05:00")
    assert feedback(state, current) == []
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE finding_triage SET updated_at='2025-02-01T11:00:00Z'")
    assert feedback(state, current) == []
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE finding_triage SET updated_at='2025-02-01T11:00:00.0001Z'")
    # A clock edit cannot reverse rediscovery. A subsequent decision can.
    assert feedback(state, current) == []
    close_finding(state, occurrence, "false_positive", "Reviewed again")
    assert feedback(state, current)[0]["sourceScanId"] == earlier["scanId"]
    assert [s["scanId"] for s in run_workbench(state, "list-scans")["scans"]] == [
        current,
        later["scanId"],
        earlier["scanId"],
    ]
