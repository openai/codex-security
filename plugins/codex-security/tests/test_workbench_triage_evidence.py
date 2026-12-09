"""Keep fix evidence tied to its current decision across older triage writers."""

from __future__ import annotations

import sqlite3
import subprocess
import uuid
from pathlib import Path

import pytest
from test_workbench_completion_binding import _diff_draft
from test_workbench_scan_history import (
    compare_scan_pair,
    confirmed_match,
    create_cli_scan,
    first_finding,
    save_scan_matches,
)
from test_workbench_setup_and_migrations import (
    SCHEMA,
    apply_historical_migrations,
    apply_migrations,
    historical_database,
)
from workbench_test_support import call_workbench, initialize_git_repository


def decide(state: Path, occurrence: str, status: str, *options: str) -> dict:
    result = call_workbench(
        state, "set-finding-triage", "--occurrence-id", occurrence, "--status", status, *options
    )
    return result["scan"]["findings"][0]["triage"]


def record_fix(state: Path, occurrence: str, revision: str, note: str) -> dict:
    return decide(
        state,
        occurrence,
        "closed",
        "--close-reason",
        "already_fixed",
        "--fixed-revision",
        revision,
        "--note",
        note,
    )


@pytest.mark.parametrize("preview_slot", [73, 80, 83])
def test_revision_preview_receipts_upgrade_without_colliding_with_main(preview_slot: int) -> None:
    migrations = {version: (name, sql) for version, name, sql in SCHEMA.MIGRATIONS}
    history = [(preview_slot, *migrations[89])]
    if preview_slot != 73:
        history.append((preview_slot + 1, *migrations[90]))
    with historical_database(73) as connection:
        apply_historical_migrations(connection, history, "preview-time")
        apply_migrations(connection)
        apply_migrations(connection)
        rows = {
            row["version"]: (row["name"], row["applied_at"])
            for row in connection.execute("SELECT * FROM schema_migrations WHERE version > 72")
        }
        assert {version: name for version, (name, _) in rows.items()} == {
            version: migrations[version][0] for version in migrations if version > 72
        }
        assert rows[89][1] == "preview-time"
        assert (rows[90][1] == "preview-time") is (preview_slot != 73)


def write_legacy_triage(
    state: Path, occurrence: str, status: str, note: str | None, timestamp: str
) -> None:
    """Use the pre-revision writer's audit and current-state column lists."""
    reason = "already_fixed" if status == "closed" else None
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        previous = connection.execute(
            "SELECT status, close_reason, note FROM finding_triage WHERE occurrence_id = ?",
            (occurrence,),
        ).fetchone()
        if previous != (status, reason, note):
            connection.execute(
                "INSERT INTO finding_decisions "
                "(id, occurrence_id, status, close_reason, note, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), occurrence, status, reason, note, timestamp),
            )
        connection.execute(
            "INSERT INTO finding_triage "
            "(occurrence_id, status, close_reason, note, updated_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(occurrence_id) DO UPDATE SET status = excluded.status, "
            "close_reason = excluded.close_reason, note = excluded.note, "
            "updated_at = excluded.updated_at",
            (occurrence, status, reason, note, timestamp),
        )


@pytest.mark.parametrize("before_upgrade", [False, True])
@pytest.mark.parametrize("change", ["reopen", "rationale", "replay"])
def test_legacy_decisions_do_not_reuse_superseded_fix_evidence(
    tmp_path: Path, before_upgrade: bool, change: str
) -> None:
    state, root, repo = tmp_path / "state", tmp_path / "results", tmp_path / "repository"
    revision = initialize_git_repository(repo)
    before = create_cli_scan(
        state,
        root,
        repo,
        target_revision=revision,
        locations=[{"role": "concrete_implementation", "path": "README.md", "startLine": 1}],
    )
    after = create_cli_scan(state, root, repo, target_revision=revision, finding=False)
    occurrence = compare_scan_pair(state, before, after)["findings"][0]["beforeOccurrenceId"]
    note = "Verified the synthetic fixture."
    record_fix(state, occurrence, revision, note)
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        timestamp = connection.execute(
            "SELECT updated_at FROM finding_triage WHERE occurrence_id = ?", (occurrence,)
        ).fetchone()[0]
        # Equal timestamps and reverse ID order must still follow actual append order.
        connection.execute("UPDATE finding_decisions SET id = 'z-original'")
        if before_upgrade:
            connection.execute("DROP TRIGGER IF EXISTS retain_finding_decision_revision")
            connection.execute("DELETE FROM schema_migrations WHERE version = 90")
    if change == "reopen":
        write_legacy_triage(state, occurrence, "open", None, timestamp)
    elif change == "rationale":
        note = "Changed the closure rationale without revision evidence."
    else:
        # An old no-op writer advances updated_at without appending a decision.
        timestamp = "2099-01-01T00:00:00Z"
    write_legacy_triage(state, occurrence, "closed", note, timestamp)
    result = compare_scan_pair(state, before, after)["findings"][0]
    triage = first_finding(state, before)["triage"]
    if change == "replay":
        assert result["status"] == "resolved"
        assert triage["fixedRevision"] == revision
        assert triage["updatedAt"] == timestamp
    else:
        assert result["status"] == "not_observed"
        assert "fixedRevision" not in triage
        assert "fixedRevision" not in result["beforeTriage"][0]
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        revisions = [
            row[0]
            for row in connection.execute(
                "SELECT fixed_revision FROM finding_decisions ORDER BY rowid"
            )
        ]
        assert revisions == [revision] + [None] * {"reopen": 2, "rationale": 1, "replay": 0}[change]
    # Reasserting the same revision and current note must record fresh evidence.
    rebound = record_fix(state, occurrence, revision, note)
    assert rebound["fixedRevision"] == revision
    assert compare_scan_pair(state, before, after)["findings"][0]["status"] == "resolved"
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        actual = [
            row[0]
            for row in connection.execute(
                "SELECT fixed_revision FROM finding_decisions ORDER BY rowid"
            )
        ]
        assert actual == revisions + ([] if change == "replay" else [revision])


@pytest.mark.parametrize("decision", ["false_positive", "verified_fix", "open"])
def test_reasserted_triage_controls_matched_findings_and_feedback(
    tmp_path: Path, decision: str
) -> None:
    state, root, repo = tmp_path / "state", tmp_path / "results", tmp_path / "repository"
    revision = initialize_git_repository(repo)
    scans = [
        create_cli_scan(
            state, root, repo, target_revision=revision, identity_anchor=f"synthetic-{index}"
        )
        for index in range(2)
    ]
    findings = [first_finding(state, scan) for scan in scans]
    first, second = [finding["occurrenceId"] for finding in findings]
    save_scan_matches(state, *scans, confirmed_match(first, second))
    current = create_cli_scan(state, root, repo, target_revision=revision, finding=False)

    def repository_finding():
        rows = call_workbench(state, "list-global-findings", "--repository", str(repo))["findings"]
        assert len(rows) == 1
        assert rows[0]["occurrenceCount"] == 2
        assert set(rows[0]["matchedFindingIds"]) == {finding["findingId"] for finding in findings}
        return rows[0]

    repository_finding()
    assert [match["occurrenceId"] for match in first_finding(state, scans[0])["matches"]] == [
        second
    ]
    note = "The synthetic finding has been reviewed."
    status = "open" if decision == "open" else "closed"
    reason = "already_fixed" if decision == "verified_fix" else "false_positive"
    args = [] if status == "open" else ["--close-reason", reason, "--note", note]
    evidence = ["--fixed-revision", revision] if decision == "verified_fix" else []
    original = decide(state, first, status, *args, *evidence)
    other_status = "closed" if status == "open" else "open"
    other_args = (
        ["--close-reason", "false_positive", "--note", "The other fixture was reviewed."]
        if other_status == "closed"
        else []
    )
    other = decide(state, second, other_status, *other_args)
    assert repository_finding()["status"] == other_status
    feedback = call_workbench(state, "get-scan-feedback", "--scan-id", current["scanId"])
    assert len(feedback["falsePositives"]) == int(other_status == "closed")
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        audit = connection.execute("SELECT * FROM finding_decisions ORDER BY rowid").fetchall()
        assert len(audit) == 2

    # An older caller can repeat a verified closure without supplying its evidence again.
    replay_args = ["--close-reason", reason] if decision == "verified_fix" else args
    repeated = decide(state, first, status, *replay_args)
    assert repository_finding()["status"] == status
    feedback = call_workbench(state, "get-scan-feedback", "--scan-id", current["scanId"])
    if decision == "false_positive":
        assert len(feedback["falsePositives"]) == 1
        assert feedback["falsePositives"][0]["reason"] == note
        assert feedback["falsePositives"][0]["sourceScanId"] == scans[0]["scanId"]
    else:
        assert feedback["falsePositives"] == []
    assert repeated == {**original, "updatedAt": repeated["updatedAt"]}
    assert repeated["updatedAt"] > other["updatedAt"]
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert (
            connection.execute("SELECT * FROM finding_decisions ORDER BY rowid").fetchall() == audit
        )


@pytest.mark.parametrize("inline_review", [False, True])
def test_verified_revision_applies_only_to_covered_committed_contents(
    tmp_path: Path, inline_review: bool
) -> None:
    state, root, repo = tmp_path / "state", tmp_path / "results", tmp_path / "repository"
    initialize_git_repository(repo)
    (repo / "pages").mkdir()
    (repo / "pages/i.ts").write_text("export const fixture = true;\n")
    subprocess.run(["git", "add", "pages/i.ts"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "Add fixture path"], cwd=repo, check=True)
    original_revision = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()
    primary = {"role": "expected_control", "path": "README.md", "startLine": 1}
    secondary = {"role": "concrete_implementation", "path": "pages/i.ts", "startLine": 2}
    before = create_cli_scan(
        state, root, repo, target_revision=original_revision, locations=[primary, secondary]
    )
    unchanged = create_cli_scan(state, root, repo, target_revision=original_revision, finding=False)
    (repo / "README.md").write_text("updated fixture\n")
    subprocess.run(["git", "commit", "-qam", "Update fixture"], cwd=repo, check=True)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    def scan_revision(**options):
        return create_cli_scan(
            state,
            root,
            repo,
            target_revision=revision,
            finding=False,
            inline_review=inline_review,
            **options,
        )

    corrected = scan_revision()
    excluded = scan_revision(paths=["README.md"])
    deferred = scan_revision(follow_up=True, deferred_path="pages")
    pathless = scan_revision(follow_up=True, deferred_path=None)
    aliases = [
        (
            scan_revision(follow_up=True, deferred_path=path),
            "not_observed" if (repo / path).exists() else "resolved",
        )
        for path in ("readme.md", "PAGES")
    ]
    unrelated = scan_revision(follow_up=True, deferred_path="pages/[id].ts")
    subprocess.run(["git", "replace", revision, original_revision], cwd=repo, check=True)
    subprocess.run(["git", "reset", "--hard", revision], cwd=repo, check=True)
    replacement = scan_revision()
    subprocess.run(["git", "replace", "-d", revision], cwd=repo, check=True)
    subprocess.run(["git", "reset", "--hard", revision], cwd=repo, check=True)
    (repo / "README.md").write_text("local edit\n")
    dirty = scan_revision()
    row = compare_scan_pair(state, before, corrected)["findings"][0]
    assert row["status"] == "not_observed"
    note = "Confirmed the corrected behavior in a regression test."
    record_fix(state, row["beforeOccurrenceId"], revision, note)
    for later, status in (
        (unchanged, "not_observed"),
        (corrected, "resolved"),
        (excluded, "unknown"),
        (deferred, "not_observed"),
        *aliases,
        (pathless, "not_observed"),
        (unrelated, "resolved"),
        (replacement, "not_observed"),
        (dirty, "not_observed"),
    ):
        result = compare_scan_pair(state, before, later)
        finding = result["findings"][0]
        assert finding["path"] == primary["path"]
        assert finding["status"] == status
        assert finding["beforeTriage"] == [
            {
                "occurrenceId": row["beforeOccurrenceId"],
                "status": "closed",
                "closeReason": "already_fixed",
                "fixedRevision": revision,
                "note": note,
            }
        ]


@pytest.mark.parametrize(
    ("affected_path", "whole_repository", "expected"),
    [
        ("generated/handler.py", True, "not_observed"),
        ("generated/handler.py", False, "not_observed"),
        ("README.md", True, "resolved"),
        ("./README.md", False, "resolved"),
    ],
)
def test_resolution_requires_committed_affected_scopes(
    tmp_path: Path, affected_path: str, whole_repository: bool, expected: str
) -> None:
    state, root, repo = tmp_path / "state", tmp_path / "results", tmp_path / "repository"
    initialize_git_repository(repo)
    (repo / ".gitignore").write_text("generated/\n")
    subprocess.run(["git", "add", ".gitignore"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "Ignore generated fixture"], cwd=repo, check=True)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (repo / "generated").mkdir()
    source = repo / "generated/handler.py"
    source.write_text("local fixture before correction\n")
    paths = ["."] if whole_repository else ["README.md", "generated/handler.py"]
    before = create_cli_scan(
        state,
        root,
        repo,
        target_revision=revision,
        paths=paths,
        locations=[{"path": affected_path, "startLine": 1, "role": "sink"}],
    )
    source.write_text("local fixture after correction\n")
    after = create_cli_scan(state, root, repo, target_revision=revision, paths=paths, finding=False)
    occurrence = first_finding(state, before)["occurrenceId"]
    record_fix(
        state, occurrence, revision, "Checked the corrected behavior at the selected revision."
    )
    comparison = compare_scan_pair(state, before, after)
    assert comparison["findings"][0]["status"] == expected


@pytest.mark.parametrize(
    ("prior_path", "reviewed_path", "expected"),
    [
        ("src/extract.py", "README.md", "unknown"),
        ("./README.md", "README.md", "resolved"),
        ("README.md", "./README.md", "resolved"),
        ("README.md", "src/../README.md", "unknown"),
        ("README.md", None, "unknown"),
    ],
)
def test_range_verifies_only_covered_locations(tmp_path, prior_path, reviewed_path, expected):
    draft, diff = _diff_draft(tmp_path, "range")
    before = create_cli_scan(
        draft.state,
        tmp_path / "results",
        tmp_path / "target",
        target_revision=diff["headRevision"],
        locations=[{"path": prior_path, "startLine": 1, "role": "sink"}],
    )
    draft.set_findings()
    inventory = draft.directory / "artifacts" / "02_discovery" / "in_scope_files.txt"
    inventory.parent.mkdir(parents=True, exist_ok=True)
    if reviewed_path is not None:
        inventory.write_text(reviewed_path + "\n")
    draft.run()
    if reviewed_path is None:
        # A legacy seal cannot vouch for an inventory supplied after completion.
        inventory.write_text(prior_path + "\n")
    after = {"scanId": draft.scan_id}
    occurrence = compare_scan_pair(draft.state, before, after)["findings"][0]["beforeOccurrenceId"]
    record_fix(draft.state, occurrence, diff["headRevision"], "Verified locally.")
    assert compare_scan_pair(draft.state, before, after)["findings"][0]["status"] == expected
    if reviewed_path and expected == "unknown":
        inventory.write_text(prior_path + "\n")
        with pytest.raises(SystemExit, match="sealed artifact changed"):
            compare_scan_pair(draft.state, before, after)
