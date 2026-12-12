"""Check cross-scan finding identity, repository counts and checkout availability."""

import hashlib
import json
import sqlite3
from functools import partial
from pathlib import Path

import pytest
import test_workbench_scan_history as producer
from workbench_test_support import (
    call_workbench,
    close_finding,
    create_saved_workspace,
    create_workspace,
    initialize_git_repository,
    run_workbench,
    scan_command,
    set_triage,
    stable_target_id,
    start_delivered_scan,
    update_progress,
    write_completed_contract,
)


def record(state, target, **options):
    scan = producer.create_cli_scan(
        state, state.parent / "results", target, current_timestamps=True, **options
    )
    findings = json.loads(Path(scan["scanDir"], "findings.json").read_text())["findings"]
    return {**scan, "findings": findings}


def test_draft_checkout_availability_resolves_home_but_rejects_relative_paths(
    tmp_path, monkeypatch
):
    state = tmp_path / "state"
    (tmp_path / "repo").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    create_workspace(state, "20000000-0000-4000-8000-000000000000", "--target-path", ".")
    assert call_workbench(state, "list-repositories")["repositories"] == []
    # Older clients registered relative draft paths before validation.
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute(
            "INSERT INTO security_targets (id, current_path, display_name, created_at, updated_at) "
            "SELECT ?, target_path, target_path, created_at, updated_at FROM workspaces",
            (stable_target_id(Path(".")),),
        )
    create_workspace(
        state,
        "20000000-0000-4000-8000-000000000001",
        "--target-path",
        "~/missing/../repo",
        "--scope",
        "missing-directory",
    )
    rows = call_workbench(state, "list-repositories")["repositories"]
    assert {row["targetPath"]: row["checkoutAvailable"] for row in rows} == {
        ".": False,
        "~/missing/../repo": True,
    }


def test_repository_and_global_indexes_keep_scoped_occurrences_and_target_decisions(tmp_path):
    state = tmp_path / "state"
    target = tmp_path / "first-repo"
    (target / "src").mkdir(parents=True)
    other = tmp_path / "second-repo"
    other.mkdir()
    target_id, other_id = stable_target_id(target), stable_target_id(other)
    create_workspace(state, "20000000-0000-4000-8000-000000000000", "--target-path", str(target))
    repositories = partial(call_workbench, state, "list-repositories")
    [draft] = repositories("--status", "not_scanned")["repositories"]
    assert draft == {
        "checkoutAvailable": True,
        "displayName": target.name,
        "latestScan": None,
        "openFindingsCount": 0,
        "scanCount": 0,
        "targetId": target_id,
        "targetPath": str(target.resolve()),
    }
    for status in ("scanned", "open_findings"):
        assert repositories("--status", status)["repositories"] == []
    workspace = create_saved_workspace(state, target)
    started = start_delivered_scan(state, workspace["id"])
    write_completed_contract(
        Path(started["scanDir"]), started["scanId"], target, identity_anchor="shared"
    )
    older = scan_command(state, "complete-scan", started["scanId"])["scan"]
    close_finding(state, older["findings"][0]["occurrenceId"], "false_positive", "Guarded")
    running = start_delivered_scan(state, create_saved_workspace(state, target)["id"])
    repeated = record(state, target, identity_anchor="shared")
    occurrence = repeated["findings"][0]["occurrenceId"]
    scoped = record(state, target, identity_anchor="distinct", paths=["src"])
    separate = record(state, other, identity_anchor="shared")
    update_progress(state, running["scanId"], "--phase", "discovery")
    other.rename(tmp_path / "moved")
    assert repositories("--status", "not_scanned")["repositories"] == []
    assert {
        row["targetId"]: (
            row["scanCount"],
            row["openFindingsCount"],
            row["checkoutAvailable"],
            row["latestScan"]["scanId"],
        )
        for row in repositories()["repositories"]
    } == {target_id: (4, 1, True, scoped["scanId"]), other_id: (1, 1, False, separate["scanId"])}

    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute(
            "UPDATE scans SET updated_at='2000-01-01T00:00:00Z' WHERE id=?", (scoped["scanId"],)
        )
        db.execute(
            "INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,role,sort_order) VALUES (?, 'src/control.py', 10,12,'root_control',1)",
            (occurrence,),
        )
    closed = close_finding(
        state, scoped["findings"][0]["occurrenceId"], "false_positive", "Not reachable"
    )
    rows = run_workbench(state, "list-global-findings")["findings"]
    assert len(rows) == 3
    by_scan = {row["scanId"]: row for row in rows}
    same = by_scan[repeated["scanId"]]
    assert same["targetId"] == target_id
    assert same["targetPath"] == str(target.resolve())
    assert same["occurrenceId"] == occurrence
    assert same["occurrenceCount"] == 2
    assert same["status"] == "closed"
    assert same["locationPath"] == "src/control.py"
    distinct = by_scan[scoped["scanId"]]
    assert distinct["status"] == "closed"
    assert distinct["updatedAt"] == closed["scan"]["findings"][0]["triage"]["updatedAt"]
    independent = by_scan[separate["scanId"]]
    assert independent["targetId"] == other_id
    assert independent["occurrenceCount"] == 1
    assert independent["status"] == "open"


@pytest.fixture
def linked_scans(tmp_path):
    state = tmp_path / "state"
    repository, linked, revision = producer.linked_checkouts(tmp_path)
    return state, repository, linked, partial(record, state, target_revision=revision)


def match(state, before, after):
    [source] = before["findings"]
    [destination] = after["findings"]
    pair = producer.confirmed_match(source["occurrenceId"], destination["occurrenceId"])
    result = producer.save_scan_matches(state, before, after, pair)
    assert result["summary"]["persisting"] == 1


def dismiss(state, scan):
    [finding] = scan["findings"]
    close_finding(state, finding["occurrenceId"], "false_positive", "Guarded")


def indexed_status(state, repository=None, *, status=None):
    args = []
    if repository is not None:
        args.extend(("--repository", str(repository)))
    if status is not None:
        args.extend(("--status", status))
    rows = call_workbench(state, "list-global-findings", *args)["findings"]
    groups = {tuple(row["knownScanIds"]): row["status"] for row in rows}
    assert len(groups) == len(rows)
    return groups


def test_legacy_linked_comparison_keeps_unbound_triage_target_local(linked_scans):
    state, repository, linked, record = linked_scans
    first = record(repository)
    later = record(linked)
    for scan in (first, later):
        producer.clear_scan_generation(state, scan)
    dismiss(state, first)
    expected = {(first["scanId"],): "closed", (later["scanId"],): "open"}
    assert indexed_status(state) == expected
    match(state, first, later)
    record(repository, finding=False)
    record(linked, finding=False)
    assert indexed_status(state) == expected
    assert indexed_status(state, linked) == {(later["scanId"],): "open"}


@pytest.mark.cross_platform
def test_linked_renames_carry_review_decisions_until_reopened(linked_scans):
    state, repository, linked, scan_with = linked_scans
    reasons = ("false_positive", "wont_fix", "already_fixed")

    def record(target, name):
        anchors = [f"{name}-{reason}" for reason in reasons]
        scan = scan_with(
            target,
            identity_anchor=anchors[0],
            extra_anchors=tuple(anchors[1:]),
        )
        findings = scan["findings"]
        return scan, {
            item["identity"]["anchor"].removeprefix(name + "-"): item for item in findings
        }

    first, original = record(repository, "original")
    for reason in reasons:
        close_finding(state, original[reason]["occurrenceId"], reason, "Checked original guard.")
    middle, renamed = record(linked, "renamed")
    last, current = record(repository, "current")
    for before, after, old, new in [
        (first, middle, original, renamed),
        (middle, last, renamed, current),
    ]:
        producer.save_scan_matches(
            state,
            before,
            after,
            *(
                producer.confirmed_match(old[reason]["occurrenceId"], new[reason]["occurrenceId"])
                for reason in reasons
            ),
        )

    def findings(*filters):
        return call_workbench(state, "list-global-findings", "--repository", str(linked), *filters)[
            "findings"
        ]

    def feedback():
        return scan_command(state, "get-scan-feedback", middle["scanId"])["falsePositives"]

    representatives = {row["findingId"]: row for row in findings()}
    assert set(representatives) == {item["findingId"] for item in current.values()}
    oldest = first["lifecycle"]["startedAt"]
    for reason in reasons:
        row = representatives[current[reason]["findingId"]]
        assert row["status"] == ("open" if reason == "already_fixed" else "closed")
        assert row["knownSince"] == oldest
        assert row["knownScanIds"] == [first["scanId"], middle["scanId"], last["scanId"]]
        assert row["confirmedInLatestScan"] is True
        assert row["occurrenceCount"] == 3
        assert set(row["matchedFindingIds"]) == {
            versions[reason]["findingId"] for versions in [original, renamed, current]
        }

    def by_digest(row):
        digest = hashlib.sha256(row["findingId"].encode()).hexdigest()
        return findings("--finding-id-sha256", digest)

    latest = current["false_positive"]
    assert by_digest(latest) == [representatives[latest["findingId"]]]
    assert by_digest(original["false_positive"]) == []

    [dismissed] = feedback()
    assert dismissed["findingId"] == original["false_positive"]["findingId"]
    assert dismissed["sourceScanId"] == first["scanId"]
    assert dismissed["reason"] == "Checked original guard."

    set_triage(state, current["false_positive"]["occurrenceId"], "open")
    assert feedback() == []
    assert {row["findingId"] for row in findings() if row["status"] == "closed"} == {
        current["wont_fix"]["findingId"]
    }


@pytest.mark.parametrize("legacy", [False, True])
def test_matched_recurrence_only_carries_bound_decisions_to_linked_checkout(linked_scans, legacy):
    state, repository, linked, scan = linked_scans
    first = scan(repository)
    if legacy:
        producer.clear_scan_generation(state, first)
    dismiss(state, first)
    current = scan(repository)
    later = scan(linked)
    other = repository.parent / "other"
    separate = record(state, other, target_revision=initialize_git_repository(other))
    initial, repeated = first["scanId"], current["scanId"]
    neighbor, independent = later["scanId"], separate["scanId"]
    for item in current, later:
        assert producer.first_finding(state, item)["triage"]["status"] == "open"
    assert indexed_status(state) == {
        (initial, repeated): "closed",
        (neighbor,): "open",
        (independent,): "open",
    }
    match(state, current, later)
    assert indexed_status(state, repository) == {(initial, repeated, neighbor): "closed"}
    if legacy:
        assert indexed_status(state) == {
            (initial,): "closed",
            (repeated, neighbor): "open",
            (independent,): "open",
        }
        assert indexed_status(state, linked) == {(repeated, neighbor): "open"}
        assert indexed_status(state, status="open") == {
            (repeated, neighbor): "open",
            (independent,): "open",
        }
    else:
        assert indexed_status(state) == {
            (initial, repeated, neighbor): "closed",
            (independent,): "open",
        }
        assert indexed_status(state, linked) == {(initial, repeated, neighbor): "closed"}
        assert indexed_status(state, status="open") == {(independent,): "open"}


def test_saved_legacy_alias_survives_current_linked_match(linked_scans):
    state, repo, linked, record = linked_scans
    first = record(repo, identity_anchor="old")
    producer.clear_scan_generation(state, first)
    dismiss(state, first)
    second = record(repo, identity_anchor="renamed")
    producer.clear_scan_generation(state, second)
    original, renamed = first["scanId"], second["scanId"]
    assert indexed_status(state) == {(original,): "closed", (renamed,): "open"}
    match(state, first, second)
    current = record(repo, identity_anchor="renamed")
    later = record(linked, identity_anchor="renamed")
    repeated, neighbor = current["scanId"], later["scanId"]
    assert indexed_status(state) == {(original, renamed, repeated): "closed", (neighbor,): "open"}
    match(state, current, later)
    assert indexed_status(state) == {(original, renamed): "closed", (repeated, neighbor): "open"}
    assert indexed_status(state, repo) == {(original, renamed, repeated, neighbor): "closed"}
    assert indexed_status(state, linked) == {(repeated, neighbor): "open"}

    producer.save_scan_matches(state, first, second)
    assert indexed_status(state) == {
        (original,): "closed",
        (renamed,): "open",
        (repeated, neighbor): "open",
    }
    assert indexed_status(state, repo) == {
        (original,): "closed",
        (renamed, repeated, neighbor): "open",
    }
    assert indexed_status(state, linked) == {(repeated, neighbor): "open"}
