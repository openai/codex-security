"""Check cross-scan finding identity, repository counts and checkout availability."""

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
    get_scan,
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
    } == {target_id: (4, 2, True, scoped["scanId"]), other_id: (1, 1, False, separate["scanId"])}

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
    assert same["status"] == "open"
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


def match(state, before, after, outcome="persisting"):
    [source] = before["findings"]
    [destination] = after["findings"]
    pair = producer.confirmed_match(source["occurrenceId"], destination["occurrenceId"])
    result = producer.save_scan_matches(state, before, after, pair)
    assert result["summary"][outcome] == 1


def clear_decision_order(state):
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE finding_decisions SET admission_sequence=NULL, scan_sequence=NULL")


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
    match(state, first, later, "reopened")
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
    clear_decision_order(state)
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

    def findings():
        return call_workbench(state, "list-global-findings", "--repository", str(linked))[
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
    clear_decision_order(state)
    current = scan(repository)
    later = scan(linked)
    other = repository.parent / "other"
    separate = record(state, other, target_revision=initialize_git_repository(other))
    initial, repeated = first["scanId"], current["scanId"]
    neighbor, independent = later["scanId"], separate["scanId"]
    assert producer.first_finding(state, current)["triage"]["status"] == "closed"
    assert producer.first_finding(state, later)["triage"]["status"] == "open"
    assert indexed_status(state) == {
        (initial, repeated): "closed",
        (neighbor,): "open",
        (independent,): "open",
    }
    match(state, current, later, "reopened" if legacy else "persisting")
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
    clear_decision_order(state)
    second = record(repo, identity_anchor="renamed")
    producer.clear_scan_generation(state, second)
    original, renamed = first["scanId"], second["scanId"]
    assert indexed_status(state) == {(original,): "closed", (renamed,): "open"}
    match(state, first, second)
    current = record(repo, identity_anchor="renamed")
    later = record(linked, identity_anchor="renamed")
    repeated, neighbor = current["scanId"], later["scanId"]
    assert indexed_status(state) == {(original, renamed, repeated): "closed", (neighbor,): "open"}
    match(state, current, later, "reopened")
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


@pytest.mark.parametrize("legacy", (False, True))
@pytest.mark.parametrize("same_target", (False, True))
def test_native_completion_reopens_same_target_recurrence_without_matching(
    tmp_path: Path, legacy: bool, same_target: bool
) -> None:
    state = tmp_path / "state"
    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    record_scan = partial(
        producer.create_cli_scan, state, tmp_path / "results", identity_anchor="same-stable-finding"
    )
    first = record_scan(repository, target_revision=revision)
    first = get_scan(state, first["scanId"])["scan"]
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert (
            connection.execute(
                "SELECT repository_generation FROM scans WHERE id = ?", (first["scanId"],)
            ).fetchone()[0]
            is not None
        )
        if legacy:
            connection.execute(
                "UPDATE scans SET repository_generation = NULL WHERE id = ?",
                (first["scanId"],),
            )
    close_finding(
        state,
        str(first["findings"][0]["occurrenceId"]),
        "false_positive",
        "Synthetic checked guard.",
    )
    next_target = repository
    if not same_target:
        next_target = tmp_path / "other"
        revision = initialize_git_repository(next_target)
    record_scan(next_target, target_revision=revision)
    findings = run_workbench(state, "list-global-findings")["findings"]
    assert len(findings) == (1 if same_target else 2)
    current = next(row for row in findings if row["targetId"] == stable_target_id(next_target))
    assert current["status"] == "open"
    assert current["occurrenceCount"] == (2 if same_target else 1)
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert connection.execute("SELECT COUNT(*) FROM scan_comparison_matches").fetchone() == (0,)


def test_global_findings_apply_pagination_to_historical_findings(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    historical_target = tmp_path / "historical-repo"
    first_active_target = tmp_path / "first-active-repo"
    second_active_target = tmp_path / "second-active-repo"
    for target in (historical_target, first_active_target, second_active_target):
        target.mkdir()

    historical = record(state_dir, historical_target, identity_anchor="historical-finding")
    record(
        state_dir,
        historical_target,
        identity_anchor="incomplete-follow-up",
        finding=False,
        follow_up=True,
    )
    first_active = record(state_dir, first_active_target, identity_anchor="first-active-finding")
    second_active = record(state_dir, second_active_target, identity_anchor="second-active-finding")

    first_page = run_workbench(state_dir, "list-global-findings", "--limit", "1")
    second_page = run_workbench(state_dir, "list-global-findings", "--limit", "1", "--offset", "1")
    third_page = run_workbench(state_dir, "list-global-findings", "--limit", "1", "--offset", "2")

    assert first_page["nextOffset"] == 1
    assert second_page["nextOffset"] == 2
    assert third_page["nextOffset"] is None
    assert {
        first_page["findings"][0]["scanId"],
        second_page["findings"][0]["scanId"],
        third_page["findings"][0]["scanId"],
    } == {
        historical["scanId"],
        first_active["scanId"],
        second_active["scanId"],
    }


@pytest.mark.parametrize("legacy", [False, True])
def test_repository_index_excludes_previous_checkout_owner(tmp_path: Path, legacy: bool) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "repo"
    target.mkdir()
    original = record(state_dir, target, identity_anchor="original-finding")
    if legacy:
        with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
            connection.execute(
                "UPDATE scans SET target_device = NULL, target_inode = NULL WHERE id = ?",
                (original["scanId"],),
            )
    previous = record(state_dir, target, identity_anchor="previous-finding")
    other_target = tmp_path / "other-repo"
    other_target.mkdir()
    other = record(state_dir, other_target, identity_anchor="other-finding")
    before = run_workbench(state_dir, "list-repositories")["repositories"]
    before_by_target = {repository["targetId"]: repository for repository in before}
    assert before_by_target[stable_target_id(target)]["latestScan"]["scanId"] == previous["scanId"]
    assert before_by_target[stable_target_id(target)]["scanCount"] == 2

    target.rename(tmp_path / "previous-checkout")
    target.mkdir()
    remaining = run_workbench(state_dir, "list-repositories")["repositories"]
    assert len(remaining) == 2
    replacement = next(r for r in remaining if r["targetId"] == stable_target_id(target))
    assert (
        replacement["latestScan"],
        replacement["scanCount"],
        replacement["openFindingsCount"],
    ) == (None, 0, 0)
    assert remaining[0]["latestScan"]["scanId"] == other["scanId"]
    assert remaining[0]["scanCount"] == 1
    assert remaining[0]["openFindingsCount"] == 1
    assert run_workbench(state_dir, "list-repositories", "--status", "not_scanned")[
        "repositories"
    ] == [replacement]
    assert run_workbench(state_dir, "list-repositories", "--status", "scanned")["repositories"] == [
        remaining[0]
    ]

    # Modern registration rejects a different owner at a saved path.
    # Restore the saved checkout to verify that the persisted history remains available.
    target.rmdir()
    (tmp_path / "previous-checkout").rename(target)
    restored = run_workbench(state_dir, "list-repositories")["repositories"]
    original_target = next(row for row in restored if row["targetId"] == stable_target_id(target))
    assert original_target["latestScan"]["scanId"] == previous["scanId"]
    assert original_target["scanCount"] == 2


def test_repository_index_preserves_unclaimed_legacy_scan(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "repo"
    target.mkdir()
    legacy = record(state_dir, target, identity_anchor="legacy-finding")
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute("UPDATE scans SET target_device = NULL, target_inode = NULL")
    for checkout_available in (True, False):
        if not checkout_available:
            target.rename(tmp_path / "unavailable-checkout")
        repositories = run_workbench(state_dir, "list-repositories")["repositories"]
        assert len(repositories) == 1
        assert repositories[0]["checkoutAvailable"] is checkout_available
        assert repositories[0]["latestScan"]["scanId"] == legacy["scanId"]
        assert repositories[0]["scanCount"] == 1
        assert repositories[0]["openFindingsCount"] == 1
