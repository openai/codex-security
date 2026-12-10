"""Check repository matching and finding relationships across legacy, linked, and unlinked scan records."""

from __future__ import annotations

import json
import sqlite3
from argparse import Namespace
from pathlib import Path

import pytest

# These queries moved out of the bundled SDK tests; keep exercising native SQLite on all three OSes.
pytestmark = pytest.mark.cross_platform

NOW = "2026-01-01T00:00:00Z"


def add_scan(db, scan_id, repository: Path, *, target_id=None, started_at=NOW, completed_at=None):
    if target_id is not None:
        db.execute(
            "INSERT INTO security_targets (id, current_path, display_name, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
            (target_id, str(repository), repository.name, NOW, NOW),
        )
    db.execute(
        "INSERT INTO workspaces (id, target_id, created_at, updated_at) VALUES (?, ?, ?, ?)",
        (scan_id, target_id, NOW, NOW),
    )
    db.execute(
        "INSERT INTO scans (id, workspace_id, target_id, target_path, target_revision, scope, "
        "mode, scan_dir, status, phase, started_at, completed_at, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, 'unversioned', '.', 'standard', ?, 'complete', 'reporting', ?, ?, ?, ?)",
        (
            scan_id,
            scan_id,
            target_id,
            str(repository),
            str(repository / scan_id),
            started_at,
            completed_at,
            NOW,
            NOW,
        ),
    )


def add_occurrence(db, scan_id, occurrence_id, *, finding_id=None, severity="high", path=None):
    finding_id = finding_id or occurrence_id
    db.execute(
        "INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at) "
        "VALUES (?, ?, 'synthetic-control', ?, ?, ?) ON CONFLICT (id) DO NOTHING",
        (finding_id, finding_id, finding_id, NOW, NOW),
    )
    db.execute(
        "INSERT INTO finding_occurrences (id, finding_id, scan_id, title, summary, severity, "
        "confidence, remediation, details_json, created_at) VALUES (?, ?, ?, ?, 'summary', ?, "
        "'high', 'fix', '{}', ?)",
        (occurrence_id, finding_id, scan_id, occurrence_id, severity, NOW),
    )
    if path is not None:
        db.execute(
            "INSERT INTO finding_locations (occurrence_id, relative_path, start_line, end_line, role, "
            "sort_order) VALUES (?, ?, 1, 1, 'root_control', 0)",
            (occurrence_id, path),
        )


def cache_comparison(db, before, after, payload=None):
    db.execute(
        "INSERT INTO scan_comparisons (before_scan_id, after_scan_id, result_json, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?) ON CONFLICT (before_scan_id, after_scan_id) DO NOTHING",
        (before, after, '{"matches":[],"uncertain":[]}', NOW, NOW),
    )
    if payload is not None:
        db.execute(
            "UPDATE scan_comparisons SET result_json = ? WHERE before_scan_id = ? AND after_scan_id = ?",
            (json.dumps(payload), before, after),
        )


def link(db, previous, current, reason="Confirmed link."):
    before, after = [
        db.execute(
            "SELECT scan_id FROM finding_occurrences WHERE id = ?", (occurrence,)
        ).fetchone()[0]
        for occurrence in (previous, current)
    ]
    cache_comparison(db, before, after)
    db.execute(
        "INSERT INTO scan_comparison_matches "
        "(before_scan_id, after_scan_id, before_occurrence_id, after_occurrence_id, reason) "
        "VALUES (?, ?, ?, ?, ?)",
        (before, after, previous, current, reason),
    )


def test_legacy_matching_inputs_only_include_prior_links_from_the_selected_checkout(
    workbench_api, workbench_db, tmp_path, monkeypatch
):
    db = workbench_db
    selected = tmp_path / "selected"
    other = tmp_path / "other"
    selected.mkdir()
    other.mkdir()
    for scan, repository in [
        ("foreign-a", other),
        ("foreign-b", other),
        ("uncompared", other),
        ("empty-a", other),
        ("empty-b", other),
        ("selected-one", selected),
        ("selected-two", selected),
        ("selected-three", selected),
        ("selected-four", selected),
    ]:
        add_scan(
            db,
            scan,
            repository,
            started_at="2026-02-01T00:00:00Z"
            if scan == "selected-three"
            else "2026-03-01T00:00:00Z"
            if scan == "selected-four"
            else NOW,
        )
        add_occurrence(db, scan, scan)
    for before, after in [
        ("foreign-a", "foreign-b"),
        ("selected-one", "selected-two"),
        ("selected-two", "selected-three"),
        ("selected-three", "selected-four"),
    ]:
        link(db, before, after)
    cache_comparison(db, "empty-a", "empty-b")
    history = workbench_api["scan_history"]
    checked = []
    same_repository = history._same_registered_repository

    def record(connection, before, after, **kwargs):
        checked.append(before["id"])
        return same_repository(connection, before, after, **kwargs)

    monkeypatch.setattr(history, "_same_registered_repository", record)
    result = history.compare_scans(
        db,
        Namespace(before_scan_id="selected-two", after_scan_id="selected-three"),
        require_scan=workbench_api["require_scan"],
        finding_triage=workbench_api["scan_finding_triage"],
        read_coverage=lambda _: {},
        include_matching_inputs="always",
    )
    assert "uncompared" not in checked
    assert {"empty-a", "empty-b"}.isdisjoint(checked)
    assert {"foreign-a", "foreign-b"} <= set(checked)
    inputs = result["matchingInputs"]
    assert inputs["knownFindingGroups"] == [["selected-one", "selected-two"]]
    assert [row["occurrenceId"] for row in inputs["before"]] == ["selected-two"]
    assert [row["occurrenceId"] for row in inputs["after"]] == ["selected-three"]


@pytest.mark.parametrize("before_version", [31, 33, 40])
def test_comparison_migration_preserves_indexed_relations_in_both_directions(
    workbench_api, tmp_path, before_version
):
    from test_workbench_setup_and_migrations import apply_migrations, historical_database

    # The comparison preview used slot 33, which later belonged to standalone findings.
    extra = ((33, *workbench_api["MIGRATIONS"][39][1:]),) if before_version == 33 else ()
    details = '{"source":"review"}' if before_version == 40 else None
    with historical_database(before_version, extra) as db:
        db.execute("PRAGMA foreign_keys=ON")
        for scan in ("before", "after"):
            add_scan(db, scan, tmp_path, target_id="target")
            add_occurrence(db, scan, scan)
        cache_comparison(
            db,
            "before",
            "after",
            {
                "related": [
                    {
                        "beforeOccurrenceId": "before",
                        "afterOccurrenceId": "after",
                        "reason": "Distinct",
                    }
                ]
            },
        )
        if details:
            db.execute("UPDATE findings SET details_json=? WHERE id='before'", (details,))
        apply_migrations(db)
        apply_migrations(db)
        assert (
            db.execute("SELECT details_json FROM findings WHERE id='before'").fetchone()[0]
            == details
        )
        db.execute("SELECT 1 FROM finding_embeddings")
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []

        relations = workbench_api["scan_history"].finding_relations
        sql = []
        db.set_trace_callback(sql.append)
        assert relations(db, "before", ["before"])["before"][0]["occurrenceId"] == "after"
        db.set_trace_callback(None)
        assert relations(db, "after", ["after"])["after"][0]["reason"] == "Distinct"
        # Each lookup must stay indexed as the comparison history grows.
        plan = [row["detail"] for query in sql for row in db.execute("EXPLAIN QUERY PLAN " + query)]
        for key in ("before_scan_id", "after_scan_id", "finding_id"):
            assert any(f"{key}=?" in step and "AUTOMATIC" not in step for step in plan), plan


def test_legacy_comparison_skips_git_when_a_checkout_is_missing(
    workbench_api, workbench_db, tmp_path, monkeypatch
):
    history = workbench_api["scan_history"]
    missing = tmp_path / "missing"
    for scan, path in (("first", missing), ("second", missing), ("third", tmp_path)):
        add_scan(workbench_db, scan, path)
    first, second, third = workbench_db.execute("SELECT * FROM scans ORDER BY id")

    def unexpected(*args):
        pytest.fail("A missing checkout cannot supply a Git identity.")

    monkeypatch.setattr(history, "same_repository_worktree", unexpected)
    monkeypatch.setattr(history, "repository_relative_path", unexpected)
    assert history._same_repository(workbench_db, first, second)
    assert not history._same_repository(workbench_db, first, third)
    assert not history._same_repository(workbench_db, third, first)


def test_invalid_comparison_preserves_saved_groups_and_related_pairs(
    workbench_db, workbench_api, tmp_path
):
    db = workbench_db
    for scan, occurrences in [
        ("scan-before", ("a1", "a2", "b", "c")),
        ("scan-after", ("x1", "x2", "y", "z")),
    ]:
        add_scan(db, scan, tmp_path, target_id="target")
        for occurrence in occurrences:
            add_occurrence(db, scan, occurrence, path="src/covered.py")
    db.commit()

    def pair(before, after):
        return {
            "beforeOccurrenceId": before,
            "afterOccurrenceId": after,
            "reason": "Separate controls.",
        }

    def group(before, after):
        return {
            "beforeOccurrenceIds": before,
            "afterOccurrenceIds": after,
            "confidence": "high",
            "reason": "Same control.",
        }

    def save(payload):
        return workbench_api["scan_history"].save_scan_comparison(
            db,
            Namespace(
                before_scan_id="scan-before",
                after_scan_id="scan-after",
                matches_json=json.dumps(payload),
            ),
            now=lambda: NOW,
            require_scan=workbench_api["require_scan"],
            finding_triage=workbench_api["scan_finding_triage"],
            read_coverage=lambda _: {
                "includePaths": ["src"],
                "excludePaths": [],
                "explicitExclusions": [],
            },
        )

    def snapshot():
        return (
            db.execute("SELECT result_json FROM scan_comparisons").fetchone()[0],
            db.execute(
                "SELECT * FROM scan_comparison_matches ORDER BY before_occurrence_id, after_occurrence_id"
            ).fetchall(),
        )

    matches = [group(["a1", "a2"], ["x1", "x2"]), group(["b"], ["y"])]
    payload = {"matches": matches, "uncertain": [], "related": [pair("a2", "y"), pair("c", "z")]}
    saved = save(payload)
    assert saved["summary"] == {
        "new": 1,
        "persisting": 2,
        "not_observed": 1,
        "reopened": 0,
        "resolved": 0,
        "unknown": 0,
    }
    assert [(p["beforeOccurrenceId"], p["afterOccurrenceId"]) for p in saved["related"]] == [
        ("a2", "y"),
        ("c", "z"),
    ]
    original = snapshot()
    assert json.loads(original[0]) == payload
    assert [(r["before_occurrence_id"], r["after_occurrence_id"]) for r in original[1]] == [
        ("a1", "x1"),
        ("a1", "x2"),
        ("a2", "x1"),
        ("a2", "x2"),
        ("b", "y"),
    ]
    for field, values, error in [
        ("related", [pair("a2", "x2")], "Related"),
        ("related", [pair("b", "y")], "Related"),
        ("related", [pair("a2", "y"), pair("a2", "y")], "Related"),
        ("related", [pair("outside", "z")], "Related"),
        ("uncertain", [pair("c", "z")], "Related"),
        ("uncertain", [pair("a1", "z")], "Uncertain"),
        ("uncertain", [pair("c", "y")], "Uncertain"),
        ("matches", [group(["b"], ["outside"])], "distinct scan findings"),
        ("matches", [matches[0], group(["b", "a1"], ["y"])], "distinct scan findings"),
    ]:
        with pytest.raises(SystemExit, match=error):
            save({**payload, field: values})
        assert snapshot() == original, (field, values)


def test_cached_group_status_follows_coverage_uncertainty_and_confirmed_links(
    workbench_db, workbench_api, tmp_path
):
    db = workbench_db
    for scan, occurrences in [
        ("scan-before", ("a1", "a2")),
        ("scan-after", ("b1", "b2")),
        ("scan-later", ("c1", "c2")),
        ("scan-latest", ("d1",)),
    ]:
        add_scan(db, scan, tmp_path, target_id="target")
        for occurrence in occurrences:
            add_occurrence(
                db,
                scan,
                occurrence,
                severity="low" if occurrence.endswith("1") else "high",
                path="src/excluded.py" if occurrence == "a1" else "src/covered.py",
            )
    for before, after in [("a1", "c1"), ("a2", "c1"), ("b1", "c2"), ("b2", "c2")]:
        link(db, before, after)
    payload = {
        "matches": [],
        "uncertain": [
            {"beforeOccurrenceId": "a1", "afterOccurrenceId": "b1", "reason": "Uncertain."}
        ],
        "related": [{"beforeOccurrenceId": "a2", "afterOccurrenceId": "b2", "reason": "Separate."}],
    }
    coverage = {
        "includePaths": ["src"],
        "excludePaths": ["src/excluded.py"],
        "explicitExclusions": [],
    }

    def compare():
        return workbench_api["scan_history"].compare_scans(
            db,
            Namespace(before_scan_id="scan-before", after_scan_id="scan-after"),
            require_scan=workbench_api["require_scan"],
            finding_triage=workbench_api["scan_finding_triage"],
            read_coverage=lambda _: coverage,
            require_matches=True,
        )

    def counts(comparison):
        return {status: n for status, n in comparison["summary"].items() if n}

    cache_comparison(db, "scan-before", "scan-after", payload)
    uncertain = compare()
    assert counts(uncertain) == {"unknown": 2}
    previous, current = uncertain["findings"]
    assert previous["beforeOccurrenceIds"] == ["a1", "a2"]
    assert current["afterOccurrenceIds"] == ["b1", "b2"]
    assert (previous["findingId"], previous["severity"], current["findingId"]) == (
        "a2",
        "high",
        "b2",
    )
    assert all(
        f["status"] == "unknown" and f["reason"] == "Uncertain." for f in (previous, current)
    )

    payload["uncertain"] = []
    cache_comparison(db, "scan-before", "scan-after", payload)
    assert counts(compare()) == {"new": 1, "unknown": 1}
    # Exclude paths are literal even when the same text would match as a pattern.
    coverage["excludePaths"] = ["src/exclude[d].py"]
    assert counts(compare()) == {"new": 1, "not_observed": 1}
    coverage["excludePaths"] = []
    coverage["explicitExclusions"] = [{"pattern": "src/exclude[d].py"}]
    assert counts(compare()) == {"new": 1, "unknown": 1}
    coverage["explicitExclusions"] = []
    unlinked = compare()
    assert counts(unlinked) == {"new": 1, "not_observed": 1}

    db.execute(
        "INSERT INTO finding_triage (occurrence_id, status, close_reason, updated_at) VALUES ('a1', 'closed', 'already_fixed', ?)",
        (NOW,),
    )
    db.execute(
        "INSERT INTO finding_decisions (id, occurrence_id, status, close_reason, created_at, admission_sequence) "
        "SELECT 'decision', 'a1', 'closed', 'already_fixed', ?, sequence FROM scan_admissions WHERE scan_id='scan-before'",
        (NOW,),
    )
    unlinked_after_decision = compare()
    assert counts(unlinked_after_decision) == {"new": 1, "resolved": 1}
    link(db, "c1", "d1")
    link(db, "c2", "d1")
    linked = compare()
    assert counts(linked) == {"reopened": 1}
    (reopened,) = linked["findings"]
    assert reopened["status"] == "reopened"
    assert isinstance(reopened["matchReason"], str) and reopened["matchReason"]
    assert reopened["beforeOccurrenceIds"] == ["a1", "a2"]
    assert reopened["afterOccurrenceIds"] == ["b1", "b2"]
    assert "related" not in linked
    stored = db.execute(
        "SELECT result_json FROM scan_comparisons WHERE before_scan_id='scan-before' AND after_scan_id='scan-after'"
    ).fetchone()[0]
    assert json.loads(stored) == payload

    db.execute("DELETE FROM scan_comparison_matches WHERE after_scan_id='scan-latest'")
    assert compare() == unlinked_after_decision


def test_matching_reuses_repository_membership_for_repeated_scans(
    workbench_api, workbench_db, tmp_path, monkeypatch
):
    history = workbench_api["scan_history"]
    repository = tmp_path / "current"
    previous_path = tmp_path / "previous"
    add_scan(workbench_db, "current", repository, target_id="selected")
    add_scan(workbench_db, "moved", previous_path, target_id="selected")
    add_scan(workbench_db, "legacy-current", repository)
    add_scan(workbench_db, "legacy-previous", previous_path)
    add_scan(workbench_db, "another-legacy-previous", previous_path)
    add_scan(workbench_db, "clone", tmp_path / "clone")
    import workbench_target_state as target_state

    inspect = target_state._inspect_repository_target
    probes = []

    def tracked_inspect(connection, target_id, path, *args, **kwargs):
        probes.append((target_id, path))
        return inspect(connection, target_id, path, *args, **kwargs)

    monkeypatch.setattr(target_state, "_inspect_repository_target", tracked_inspect)
    selected = []
    history.list_unmatched_scan_pairs(
        workbench_db,
        Namespace(repository=str(repository), force=False),
        backfill_finding_details=lambda _, scan: selected.append(scan["id"]),
        read_coverage=lambda _: {},
    )
    assert sorted(selected) == ["current", "moved"]
    assert probes == [("selected", str(repository))]


def test_automatic_matching_uses_completion_order(workbench_api, workbench_db, tmp_path):
    history = workbench_api["scan_history"]
    db = workbench_db
    for index in range(3):
        scan = f"scan-{index}"
        add_scan(db, scan, tmp_path, target_id="target", started_at=f"2026-08-01T0{index}:00:00Z")
        add_occurrence(db, scan, scan)
        db.execute(
            "UPDATE scans SET completed_at = ? WHERE id = ?",
            (f"2026-08-01T0{index + 3}:00:00Z", scan),
        )

    def planned(focus=None):
        result = history.list_unmatched_scan_pairs(
            db,
            Namespace(repository=str(tmp_path), force=False, after_scan_id=focus),
            backfill_finding_details=lambda *_: None,
            read_coverage=lambda _: {},
        )
        return [
            (before["scanId"], batch["afterScanId"])
            for batch in result["batches"]
            for before in batch["beforeScans"]
        ], result["skippedPairs"]

    db.execute(
        "UPDATE scans SET status = 'running', completed_at = NULL, completion_sequence = NULL WHERE id = 'scan-0'"
    )
    assert planned("scan-2") == ([("scan-1", "scan-2")], 0)
    db.execute(
        "UPDATE scans SET status = 'complete', completed_at = '2026-08-01T06:00:00Z' WHERE id = 'scan-0'"
    )
    assert planned("scan-0") == ([("scan-1", "scan-0"), ("scan-2", "scan-0")], 0)
    assert planned("scan-2") == ([("scan-1", "scan-2")], 0)
    assert planned("scan-1") == ([], 0)

    cache_comparison(db, "scan-2", "scan-0")
    assert planned("scan-0") == ([("scan-1", "scan-0")], 1)
    assert planned() == ([("scan-0", "scan-1"), ("scan-1", "scan-2")], 1)
    db.execute("DELETE FROM scan_comparisons")
    db.execute(
        "UPDATE scans SET completion_sequence = NULL, completed_at = CASE id WHEN 'scan-0' THEN NULL "
        "WHEN 'scan-1' THEN '2026-08-01T05:00:00+01:00' ELSE '2026-08-01T04:00:00Z' END"
    )
    assert planned("scan-0") == ([], 0)
    assert planned("scan-1") == ([("scan-0", "scan-1")], 0)
    assert planned("scan-2") == ([("scan-0", "scan-2"), ("scan-1", "scan-2")], 0)


def test_matching_applies_saved_links_once_when_both_scans_are_visible(
    workbench_api, workbench_db, tmp_path, monkeypatch
):
    history = workbench_api["scan_history"]
    db = workbench_db
    for scan in "abcdef":
        add_scan(db, scan, tmp_path, target_id="target")
        add_occurrence(db, scan, scan)
    link(db, "b", "a")
    link(db, "d", "b")
    link(db, "d", "f")

    applied = []
    original = history._finding_aliases

    def record(links, *args):
        pairs = list(links)
        applied.extend(pairs)
        return original(pairs, *args)

    monkeypatch.setattr(history, "_finding_aliases", record)
    plan = history.list_unmatched_scan_pairs(
        db,
        Namespace(repository=str(tmp_path), force=False),
        backfill_finding_details=lambda *_: None,
        read_coverage=lambda _: {},
    )
    assert [(batch["afterScanId"], batch["knownFindingGroups"]) for batch in plan["batches"]] == [
        ("c", [["a", "b"]]),
        ("d", [["a", "b", "d"]]),
        ("e", [["a", "b", "d"]]),
        ("f", [["a", "b", "d", "f"]]),
    ]
    assert applied == [("b", "a"), ("d", "b"), ("d", "f")]

    requested = []
    saved_links = history._saved_finding_links

    def record_scope(connection, ids):
        requested.append(ids)
        return saved_links(connection, ids)

    monkeypatch.setattr(history, "_saved_finding_links", record_scope)
    focused = history.list_unmatched_scan_pairs(
        db,
        Namespace(repository=str(tmp_path), force=False, after_scan_id="d"),
        backfill_finding_details=lambda *_: None,
        read_coverage=lambda _: {},
    )
    assert focused["batches"] == [plan["batches"][1]]
    assert requested == [set("abcd")]


def test_matching_reads_each_scan_once_and_skips_cached_links(
    workbench_api, workbench_db, tmp_path, monkeypatch
):
    history = workbench_api["scan_history"]
    db = workbench_db
    repository = tmp_path / "repository"
    for index in range(3):
        scan = f"scan-{index}"
        add_scan(db, scan, repository, target_id="target", started_at=f"2026-01-01T00:00:0{index}Z")
        add_occurrence(db, scan, scan)
    queries = []
    backfilled = []
    db.set_trace_callback(queries.append)

    def pending(*, force=False, coverage=lambda _: {}):
        return history.list_unmatched_scan_pairs(
            db,
            Namespace(repository=str(repository), force=force),
            backfill_finding_details=lambda _, scan: backfilled.append(scan["id"]),
            read_coverage=coverage,
        )

    def batches(result):
        return [
            (batch["afterScanId"], [scan["scanId"] for scan in batch["beforeScans"]])
            for batch in result["batches"]
        ]

    monkeypatch.delenv("CODEX_SECURITY_MATCHING_PLAN_FORMAT", raising=False)
    inline = pending()
    assert "findingsByScanId" not in inline
    assert inline["batches"][0]["afterFindings"][0]["occurrenceId"] == "scan-1"
    assert inline["batches"][0]["beforeScans"][0]["findings"][0]["occurrenceId"] == "scan-0"

    monkeypatch.setenv("CODEX_SECURITY_MATCHING_PLAN_FORMAT", "compact")
    queries.clear()
    backfilled.clear()
    result = pending()
    assert result["scanCount"] == 3
    assert batches(result) == [("scan-1", ["scan-0"]), ("scan-2", ["scan-0", "scan-1"])]
    assert {
        scan_id: [row["occurrenceId"] for row in findings]
        for scan_id, findings in result["findingsByScanId"].items()
    } == {scan_id: [scan_id] for scan_id in ("scan-0", "scan-1", "scan-2")}
    assert json.dumps(result).count('"occurrenceId"') == 3
    assert sorted(backfilled) == ["scan-0", "scan-1", "scan-2"]
    assert sum("from finding_occurrences " in sql.lower() for sql in queries) <= 3

    for before, after in [("scan-0", "scan-1"), ("scan-0", "scan-2"), ("scan-1", "scan-2")]:
        cache_comparison(db, before, after)
    queries.clear()
    cached = pending()
    assert (cached["batches"], cached["skippedPairs"]) == ([], 3)
    assert cached["findingsByScanId"] == {}
    assert not any("FROM scan_comparison_matches" in sql for sql in queries)

    for scan in ("foreign-a", "foreign-b"):
        add_scan(db, scan, tmp_path / "other")
        add_occurrence(db, scan, scan)
    link(db, "scan-0", "scan-1")
    for index in (3, 4):
        scan = f"scan-{index}"
        add_scan(db, scan, repository, target_id="target", started_at=f"2026-01-01T00:00:0{index}Z")
        add_occurrence(db, scan, scan, finding_id=f"scan-{index - 3}")

    def coverage(scan):
        if scan["id"] in {"scan-0", "scan-1", "scan-2"}:
            raise SystemExit("Unavailable artifacts")
        return {}

    unavailable = pending(coverage=coverage)
    assert (unavailable["scanCount"], unavailable["unavailableScans"]) == (5, 3)
    assert batches(unavailable) == [("scan-4", ["scan-3"])]
    assert unavailable["batches"][0]["knownFindingGroups"] == [["scan-0", "scan-1"]]
    forced = pending(force=True, coverage=coverage)
    assert batches(forced) == [("scan-4", ["scan-3"])]
    assert "knownFindingGroups" not in forced["batches"][0]

    for before, after in [
        ("scan-1", "scan-2"),
        ("scan-2", "scan-0"),
        ("scan-0", "foreign-a"),
        ("foreign-a", "scan-1"),
    ]:
        link(db, before, after)
    if hasattr(db, "setlimit"):
        db.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 2)
    queries.clear()
    selected = history._saved_finding_links(db, {"scan-0", "scan-1", "scan-2"})
    assert [(row["before_scan_id"], row["after_scan_id"]) for row in selected] == [
        ("scan-0", "scan-1"),
        ("scan-1", "scan-2"),
        ("scan-2", "scan-0"),
    ]
    assert len(queries) <= 1
    queries.clear()
    assert history._saved_finding_links(db, set()) == []
    assert queries == []


def test_relations_follow_confirmed_identities_and_read_a_page_in_bulk(
    workbench_api, workbench_db, tmp_path
):
    history = workbench_api["scan_history"]
    db = workbench_db
    for scan, target in [
        ("one", "target"),
        ("two", "target"),
        ("three", "clone"),
        ("four", "clone"),
        ("foreign-one", "unrelated"),
        ("foreign-two", "unrelated"),
    ]:
        add_scan(db, scan, tmp_path / target, target_id=target)
    # Exceed SQLite's historical 999-bind limit, even if setlimit is unavailable.
    left_ids = [f"left-{i}" for i in range(12)]
    pairs = []
    for i, left in enumerate(left_ids):
        right = f"right-{i}"
        add_occurrence(db, "one", left, finding_id=f"left-identity-{i}")
        add_occurrence(db, "two", right, finding_id=f"right-identity-{i}")
        pairs.append(
            {"beforeOccurrenceId": left, "afterOccurrenceId": right, "reason": "Separate controls."}
        )
    cache_comparison(db, "one", "two", {"matches": [], "uncertain": [], "related": pairs})

    def saved():
        return db.execute(
            "SELECT result_json FROM scan_comparisons WHERE before_scan_id = 'one' AND after_scan_id = 'two'"
        ).fetchone()[0]

    payload = saved()
    queries = []
    db.set_trace_callback(queries.append)
    scoped = history.finding_relations(db, "one", ["left-0"])
    assert set(scoped) == {"left-0"}
    (relation,) = scoped["left-0"]
    assert (relation["occurrenceId"], relation["scanId"]) == ("right-0", "two")
    single_query_count = len(queries)
    queries.clear()
    assert history.finding_relations(db, "one", []) == {}
    assert queries == []

    add_occurrence(db, "four", "recurring-left", finding_id="left-identity-0")
    add_occurrence(db, "three", "bridge", finding_id="bridge-identity")
    add_occurrence(db, "foreign-one", "foreign-a")
    add_occurrence(db, "foreign-two", "foreign-b")
    link(db, "recurring-left", "bridge")
    link(db, "right-0", "bridge")
    link(db, "foreign-a", "foreign-b")
    assert set(history._confirmed_finding_aliases(db, ["left-0"])) == {
        "left-identity-0",
        "right-identity-0",
        "bridge-identity",
    }
    assert history.finding_relations(db, "one", ["left-0"]) == {}
    assert history.finding_relations(db, "two", ["right-0"]) == {}
    assert set(history.finding_relations(db, "one", ["left-1"])) == {"left-1"}
    assert saved() == payload
    db.execute("DELETE FROM scan_comparison_matches WHERE before_occurrence_id = 'right-0'")
    assert history.finding_relations(db, "one", ["left-0"]) == scoped

    if hasattr(db, "setlimit"):
        db.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 8)
    queries.clear()
    page = history.finding_relations(db, "one", left_ids[1:11])
    assert {
        left: [relation["occurrenceId"] for relation in rows] for left, rows in page.items()
    } == {f"left-{i}": [f"right-{i}"] for i in range(1, 11)}
    assert len(queries) == single_query_count


def test_confirmed_history_follows_recurring_ids_and_reverts_after_unlink(
    workbench_api, workbench_db, tmp_path
):
    db = workbench_db
    times = {}
    for i, (scan, finding) in enumerate(
        [("a", "first"), ("b", "bridge"), ("c", "last"), ("d", "first"), ("e", "last")]
    ):
        times[scan] = f"2026-08-01T00:00:0{i}Z"
        add_scan(db, scan, tmp_path, target_id="primary", started_at=times[scan])
        add_occurrence(db, scan, scan, finding_id=finding)
    link(db, "a", "b", reason="First confirmed link.")
    link(db, "b", "c")

    def history(scan):
        row = db.execute("SELECT * FROM scans WHERE id=?", (scan,)).fetchone()
        index = workbench_api["indexed_scan_findings"](db, row)
        return workbench_api["scan_history"].finding_matches(
            db, scan, index[scan]["occurrence_ids"]
        )

    matches, first, bounds = history("d")
    assert [(m["scanId"], m["occurrenceId"]) for m in matches] == [
        (s, s) for s in ("a", "b", "c", "e")
    ]
    assert (first, bounds) == (times["a"], list("abcde"))
    assert all(m["reason"] for m in matches)
    matches, _, _ = history("a")
    assert matches[0]["reason"] == "First confirmed link."
    db.execute("DELETE FROM scan_comparison_matches")
    matches, first, bounds = history("e")
    assert [m["scanId"] for m in matches] == ["c"]
    assert (first, bounds) == (times["c"], ["c", "e"])
    assert history("b") == ([], times["b"], ["b"])


def test_matching_plan_reads_only_selected_pairs_in_either_direction(
    workbench_api, workbench_db, tmp_path
):
    db = workbench_db
    selected = {"first", "middle", "last"}
    for scan in selected:
        add_scan(db, scan, tmp_path, target_id="target")
    for scan in ("other", "another"):
        add_scan(db, scan, tmp_path / "other", target_id="other-target")
    cache_comparison(db, "other", "another")
    cache_comparison(db, "first", "middle")
    cache_comparison(db, "last", "middle")
    cache_comparison(db, "last", "first")

    saved = workbench_api["scan_history"]._saved_scan_pairs
    focused = {frozenset(("first", "middle")), frozenset(("last", "middle"))}
    assert saved(db, selected, "middle") == focused
    assert saved(db, selected, None) == focused | {frozenset(("first", "last"))}


@pytest.mark.parametrize("claimed", [False, True])
def test_targetless_legacy_comparisons_require_unclaimed_paths(
    workbench_api, workbench_db, tmp_path, claimed
):
    history = workbench_api["scan_history"]
    repository = tmp_path / "repository"
    repository.mkdir()
    for scan_id in ("legacy-before", "legacy-after"):
        add_scan(workbench_db, scan_id, repository)
    if claimed:
        add_scan(workbench_db, "current", repository, target_id="current")

    # A CLI process can migrate these rows before querying. Exercise the same saved
    # records in both readers, while the pre-target rows still have their original IDs.
    plan = history.list_unmatched_scan_pairs(
        workbench_db,
        Namespace(repository=str(repository), force=False),
        backfill_finding_details=lambda *_: None,
        read_coverage=lambda _: {},
    )
    assert plan["scanCount"] == (1 if claimed else 2)
    assert len(plan["batches"]) == (0 if claimed else 1)

    def compare():
        return history.compare_scans(
            workbench_db,
            Namespace(before_scan_id="legacy-before", after_scan_id="legacy-after"),
            require_scan=workbench_api["require_scan"],
            finding_triage=lambda *_: {},
            read_coverage=lambda _: {},
        )

    if claimed:
        with pytest.raises(SystemExit, match="repository"):
            compare()
    else:
        assert compare()["afterScanId"] == "legacy-after"
