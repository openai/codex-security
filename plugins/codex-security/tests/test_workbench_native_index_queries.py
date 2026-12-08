"""Exercise filtering, pagination, and latest-scan selection in finding and repository indexes."""

from __future__ import annotations

import ntpath
import sqlite3
import sys
from argparse import Namespace
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_workbench_scan_history_queries import NOW, add_occurrence, add_scan, link
from workbench_test_support import stable_target_id

SCAN_IDS = [f"00000000-0000-4000-8000-{index:012d}" for index in range(3)]


def query_args(**values):
    return Namespace(
        **{
            "repository": None,
            "scan_root": None,
            "target_id": None,
            "mode": None,
            "query": None,
            "severity": None,
            "status": None,
            "limit": 100,
            "offset": 0,
            **values,
        }
    )


def index_scan(db, scan, target):
    add_scan(db, scan, target, target_id=stable_target_id(target), completed_at=NOW)
    db.execute("INSERT INTO scan_progress (scan_id,updated_at) VALUES (?,?)", (scan, NOW))


@pytest.fixture
def indexed_collections(workbench_db, tmp_path):
    db = workbench_db
    targets = [
        (tmp_path / name).resolve() for name in ("needle-first", "needle-second", "unrelated")
    ]
    with db:
        for i, (scan, target) in enumerate(zip(SCAN_IDS, targets)):
            target.mkdir()
            index_scan(db, scan, target)
            add_occurrence(db, scan, f"occurrence-{i}", finding_id=f"finding-{i}")
    return db, targets


@pytest.mark.cross_platform
def test_global_finding_filters_apply_before_pagination(workbench_api, indexed_collections):
    db, targets = indexed_collections
    query = workbench_api["native_indexes"].list_global_findings
    scan = SCAN_IDS[0]
    target = stable_target_id(targets[0])
    add_occurrence(db, scan, "by-path", path="src/straße.py")
    add_occurrence(db, scan, "low", severity="low")
    add_occurrence(db, scan, "closed")
    db.execute("UPDATE finding_occurrences SET summary='Straße' WHERE id='occurrence-0'")
    db.execute(
        "UPDATE finding_occurrences SET title='Straße' WHERE id IN ('low','closed','occurrence-1')"
    )
    db.execute("UPDATE finding_occurrences SET severity='critical' WHERE id='occurrence-2'")
    db.execute(
        "INSERT INTO finding_triage(occurrence_id, status, close_reason, note, updated_at) "
        "VALUES ('closed', 'closed', 'false_positive', 'Guarded', ?)",
        (NOW,),
    )
    all_findings = query(db, query_args())
    assert set(all_findings) == {"findings", "limit", "nextOffset", "offset", "projectionAvailable"}
    assert all_findings["projectionAvailable"] is True
    assert [row["occurrenceId"] for row in all_findings["findings"]] == [
        "occurrence-2",
        "by-path",
        "occurrence-0",
        "occurrence-1",
        "low",
        "closed",
    ]
    args = query_args(target_id=target, query="  STRASSE ", status="open", severity="high", limit=1)
    first = query(db, args)
    assert first["nextOffset"] == 1
    args.offset = first["nextOffset"]
    second = query(db, args)
    assert second["nextOffset"] is None
    assert [r["occurrenceId"] for r in first["findings"]] == ["by-path"]
    assert [r["occurrenceId"] for r in second["findings"]] == ["occurrence-0"]
    path_hits = query(db, query_args(query="NeEdLe"))
    assert {row["scanId"] for row in path_hits["findings"]} == set(SCAN_IDS[:2])


@pytest.mark.parametrize("same_target_match", [(0, 2), (2, 0)], ids=["legacy-root", "current-root"])
def test_global_findings_split_linked_group(workbench_api, indexed_collections, same_target_match):
    db, targets = indexed_collections
    target = stable_target_id(targets[0])
    replaced = "00000000-0000-4000-8000-999999999999"
    add_scan(db, replaced, targets[0], target_id=target)
    db.execute("UPDATE scans SET repository_generation='replaced' WHERE id=?", (replaced,))
    db.execute("UPDATE scans SET target_id = ? WHERE id = ?", (target, SCAN_IDS[2]))
    db.execute("UPDATE scans SET repository_generation='linked' WHERE id IN (?,?)", SCAN_IDS[1:])
    add_occurrence(db, replaced, "occurrence-3", finding_id="finding-2")
    add_occurrence(db, SCAN_IDS[0], "unmatched", finding_id="finding-2")
    for before, after in [same_target_match, (0, 3), (2, 1)]:
        link(db, f"occurrence-{before}", f"occurrence-{after}")
    db.executemany(
        "INSERT INTO finding_triage (occurrence_id,status,close_reason,note,updated_at) VALUES (?, 'closed', 'false_positive','Reviewed',?)",
        [("occurrence-0", NOW), ("occurrence-3", NOW)],
    )
    findings = workbench_api["native_indexes"].list_global_findings(db, query_args())["findings"]
    assert {row["occurrenceId"]: (row["knownScanIds"], row["status"]) for row in findings} == {
        "occurrence-0": ([SCAN_IDS[0]], "closed"),
        "occurrence-2": (SCAN_IDS[1:], "open"),
        "occurrence-3": ([replaced], "closed"),
        "unmatched": ([SCAN_IDS[0]], "open"),
    }


def test_fixed_decision_reopens_only_for_a_strictly_newer_observation(
    workbench_api, indexed_collections
):
    db, targets = indexed_collections
    args = query_args(target_id=stable_target_id(targets[0]))
    db.execute("UPDATE scans SET target_id=? WHERE id=?", (args.target_id, SCAN_IDS[1]))
    db.execute("UPDATE finding_occurrences SET finding_id='finding-0' WHERE id='occurrence-1'")
    fixed = "2026-10-08T01:00:01.000001Z"
    db.executemany(
        "INSERT INTO finding_triage (occurrence_id,status,close_reason,note,updated_at) VALUES (?, 'closed', ?, 'Reviewed', ?)",
        [
            ("occurrence-0", "false_positive", "2026-10-08T01:00:01Z"),
            ("occurrence-1", "already_fixed", fixed),
        ],
    )
    earlier = "2026-10-08T03:00:01+02:00"
    equal = "2026-10-08T03:00:01.000001+02:00"
    later = "2026-10-07T23:00:01.000002-02:00"
    for observed, status, stamp in [
        (earlier, "closed", fixed),
        (equal, "closed", equal),
        (later, "open", later),
    ]:
        db.execute(
            "UPDATE finding_occurrences SET created_at=? WHERE id='occurrence-0'", (observed,)
        )
        db.execute("UPDATE scans SET updated_at=? WHERE id=?", (observed, SCAN_IDS[0]))
        writes = db.total_changes
        (item,) = workbench_api["native_indexes"].list_global_findings(db, args)["findings"]
        assert (item["status"], item["updatedAt"]) == (status, stamp)
        assert db.total_changes == writes


def test_pagination_orders_instants_and_preserves_original_timestamp_text(
    workbench_api, indexed_collections
):
    db, _ = indexed_collections
    early = "2026-10-08T01:00:00Z"
    offset = "2026-10-08t03:00:00.000000+02:00"
    later = "2026-10-07T23:00:00.123456-02:00"
    # Scan 0 changes through a progress update, scan 1 through a scan update.
    db.executemany(
        "UPDATE scan_progress SET updated_at=? WHERE scan_id=?",
        [(offset, SCAN_IDS[0]), (early, SCAN_IDS[2])],
    )
    db.execute("UPDATE scans SET updated_at=? WHERE id=?", (later, SCAN_IDS[1]))
    db.executemany(
        "UPDATE finding_occurrences SET created_at=? WHERE scan_id=?",
        zip([early, offset, later], SCAN_IDS),
    )
    writes = db.total_changes

    def read_pages(select, collection, field):
        rows = []
        for position, following in [(0, 1), (1, 2), (2, None)]:
            page = select(db, query_args(limit=1, offset=position))
            assert page["nextOffset"] == following
            (row,) = page[collection]
            rows.append((row["scanId"], row[field]))
        return rows

    history = workbench_api["scan_history"].list_scans
    assert read_pages(history, "scans", "updatedAt") == [
        (SCAN_IDS[1], later),
        (SCAN_IDS[0], offset),
        (SCAN_IDS[2], early),
    ]
    findings = workbench_api["native_indexes"].list_global_findings
    assert read_pages(findings, "findings", "createdAt") == [
        (SCAN_IDS[2], later),
        (SCAN_IDS[0], early),
        (SCAN_IDS[1], offset),
    ]
    assert db.total_changes == writes


def test_scan_findings_support_search_severity_and_triage_filters(
    workbench_api, indexed_collections, monkeypatch
):
    db, _ = indexed_collections
    add_occurrence(db, SCAN_IDS[0], "occurrence-low", severity="low")
    add_occurrence(db, SCAN_IDS[0], "unrelated")
    add_occurrence(db, SCAN_IDS[0], "occurrence-open")
    db.execute("UPDATE finding_occurrences SET title='Straße ÉCLAIR' WHERE id LIKE 'occurrence-%'")
    db.commit()
    times = [NOW, "2026-01-01T00:00:00.1Z", "2025-12-31T19:00:01-05:00"]
    monkeypatch.setitem(workbench_api, "now", iter(times).__next__)
    for row, latest in zip(("occurrence-0", "occurrence-low", "unrelated"), times):
        result = workbench_api["set_finding_triage"](
            db,
            Namespace(
                occurrence_id=row, status="closed", close_reason="false_positive", note="Guarded"
            ),
        )
        assert result["scan"]["updatedAt"] == latest
    args = query_args(
        scan_id=SCAN_IDS[0], query="STRASSE éclair", severity="high", status="closed", limit=50
    )
    page = workbench_api["list_findings"](db, args)["findingsPage"]
    assert [row["occurrenceId"] for row in page["findings"]] == ["occurrence-0"]
    assert (page["limit"], page["total"], page["nextOffset"]) == (50, 1, None)


def test_scan_and_repository_pages_count_only_matching_rows(
    workbench_api, indexed_collections, tmp_path
):
    db, targets = indexed_collections
    scans = workbench_api["scan_history"].list_scans
    repos = workbench_api["native_indexes"].list_repositories
    index_scan(db, "failed", targets[0])
    db.execute("UPDATE scans SET status='failed' WHERE id='failed'")
    index_scan(db, "deep", targets[0])
    db.execute("UPDATE scans SET mode='deep' WHERE id='deep'")
    empty = workbench_api["ensure_security_target"](db, str(tmp_path / "needle-empty"))
    first_id, second_id, other_id = map(stable_target_id, targets)
    for select, collection, filters, size in [
        (scans, "scans", {"mode": "standard", "status": "complete"}, 5),
        (repos, "repositories", {"status": "scanned"}, 4),
    ]:
        args = query_args(query="NeEdLe", limit=1, **filters)
        first = select(db, args)
        assert first["nextOffset"] == 1
        args.offset = first["nextOffset"]
        second = select(db, args)
        assert second["nextOffset"] is None
        assert {p[collection][0]["targetId"] for p in (first, second)} == {first_id, second_id}
        page = select(db, query_args(target_id=first_id, limit=None, **filters))
        assert [r["targetId"] for r in page[collection]] == [first_id]
        full = select(db, query_args(limit=None))
        assert set(full) == {collection}
        assert len(full[collection]) == size
    assert [r["targetId"] for r in repos(db, query_args(status="not_scanned"))["repositories"]] == [
        empty
    ]
    assert {
        r["targetId"] for r in repos(db, query_args(status="open_findings"))["repositories"]
    } == {first_id, second_id, other_id}


def test_scan_list_returns_lightweight_running_first_summaries(workbench_api, indexed_collections):
    connection, targets = indexed_collections
    connection.execute(
        "UPDATE scans SET status = 'running', phase = 'preflight' WHERE id = ?",
        (SCAN_IDS[1],),
    )
    connection.execute(
        "UPDATE scans SET status = 'failed', canceled_at = updated_at WHERE id = ?", (SCAN_IDS[0],)
    )
    scans = workbench_api["scan_history"].list_scans(connection)["scans"]

    assert [scan["scanId"] for scan in scans] == [SCAN_IDS[1], SCAN_IDS[0], SCAN_IDS[2]]
    assert scans[0]["targetPath"] == str(targets[1])
    assert scans[0]["targetRevision"] == "unversioned"
    assert scans[0]["progress"]["status"] == "running"
    assert scans[0]["progress"]["phase"] == "preflight"
    assert scans[1]["progress"]["status"] == "canceled"
    assert "artifacts" not in scans[0]
    assert "findings" not in scans[0]


@pytest.mark.parametrize(
    "simulate_windows",
    [
        pytest.param(False, id="native", marks=pytest.mark.cross_platform),
        pytest.param(True, id="ntpath"),
    ],
)
def test_scan_root_filter_matches_windows_path_aliases(
    workbench_api, indexed_collections, tmp_path, monkeypatch, simulate_windows
):
    connection, _ = indexed_collections
    history = workbench_api["scan_history"]
    if simulate_windows:
        monkeypatch.setattr(history, "os", SimpleNamespace(name="nt", path=ntpath, sep="\\"))
    root = tmp_path / "Scan Results"
    root.mkdir()
    for scan_id, directory in zip(
        SCAN_IDS, (f"{root}/first", tmp_path / "Scan Results Other", history.os.path.normpath(root))
    ):
        connection.execute("UPDATE scans SET scan_dir = ? WHERE id = ?", (str(directory), scan_id))
    scan_root = str(root).upper() if history.os.name == "nt" else str(root)
    scans = history.list_scans(connection, query_args(scan_root=scan_root, limit=None))["scans"]
    assert {scan["scanId"] for scan in scans} == {SCAN_IDS[0], SCAN_IDS[2]}


def test_scan_list_probes_requested_repository_once(
    workbench_api, indexed_collections, monkeypatch
):
    import workbench_target as target_module

    connection, targets = indexed_collections
    history = workbench_api["scan_history"]
    probes = []
    git_command = target_module.git_command

    def record_git_command(target, *arguments, **kwargs):
        probes.append((target, arguments))
        return git_command(target, *arguments, **kwargs)

    monkeypatch.setattr(target_module, "git_command", record_git_command)
    result = history.list_scans(connection, query_args(repository=str(targets[0]), limit=1))

    assert [scan["scanId"] for scan in result["scans"]] == [SCAN_IDS[0]]
    assert len(probes) <= 2
    assert all(target == targets[0] for target, _ in probes)


def test_exact_repository_spelling_precedes_directory_identity(
    workbench_api, indexed_collections, tmp_path
):
    db, targets = indexed_collections
    canonical = targets[0]
    alias = tmp_path / "saved-alias"
    alias.symlink_to(canonical, target_is_directory=True)
    unsaved = tmp_path / "unsaved-alias"
    unsaved.symlink_to(canonical, target_is_directory=True)
    history = workbench_api["scan_history"]
    findings = workbench_api["native_indexes"].list_global_findings

    def set_path(index, path):
        db.execute(
            "UPDATE security_targets SET current_path=? WHERE id=?",
            (str(path), stable_target_id(targets[index])),
        )
        db.execute("UPDATE scans SET target_path=? WHERE id=?", (str(path), SCAN_IDS[index]))

    def check_binding(selected):
        metadata = canonical.stat()
        for dev, ino, available in [
            (metadata.st_dev + 1, metadata.st_ino, sys.platform == "linux"),
            (metadata.st_dev, metadata.st_ino + 1, False),
            (metadata.st_dev, metadata.st_ino, True),
        ]:
            db.execute(
                "UPDATE scans SET target_device=?, target_inode=? WHERE id=?",
                (str(dev), str(ino), selected),
            )
            result = findings(db, query_args(repository=str(canonical)))
            assert result["projectionAvailable"] is available
            assert [f["scanId"] for f in result["findings"]] == ([selected] if available else [])

    # Only the alias has saved history. Resolving the requested canonical path
    # cannot find that spelling, so membership requires the same directory.
    set_path(0, alias)
    check_binding(SCAN_IDS[0])
    set_path(1, canonical)
    check_binding(SCAN_IDS[1])
    for requested, selected in (
        (alias, SCAN_IDS[0]),
        (canonical, SCAN_IDS[1]),
        (unsaved, SCAN_IDS[1]),
    ):
        args = query_args(repository=str(requested), force=False, after_scan_id=selected)
        assert [r["scanId"] for r in history.list_scans(db, args)["scans"]] == [selected]
        assert [r["scanId"] for r in findings(db, args)["findings"]] == [selected]
        plan = history.list_unmatched_scan_pairs(
            db,
            args,
            backfill_finding_details=workbench_api["backfill_legacy_finding_details"],
            read_coverage=lambda scan: {},
        )
        assert plan["scanCount"] == 1
        assert plan["repository"] == str(canonical)


def test_unscanned_repositories_follow_scanned_rows_and_paginate(
    workbench_api, indexed_collections, tmp_path, monkeypatch
):
    connection, _ = indexed_collections
    indexes = workbench_api["native_indexes"]
    query = indexes.list_repositories
    scanned = query(connection)["repositories"]
    unscanned = sorted(
        workbench_api["ensure_security_target"](connection, str(tmp_path / name))
        for name in ("needle-cedar", "needle-oak")
    )
    repositories = query(connection)["repositories"]
    assert repositories[: len(scanned)] == scanned
    assert [row["targetId"] for row in repositories[len(scanned) :]] == unscanned
    probe = Mock(wraps=indexes.os.path.isdir)
    monkeypatch.setattr(indexes.os.path, "isdir", probe)
    for offset, target_id in enumerate(unscanned):
        page = query(
            connection, query_args(status="not_scanned", query="NeEdLe", limit=1, offset=offset)
        )
        assert [row["targetId"] for row in page["repositories"]] == [target_id]
        assert page["nextOffset"] == (1 if offset == 0 else None)
        probe.assert_called_once_with(page["repositories"][0]["targetPath"])
        probe.reset_mock()


def test_legacy_start_order_drives_known_history_and_latest_confirmation(
    workbench_api, indexed_collections
):
    db, targets = indexed_collections
    target = stable_target_id(targets[0])
    early = "2026-10-08t03:00:00.1+02:00"
    equal = "2026-10-08T01:00:00.100000z"
    latest = "2026-10-07T23:00:00." + "123456789" * 8 + "-02:00"
    db.executemany(
        "UPDATE scans SET target_id=?, started_at=?, completed_at=NULL, completion_sequence=NULL WHERE id=?",
        [(target, start, scan) for start, scan in zip([early, latest, equal], SCAN_IDS)],
    )
    db.execute("UPDATE finding_occurrences SET finding_id='finding-0' WHERE id='occurrence-1'")
    link(db, "occurrence-0", "occurrence-2")
    indexes = workbench_api["native_indexes"]
    args = query_args(target_id=target)
    writes = db.total_changes
    history = workbench_api["scan_history"].list_scans(db, args)["scans"]
    assert [r["scanId"] for r in history] == [SCAN_IDS[1], SCAN_IDS[0], SCAN_IDS[2]]
    (repository,) = indexes.list_repositories(db, args)["repositories"]
    assert repository["latestScan"]["scanId"] == SCAN_IDS[1]
    (finding,) = indexes.list_global_findings(db, args)["findings"]
    assert finding["scanId"] == SCAN_IDS[2]
    assert finding["knownSince"] == early
    assert finding["knownScanIds"] == [SCAN_IDS[0], SCAN_IDS[2], SCAN_IDS[1]]
    assert finding["confirmedInLatestScan"] is True
    assert db.total_changes == writes
    db.execute("DELETE FROM finding_occurrences WHERE id='occurrence-1'")
    (finding,) = indexes.list_global_findings(db, args)["findings"]
    assert finding["confirmedInLatestScan"] is False


def test_newer_attempt_leads_repository_until_both_scans_complete(
    workbench_api, indexed_collections
):
    db, targets = indexed_collections
    target = stable_target_id(targets[0])
    db.execute("UPDATE scans SET completion_sequence=NULL")
    db.execute("UPDATE scans SET completion_sequence=2 WHERE id=?", (SCAN_IDS[0],))
    db.execute(
        "UPDATE scans SET target_id=?, started_at='2026-08-01T00:10:00Z' WHERE id=?",
        (target, SCAN_IDS[1]),
    )
    for status, sequence, expected in [
        ("running", None, SCAN_IDS[1]),
        ("failed", None, SCAN_IDS[1]),
        ("complete", 1, SCAN_IDS[0]),
    ]:
        db.execute(
            "UPDATE scans SET status=?, completion_sequence=? WHERE id=?",
            (status, sequence, SCAN_IDS[1]),
        )
        (repository,) = workbench_api["native_indexes"].list_repositories(
            db, query_args(target_id=target)
        )["repositories"]
        assert repository["latestScan"]["scanId"] == expected


@pytest.mark.parametrize("in_transaction", [False, True])
@pytest.mark.parametrize("view", ["repositories", "findings", "feedback"])
def test_history_reads_keep_one_scan_cohort(
    workbench_api, indexed_collections, tmp_path, in_transaction, view
):
    source, targets = indexed_collections
    indexes = workbench_api["native_indexes"]
    target = {
        "id": "current",
        "target_id": stable_target_id(targets[0]),
        "target_path": str(targets[0]),
    }

    def read(db):
        if view == "repositories":
            return indexes.list_repositories(db)["repositories"]
        if view == "findings":
            return indexes.list_global_findings(db, query_args())["findings"]
        return workbench_api["get_scan_feedback"](db, target)["falsePositives"]

    def dismiss(db, scan):
        add_occurrence(db, scan, scan, finding_id="reviewed", path="src/control.py")
        db.execute(
            "INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at) "
            "VALUES (?, 'closed', 'false_positive', 'Checked', ?)",
            (scan, NOW),
        )

    database = tmp_path / "history.sqlite"
    fresh = tmp_path / "fresh"
    with source:
        workbench_api["ensure_security_target"](source, str(fresh))
        dismiss(source, SCAN_IDS[0])
    with closing(sqlite3.connect(database)) as reader, closing(sqlite3.connect(database)) as writer:
        source.backup(reader)
        reader.row_factory = writer.row_factory = sqlite3.Row
        assert reader.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        before = read(reader)
        if in_transaction:
            reader.execute("BEGIN")

        # Publish a new scan with a new finding and an existing dismissal mid-read.
        def publish(cursor, row):
            if SCAN_IDS[0] in row and not writer.total_changes:
                with writer:
                    writer.execute(
                        "UPDATE security_targets SET display_name='renamed' WHERE current_path=?",
                        (str(targets[0]),),
                    )
                    index_scan(writer, "latest", targets[0])
                    dismiss(writer, "latest")
                    add_occurrence(writer, "latest", "new-finding")
                    index_scan(writer, "first", fresh)
                    add_occurrence(writer, "first", "first-finding")
            return sqlite3.Row(cursor, row)

        reader.row_factory = publish
        assert read(reader) == before
        assert writer.total_changes
        assert reader.in_transaction is in_transaction
        reader.commit()
        after = read(reader)
        assert after == read(writer) != before
        if view == "repositories":
            by_name = {r["displayName"]: r for r in after}
            assert by_name["renamed"]["latestScan"]["scanId"] == "latest"
            assert by_name["renamed"]["scanCount"] == 2
            assert by_name["fresh"]["latestScan"]["scanId"] == "first"
            assert by_name["fresh"]["scanCount"] == by_name["fresh"]["openFindingsCount"] == 1


def test_repository_latest_keeps_sqlite_millisecond_ties(workbench_api, indexed_collections):
    connection, targets = indexed_collections
    target_id = stable_target_id(targets[0])
    for scan_id, fraction in zip(SCAN_IDS[:2], ("123200", "123100")):
        connection.execute(
            "UPDATE scans SET target_id = ?, started_at = ? WHERE id = ?",
            (target_id, f"2026-10-08T01:00:00.{fraction}Z", scan_id),
        )
    query = workbench_api["native_indexes"].list_repositories
    repositories = query(connection)["repositories"]
    assert repositories[0]["latestScan"]["scanId"] == SCAN_IDS[1]
    assert repositories[0]["scanCount"] == 2

    connection.execute("UPDATE scans SET cost_json = '{' WHERE id = ?", (SCAN_IDS[0],))
    with pytest.raises(ValueError, match="Expecting property name"):
        query(connection)


def test_repository_summary_excludes_scans_without_progress(workbench_api, indexed_collections):
    connection, targets = indexed_collections
    target_id = stable_target_id(targets[0])
    connection.execute("UPDATE scans SET target_id = ? WHERE id = ?", (target_id, SCAN_IDS[1]))
    connection.execute("DELETE FROM scan_progress WHERE scan_id = ?", (SCAN_IDS[1],))
    query = workbench_api["native_indexes"].list_repositories
    repositories = query(connection, query_args(target_id=target_id))["repositories"]
    assert len(repositories) == 1
    assert repositories[0]["latestScan"]["scanId"] == SCAN_IDS[0]
    assert repositories[0]["scanCount"] == 1
    connection.execute("DELETE FROM scan_progress WHERE scan_id = ?", (SCAN_IDS[0],))
    (unscanned,) = query(connection, query_args(target_id=target_id, status="not_scanned"))[
        "repositories"
    ]
    assert unscanned["targetId"] == target_id
    assert unscanned["scanCount"] == unscanned["openFindingsCount"] == 0
    assert unscanned["latestScan"] is None
