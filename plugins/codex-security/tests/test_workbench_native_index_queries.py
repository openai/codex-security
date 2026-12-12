"""Exercise filtering, pagination, and latest-scan selection in finding and repository indexes."""

from __future__ import annotations

import hashlib
import ntpath
import sqlite3
import sys
from argparse import Namespace
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_workbench_scan_history_queries import NOW, add_occurrence, add_scan, link
from workbench_test_support import stable_target_id

SCAN_IDS = [f"00000000-0000-4000-8000-{index:012d}" for index in range(3)]


@contextmanager
def wal_history(source, tmp_path):
    path = tmp_path / "history.sqlite"
    with closing(sqlite3.connect(path)) as reader, closing(sqlite3.connect(path)) as writer:
        source.backup(reader)
        reader.row_factory = sqlite3.Row
        reader.execute("PRAGMA journal_mode = WAL")
        yield reader, writer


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


@pytest.fixture
def indexed_collections(workbench_db, tmp_path):
    db = workbench_db
    targets = [
        (tmp_path / name).resolve() for name in ("needle-first", "needle-second", "unrelated")
    ]
    with db:
        for i, (scan, target) in enumerate(zip(SCAN_IDS, targets)):
            target.mkdir()
            add_scan(db, scan, target, target_id=stable_target_id(target), completed_at=NOW)
            add_occurrence(db, scan, f"occurrence-{i}", finding_id=f"finding-{i}")
            db.execute("INSERT INTO scan_progress (scan_id,updated_at) VALUES (?,?)", (scan, NOW))
    return db, targets


def test_repository_summary_uses_completion_time_without_sequence(
    workbench_api, indexed_collections
):
    db, targets = indexed_collections
    db.execute("ALTER TABLE scans RENAME COLUMN completion_sequence TO unused_sequence")
    target_id = stable_target_id(targets[0])
    db.execute("UPDATE scans SET target_id = ?", (target_id,))
    db.execute(
        "UPDATE scans SET completed_at = '2030-01-01T00:00:00Z' WHERE id = ?", (SCAN_IDS[0],)
    )
    indexes = workbench_api["native_indexes"]
    (repository,) = indexes.list_repositories(db, query_args(target_id=target_id))["repositories"]
    assert repository["latestScan"]["scanId"] == SCAN_IDS[0]


def test_history_summaries_only_fetch_recipe_availability(workbench_api, indexed_collections):
    db, _ = indexed_collections
    db.execute("UPDATE scans SET recipe_json = '{}' WHERE id = ?", (SCAN_IDS[1],))
    indexes = workbench_api["native_indexes"]
    history = indexes.scan_history
    row = db.execute(history.SCAN_SUMMARY_QUERY).fetchone()
    assert "recipe_json" not in row.keys()
    assert "user_context" not in row.keys()

    scans = history.list_scans(db)["scans"]
    repositories = indexes.list_repositories(db)["repositories"]
    for summaries in (scans, [repo["latestScan"] for repo in repositories]):
        assert len(summaries) == 3
        for scan in summaries:
            assert scan["recipeAvailable"] is (scan["scanId"] == SCAN_IDS[1])


@pytest.mark.cross_platform
def test_global_finding_filters_apply_before_pagination(workbench_api, indexed_collections):
    connection, targets = indexed_collections
    query = workbench_api["native_indexes"].list_global_findings
    connection.execute(
        "UPDATE finding_occurrences SET severity = 'critical', created_at = '2025-01-01T00:00:00Z' "
        "WHERE id = 'occurrence-2'"
    )
    filters = {"query": "NeEdLe", "status": "open"}
    first = query(connection, query_args(**filters, limit=1))
    second = query(connection, query_args(**filters, limit=1, offset=1))
    assert first["nextOffset"] == 1
    assert second["nextOffset"] is None
    assert {first["findings"][0]["scanId"], second["findings"][0]["scanId"]} == {
        SCAN_IDS[0],
        SCAN_IDS[1],
    }

    targeted = query(connection, query_args(**filters, target_id=stable_target_id(targets[0])))
    assert [finding["scanId"] for finding in targeted["findings"]] == [SCAN_IDS[0]]
    assert query(connection, query_args(query="needle", severity="low"))["findings"] == []
    unfiltered = query(connection, query_args())
    assert set(unfiltered) == {"findings", "limit", "nextOffset", "offset", "projectionAvailable"}
    assert unfiltered["projectionAvailable"] is True
    assert [row["scanId"] for row in unfiltered["findings"]] == [
        SCAN_IDS[2],
        SCAN_IDS[0],
        SCAN_IDS[1],
    ]


@pytest.mark.cross_platform
@pytest.mark.parametrize("scoped", [False, True])
def test_history_orders_each_completed_scan_once(
    workbench_api, indexed_collections, monkeypatch, scoped
):
    db, targets = indexed_collections
    index = workbench_api["native_indexes"]
    target = stable_target_id(targets[0])
    db.execute("UPDATE scans SET target_id = ? WHERE id = ?", (target, SCAN_IDS[1]))
    for i in range(10):
        add_occurrence(db, SCAN_IDS[0], f"extra-{i}")
    order = Mock(wraps=index.scan_history._scan_completion_order)
    monkeypatch.setattr(index.scan_history, "_scan_completion_order", order)
    args = query_args(target_id=target if scoped else None)
    rows = index.list_global_findings(db, args)["findings"]
    assert len(rows) == (12 if scoped else 13)
    # Equal completion times break ties by scan ID within each repository.
    assert {row["scanId"] for row in rows if row["confirmedInLatestScan"]} == (
        {SCAN_IDS[1]} if scoped else set(SCAN_IDS[1:])
    )
    assert order.call_count == (2 if scoped else 3)


@pytest.mark.parametrize("matched", [False, True])
def test_latest_scan_confirmation_uses_group_membership(
    workbench_api, indexed_collections, matched
):
    connection, targets = indexed_collections
    connection.execute(
        "UPDATE scans SET target_id = ?, started_at = ? WHERE id = ?",
        (stable_target_id(targets[0]), "2026-08-01T00:10:00Z", SCAN_IDS[1]),
    )
    for index, completed_at in [(0, "2026-08-01T00:30:00Z"), (1, "2026-08-01T00:20:00Z")]:
        connection.execute(
            "UPDATE finding_occurrences SET created_at = ? WHERE id = ?",
            (completed_at, f"occurrence-{index}"),
        )
    if matched:
        link(connection, "occurrence-0", "occurrence-1")
    else:
        connection.execute(
            "UPDATE finding_occurrences SET finding_id = 'finding-0' WHERE id = 'occurrence-1'"
        )
    query = workbench_api["native_indexes"].list_global_findings
    args = query_args(target_id=stable_target_id(targets[0]))
    (finding,) = query(connection, args)["findings"]
    assert finding["scanId"] == SCAN_IDS[0]
    assert finding["knownScanIds"] == SCAN_IDS[:2]
    assert finding["confirmedInLatestScan"] is True
    connection.execute("DELETE FROM finding_occurrences WHERE id = 'occurrence-1'")
    (finding,) = query(connection, args)["findings"]
    assert finding["confirmedInLatestScan"] is False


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


@pytest.mark.parametrize(
    ("completion", "status", "updated"),
    [
        ("2026-10-08T03:00:00+02:00", "closed", "2026-10-08T01:00:01.000001Z"),
        ("2026-10-07T23:00:02-02:00", "open", "2026-10-07T23:00:02-02:00"),
        ("2026-10-08T03:00:01.000001+02:00", "closed", "2026-10-08T03:00:01.000001+02:00"),
    ],
)
def test_global_findings_compare_decisions_and_return_original_update_text(
    workbench_api, indexed_collections, completion, status, updated
):
    connection, targets = indexed_collections
    connection.execute(
        "UPDATE scans SET target_id = ? WHERE id = ?", (stable_target_id(targets[0]), SCAN_IDS[1])
    )
    connection.execute(
        "UPDATE finding_occurrences SET finding_id = 'finding-0' WHERE id = 'occurrence-1'"
    )
    connection.execute(
        "UPDATE finding_occurrences SET created_at = ? WHERE id = 'occurrence-0'", (completion,)
    )
    connection.execute("UPDATE scans SET updated_at = ? WHERE id = ?", (completion, SCAN_IDS[0]))
    for index, timestamp, reason in [
        (0, "2026-10-08T01:00:01Z", "false_positive"),
        (1, "2026-10-08T01:00:01.000001Z", "already_fixed"),
    ]:
        connection.execute(
            "INSERT INTO finding_triage (occurrence_id, status, close_reason, note, updated_at) VALUES (?, 'closed', ?, 'Synthetic decision', ?)",
            (f"occurrence-{index}", reason, timestamp),
        )
    before = connection.execute("SELECT id, updated_at FROM scans ORDER BY id").fetchall()
    (finding,) = workbench_api["native_indexes"].list_global_findings(
        connection, query_args(target_id=stable_target_id(targets[0]))
    )["findings"]
    assert finding["status"] == status
    assert finding["updatedAt"] == updated
    (repository,) = workbench_api["native_indexes"].list_repositories(
        connection, query_args(target_id=stable_target_id(targets[0]))
    )["repositories"]
    assert repository["openFindingsCount"] == int(status == "open")
    assert connection.execute("SELECT id, updated_at FROM scans ORDER BY id").fetchall() == before


@pytest.mark.cross_platform
def test_repository_counts_skip_finding_details(workbench_api, indexed_collections):
    db, targets = indexed_collections
    target = stable_target_id(targets[0])
    db.execute("UPDATE scans SET target_id = ? WHERE id = ?", (target, SCAN_IDS[1]))
    link(db, "occurrence-0", "occurrence-1")
    add_occurrence(db, SCAN_IDS[0], "separate", path="source.py")

    def deny_details(action, table, column, database, trigger):
        if action == sqlite3.SQLITE_READ and (
            table == "finding_locations"
            or (table == "finding_occurrences" and column in {"title", "summary"})
        ):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    statements = []
    db.set_trace_callback(statements.append)
    db.set_authorizer(deny_details)
    (repository,) = workbench_api["native_indexes"].list_repositories(
        db, query_args(target_id=target, status="open_findings")
    )["repositories"]
    assert repository["openFindingsCount"] == 2
    # Keep the repository summary but skip the separate latest completed scan lookup.
    assert any("LEFT JOIN scans" in sql for sql in statements)
    assert not any("FROM scans" in sql and "scans.status = 'complete'" in sql for sql in statements)


ORDER_CASES = [
    (
        ["2026-10-08T03:00:00+02:00", "2026-10-08T01:00:00.123Z", "2026-10-08T01:00:00.234567Z"],
        [2, 1, 0],
    ),
    (
        ["2026-10-08T01:00:00.000Z", "2026-10-08T01:00:00Z", "2026-10-08t03:00:00.000000+02:00"],
        [0, 1, 2],
    ),
]


@pytest.mark.parametrize(("timestamps", "order"), ORDER_CASES)
def test_global_finding_pages_follow_completion_order(
    workbench_api, indexed_collections, timestamps, order
):
    connection, _ = indexed_collections
    for index, timestamp in enumerate(timestamps):
        connection.execute(
            "UPDATE finding_occurrences SET created_at = ? WHERE id = ?",
            (timestamp, f"occurrence-{index}"),
        )
    query = workbench_api["native_indexes"].list_global_findings
    pages = [query(connection, query_args(limit=1, offset=index)) for index in range(3)]
    assert [page["findings"][0]["occurrenceId"] for page in pages] == [
        f"occurrence-{index}" for index in order
    ]
    assert [page["findings"][0]["createdAt"] for page in pages] == [
        timestamps[index] for index in order
    ]
    assert [page["nextOffset"] for page in pages] == [1, 2, None]


@pytest.mark.parametrize("in_transaction", [False, True])
def test_saved_scan_detail_keeps_findings_and_counts_together(
    workbench_api, indexed_collections, tmp_path, monkeypatch, in_transaction
):
    source, _ = indexed_collections
    path = tmp_path / "history.sqlite3"
    scan_id = SCAN_IDS[0]
    with closing(sqlite3.connect(path)) as reader, closing(sqlite3.connect(path)) as writer:
        source.backup(reader)
        reader.row_factory = sqlite3.Row
        reader.execute("PRAGMA journal_mode = WAL")
        with writer:
            writer.execute("UPDATE scans SET status = 'failed' WHERE id = ?", (scan_id,))

        history = workbench_api["scan_history"]
        read_rows = history.finding_occurrence_rows

        def recover_after_read(*args, **kwargs):
            rows = read_rows(*args, **kwargs)
            with writer:
                add_occurrence(writer, scan_id, "recovered", severity="critical")
                writer.execute(
                    "UPDATE scans SET completion_warnings_json = ? WHERE id = ?",
                    ('["Recovered partial results"]', scan_id),
                )
            return rows

        scan_result = workbench_api["scan_result"]
        scan = workbench_api["require_scan"](reader, scan_id)
        if in_transaction:
            reader.execute("BEGIN")
        with monkeypatch.context() as patch:
            patch.setattr(history, "finding_occurrence_rows", recover_after_read)
            before = scan_result(reader, scan)
        assert before["findingCount"] == len(before["findings"]) == 1
        assert not before["findingsTruncated"]
        assert before["severityCounts"] == {"high": 1}
        assert before["warnings"] == []
        assert reader.in_transaction == in_transaction
        if in_transaction:
            reader.rollback()
        after = scan_result(reader, scan)
        assert after["findingCount"] == len(after["findings"]) == 2
        assert after["severityCounts"] == {"high": 1, "critical": 1}
        assert after["warnings"] == ["Recovered partial results"]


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


@pytest.mark.parametrize(
    ("command", "collection", "status"),
    [("list-scans", "scans", "complete"), ("list-repositories", "repositories", "scanned")],
)
def test_collection_filters_apply_before_pagination(
    workbench_api, indexed_collections, command, collection, status
):
    connection, targets = indexed_collections
    query = (
        workbench_api["scan_history"].list_scans
        if command == "list-scans"
        else workbench_api["native_indexes"].list_repositories
    )
    filters = {"query": "NeEdLe", "status": status}
    if command == "list-scans":
        filters["mode"] = "standard"
    first = query(connection, query_args(**filters, limit=1))
    second = query(connection, query_args(**filters, limit=1, offset=1))
    assert first["nextOffset"] == 1
    assert second["nextOffset"] is None
    assert {first[collection][0]["targetId"], second[collection][0]["targetId"]} == {
        stable_target_id(targets[0]),
        stable_target_id(targets[1]),
    }
    targeted = query(
        connection, query_args(**filters, target_id=stable_target_id(targets[0]), limit=50)
    )
    assert targeted["limit"] == 50
    assert [item["targetId"] for item in targeted[collection]] == [stable_target_id(targets[0])]
    unfiltered = query(connection, query_args(limit=None))
    assert set(unfiltered) == {collection}
    assert len(unfiltered[collection]) == 3
    if command == "list-repositories":
        assert query(connection, query_args(status="not_scanned"))[collection] == []
        assert query(connection, query_args(status="open_findings"))[collection]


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


@pytest.mark.cross_platform
@pytest.mark.parametrize("legacy", [False, True])
def test_latest_completed_scans_ignore_later_activity(workbench_api, indexed_collections, legacy):
    db, targets = indexed_collections
    db.execute("UPDATE scans SET target_id = ?", (stable_target_id(targets[0]),))
    db.executemany(
        "UPDATE scans SET completion_sequence = ?, completed_at = ? WHERE id = ?",
        [
            (1, "2026-01-02T00:00:00Z", SCAN_IDS[0]),
            (2, "2026-01-02T02:00:00.000000002+02:00", SCAN_IDS[1]),
            (3, "2026-01-02T00:00:00.000000001Z", SCAN_IDS[2]),
        ],
    )
    # Starting remediation on the oldest scan changes its activity.
    db.execute("UPDATE scans SET updated_at = '2026-01-03T00:00:00Z' WHERE id = ?", (SCAN_IDS[0],))
    if legacy:
        db.execute("ALTER TABLE scans RENAME COLUMN completion_sequence TO unused_sequence")

    def latest(**options):
        args = query_args(repository=str(targets[0]), status="complete", limit=2, **options)
        scans = workbench_api["scan_history"].list_scans(db, args)["scans"]
        return [scan["scanId"] for scan in scans]

    # The sequence takes precedence even when the clock moves backwards.
    expected = [SCAN_IDS[1], SCAN_IDS[2]] if legacy else [SCAN_IDS[2], SCAN_IDS[1]]
    assert latest() == expected
    assert latest(prefer_worktree=True) == [SCAN_IDS[0], expected[0]]
    assert latest(sort="name_asc") == SCAN_IDS[:2]


@pytest.mark.cross_platform
def test_worktree_preference_respects_scan_sort_before_paging(workbench_api, indexed_collections):
    db, targets = indexed_collections
    db.execute("UPDATE scans SET target_id = ?", (stable_target_id(targets[2]),))
    db.executemany(
        "UPDATE scans SET status = ?, started_at = ? WHERE id = ?",
        [
            ("running", "2026-08-10T12:00:00.000000001+02:00", SCAN_IDS[0]),
            ("failed", "2026-08-10T10:00:00.000000002Z", SCAN_IDS[1]),
        ],
    )

    def page(offset, sort):
        args = query_args(
            repository=str(targets[2]), prefer_worktree=True, sort=sort, limit=1, offset=offset
        )
        return workbench_api["scan_history"].list_scans(db, args)["scans"][0]["scanId"]

    assert page(0, "started_desc") == SCAN_IDS[2]  # Prefer the current worktree.
    assert page(1, "started_desc") == SCAN_IDS[1]
    assert page(1, "started_asc") == SCAN_IDS[0]
    assert page(1, "name_asc") == SCAN_IDS[0]
    assert page(1, "name_desc") == SCAN_IDS[1]
    assert page(1, None) == SCAN_IDS[0]  # Unsorted history still puts running scans first.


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
    probe = Mock(wraps=target_module.git_command)
    monkeypatch.setattr(target_module, "git_command", probe)
    result = history.list_scans(connection, query_args(repository=str(targets[0]), limit=1))

    assert [scan["scanId"] for scan in result["scans"]] == [SCAN_IDS[0]]
    probe.assert_called_once()
    assert probe.call_args.args[0] == targets[0]


@pytest.mark.parametrize(
    ("exact_saved", "stale_exact", "device_changed"),
    [(False, False, False), (True, False, False), (True, True, False), (False, False, True)],
)
def test_repository_findings_match_directory_aliases_after_exact_paths(
    workbench_api,
    indexed_collections,
    tmp_path,
    monkeypatch,
    exact_saved,
    stale_exact,
    device_changed,
):
    connection, targets = indexed_collections
    alias = tmp_path / "alias"
    alias.symlink_to(targets[0], target_is_directory=True)
    resolve = Path.resolve

    def preserve_alias(self, *args, **kwargs):
        return self if self == alias else resolve(self, *args, **kwargs)

    # Exercise preserved case-alias spelling with an actual directory link.
    monkeypatch.setattr(Path, "resolve", preserve_alias)
    if exact_saved:
        connection.execute(
            "UPDATE security_targets SET current_path = ? WHERE id = ?",
            (str(alias), stable_target_id(targets[1])),
        )
    selected = 1 if exact_saved else 0
    if stale_exact or device_changed:
        metadata = targets[0].stat()
        connection.execute(
            "UPDATE scans SET target_device = ?, target_inode = ? WHERE id = ?",
            (
                str(metadata.st_dev + 1 if device_changed else metadata.st_dev),
                str(metadata.st_ino + 1 if stale_exact else metadata.st_ino),
                SCAN_IDS[selected],
            ),
        )
    result = workbench_api["native_indexes"].list_global_findings(
        connection, query_args(repository=str(alias))
    )
    available = not stale_exact and (not device_changed or sys.platform == "linux")
    assert result["projectionAvailable"] is available
    assert [item["scanId"] for item in result["findings"]] == (
        [SCAN_IDS[selected]] if available else []
    )


@pytest.mark.parametrize("operation", ["list", "matching"])
@pytest.mark.parametrize("requested_kind", ["saved_alias", "canonical", "unsaved_alias"])
def test_requested_alias_keeps_its_own_legacy_scan_history(
    workbench_api, indexed_collections, tmp_path, operation, requested_kind
):
    connection, targets = indexed_collections
    alias = tmp_path / "saved-alias"
    alias.symlink_to(targets[0], target_is_directory=True)
    unsaved_alias = tmp_path / "unsaved-alias"
    unsaved_alias.symlink_to(targets[0], target_is_directory=True)
    connection.execute(
        "UPDATE security_targets SET current_path = ? WHERE id = ?",
        (str(alias), stable_target_id(targets[1])),
    )
    connection.execute("UPDATE scans SET target_path = ? WHERE id = ?", (str(alias), SCAN_IDS[1]))
    selected, requested = {
        "saved_alias": (SCAN_IDS[1], alias),
        "canonical": (SCAN_IDS[0], targets[0]),
        "unsaved_alias": (SCAN_IDS[0], unsaved_alias),
    }[requested_kind]
    history = workbench_api["scan_history"]
    args = query_args(repository=str(requested), limit=None, force=False, after_scan_id=selected)
    if operation == "list":
        assert [scan["scanId"] for scan in history.list_scans(connection, args)["scans"]] == [
            selected
        ]
    else:
        result = history.list_unmatched_scan_pairs(
            connection,
            args,
            backfill_finding_details=lambda *args: None,
            read_coverage=lambda *args: {},
        )
        assert result["scanCount"] == 1
        assert result["repository"] == str(targets[0])


@pytest.mark.parametrize("caller_transaction", [False, True])
def test_repository_filter_uses_one_snapshot_during_triage(
    workbench_api, indexed_collections, tmp_path, monkeypatch, caller_transaction
):
    source, _ = indexed_collections
    path = tmp_path / "history.sqlite"
    indexes = workbench_api["native_indexes"]
    read_findings = indexes._indexed_findings
    with closing(sqlite3.connect(path)) as reader, closing(sqlite3.connect(path)) as writer:
        source.backup(reader)
        reader.row_factory = sqlite3.Row
        reader.execute("PRAGMA journal_mode = WAL")

        def close_after_first_repository(*args, **kwargs):
            yield from read_findings(*args, **kwargs)
            if not writer.total_changes:
                with writer:
                    writer.execute(
                        "INSERT INTO finding_triage (occurrence_id,status,close_reason,updated_at) "
                        "SELECT id,'closed','false_positive',? FROM finding_occurrences",
                        (NOW,),
                    )

        args = query_args(status="open_findings", limit=2)
        if caller_transaction:
            reader.execute("BEGIN")
        with monkeypatch.context() as patch:
            patch.setattr(indexes, "_indexed_findings", close_after_first_repository)
            page = indexes.list_repositories(reader, args)
        assert page["total"] == 3
        assert page["nextOffset"] == 2
        assert [row["openFindingsCount"] for row in page["repositories"]] == [1, 1]
        assert reader.in_transaction is caller_transaction
        if caller_transaction:
            assert indexes.list_repositories(reader, args)["total"] == 3
            reader.rollback()
        assert indexes.list_repositories(reader, args)["total"] == 0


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


def test_scan_page_and_total_share_a_snapshot_during_rename(
    workbench_api, indexed_collections, tmp_path
):
    source, _ = indexed_collections
    history = workbench_api["scan_history"]
    args = query_args(query="new scan title", limit=1)
    with wal_history(source, tmp_path) as (reader, writer):

        def rename_before_page(sql):
            if "ORDER BY" in sql:
                with writer:
                    writer.execute(
                        "UPDATE scans SET name = 'new scan title' WHERE id = ?", (SCAN_IDS[0],)
                    )

        reader.set_trace_callback(rename_before_page)
        page = history.list_scans(reader, args)
        reader.set_trace_callback(None)
        assert page["total"] == 0
        assert page["scans"] == []
        assert not reader.in_transaction
        refreshed = history.list_scans(reader, args)
        assert refreshed["total"] == 1
        assert [scan["scanId"] for scan in refreshed["scans"]] == [SCAN_IDS[0]]


def test_scan_page_preserves_the_callers_transaction(workbench_api, indexed_collections):
    connection, _ = indexed_collections
    connection.execute("UPDATE scans SET name = 'local edit'")
    page = workbench_api["scan_history"].list_scans(connection, query_args(limit=1))
    assert page["total"] == 3
    assert connection.in_transaction
    connection.rollback()
    assert (
        connection.execute("SELECT COUNT(*) FROM scans WHERE name = 'local edit'").fetchone()[0]
        == 0
    )


@pytest.mark.parametrize(("timestamps", "order"), ORDER_CASES)
def test_scan_pages_compare_updates_and_preserve_ties(
    workbench_api, indexed_collections, timestamps, order
):
    connection, _ = indexed_collections
    for index, timestamp in enumerate(timestamps):
        column = "scans" if index % 2 else "scan_progress"
        identity = "id" if column == "scans" else "scan_id"
        connection.execute(
            f"UPDATE {column} SET updated_at = ? WHERE {identity} = ?", (timestamp, SCAN_IDS[index])
        )
    before = connection.total_changes
    query = workbench_api["scan_history"].list_scans
    # Repeated helpers share a connection.
    for _ in range(2):
        pages = [query(connection, query_args(limit=1, offset=index)) for index in range(3)]
        scan = connection.execute("SELECT * FROM scans LIMIT 1").fetchone()
        assert workbench_api["get_scan_feedback"](connection, scan)["falsePositives"] == []
        assert [page["scans"][0]["scanId"] for page in pages] == [
            SCAN_IDS[index] for index in order
        ]
        assert [page["scans"][0]["updatedAt"] for page in pages] == [
            timestamps[index] for index in order
        ]
        assert [page["nextOffset"] for page in pages] == [1, 2, None]
    assert connection.total_changes == before


@pytest.mark.parametrize(
    ("older", "newer", "equal"),
    [
        ("2026-10-08T03:00:00+02:00", "2026-10-08T01:00:00.100000Z", False),
        ("2026-10-08T03:00:00.1+02:00", "2026-10-08t01:00:00.100000z", True),
        ("2026-10-08T01:00:00.1Z", "2026-10-08T01:00:00.12Z", False),
        (
            "2026-10-08T01:00:00." + "123456789" * 8 + "Z",
            "2026-10-08T01:00:00." + "234567891" * 8 + "Z",
            False,
        ),
    ],
)
def test_scan_start_chronology_keeps_latest_and_first_seen_queries_consistent(
    workbench_api, indexed_collections, older, newer, equal
):
    connection, targets = indexed_collections
    target_id = stable_target_id(targets[0])
    for scan_id, timestamp in zip(SCAN_IDS[:2], (older, newer)):
        connection.execute(
            "UPDATE scans SET target_id = ?, started_at = ?, updated_at = ? WHERE id = ?",
            (target_id, timestamp, "2026-10-08T04:00:00Z", scan_id),
        )
        connection.execute(
            "UPDATE scan_progress SET updated_at = ? WHERE scan_id = ?",
            ("2026-10-08T04:00:00Z", scan_id),
        )
    connection.execute(
        "UPDATE finding_occurrences SET finding_id = 'finding-0' WHERE id = 'occurrence-1'"
    )
    add_occurrence(connection, SCAN_IDS[1], "latest-only", finding_id="finding-1")
    before = connection.total_changes
    indexes = workbench_api["native_indexes"]
    findings = {
        row["findingId"]: row
        for row in indexes.list_global_findings(connection, query_args())["findings"]
    }
    assert findings["finding-1"]["confirmedInLatestScan"] is True
    assert findings["finding-0"]["knownSince"] == older
    assert findings["finding-0"]["knownScanIds"] == SCAN_IDS[:2]
    repository = indexes.list_repositories(connection, query_args(target_id=target_id))[
        "repositories"
    ][0]
    assert repository["latestScan"]["scanId"] == SCAN_IDS[1]
    history = workbench_api["scan_history"].list_scans(connection, query_args(target_id=target_id))[
        "scans"
    ]
    assert [scan["scanId"] for scan in history] == (SCAN_IDS[:2] if equal else SCAN_IDS[1::-1])
    assert connection.total_changes == before


@pytest.mark.parametrize("newer_status", ["complete", "running", "failed"])
def test_repository_latest_scan_uses_completion_order_without_hiding_active_scans(
    workbench_api, indexed_collections, newer_status
):
    connection, targets = indexed_collections
    target_id = stable_target_id(targets[0])
    connection.execute("UPDATE scans SET completion_sequence = completion_sequence + 100")
    for index, sequence in [(0, 2), (1, 1)]:
        connection.execute(
            "UPDATE scans SET target_id = ?, started_at = ?, completion_sequence = ?, status = ? WHERE id = ?",
            (
                target_id,
                f"2026-08-01T00:{index * 10:02d}:00Z",
                sequence if index == 0 or newer_status == "complete" else None,
                "complete" if index == 0 else newer_status,
                SCAN_IDS[index],
            ),
        )
    repository = workbench_api["native_indexes"].list_repositories(
        connection, query_args(target_id=target_id)
    )["repositories"][0]
    assert repository["latestScan"]["scanId"] == SCAN_IDS[0 if newer_status == "complete" else 1]


@pytest.mark.parametrize("in_transaction", [False, True])
def test_repository_index_keeps_one_scan_cohort(
    workbench_api, indexed_collections, tmp_path, in_transaction
):
    source, targets = indexed_collections
    new_scan = "00000000-0000-4000-8000-999999999999"
    target = stable_target_id(targets[0])
    query = workbench_api["native_indexes"].list_repositories
    with source:
        source.execute("DELETE FROM scans WHERE id = ?", (SCAN_IDS[1],))
    with wal_history(source, tmp_path) as (reader, writer):
        before = query(reader)
        if in_transaction:
            reader.execute("BEGIN")

        def concurrent_commit(cursor, values):
            # Commit as soon as the first repository row is readable.
            if reader.row_factory is concurrent_commit:
                reader.row_factory = sqlite3.Row
                with writer:
                    writer.execute(
                        "UPDATE security_targets SET display_name='renamed' WHERE id=?", (target,)
                    )
                    add_scan(
                        writer,
                        new_scan,
                        targets[0],
                        target_id=target,
                        started_at="2030-01-01T00:00:00Z",
                    )
                    writer.execute("DELETE FROM workspaces WHERE id=?", (SCAN_IDS[1],))
                    add_scan(
                        writer, SCAN_IDS[1], targets[1], target_id=stable_target_id(targets[1])
                    )
                    add_occurrence(writer, SCAN_IDS[1], "new-finding")
                    writer.executemany(
                        "INSERT INTO scan_progress (scan_id,updated_at) VALUES (?,?)",
                        [(new_scan, NOW), (SCAN_IDS[1], NOW)],
                    )
            return sqlite3.Row(cursor, values)

        reader.row_factory = concurrent_commit
        assert query(reader) == before
        assert reader.in_transaction is in_transaction
        reader.commit()
        after = query(reader)["repositories"]
        assert (
            after[0]["displayName"],
            after[0]["scanCount"],
            after[0]["latestScan"]["scanId"],
        ) == ("renamed", 2, new_scan)
        first = next(row for row in after if row["latestScan"]["scanId"] == SCAN_IDS[1])
        assert (first["scanCount"], first["openFindingsCount"]) == (1, 1)


def test_repository_summary_skips_projection_of_older_scans(
    workbench_api, indexed_collections, monkeypatch
):
    connection, targets = indexed_collections
    connection.execute("UPDATE scans SET target_id = ?", (stable_target_id(targets[0]),))
    indexes = workbench_api["native_indexes"]
    summarize = Mock(wraps=indexes.scan_history.scan_summary)
    monkeypatch.setattr(indexes.scan_history, "scan_summary", summarize)

    (repository,) = indexes.list_repositories(connection, query_args(status="scanned"))[
        "repositories"
    ]

    assert repository["scanCount"] == 3
    assert repository["latestScan"]["scanId"] == SCAN_IDS[2]
    summarize.assert_called_once()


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


def test_exact_scan_lookup_accepts_uppercase_uuid(workbench_api, indexed_collections):
    db, targets = indexed_collections
    scan_id = "a0000000-0000-4000-8000-00000000abcd"
    add_scan(db, scan_id, targets[0], target_id=stable_target_id(targets[0]))
    db.execute("INSERT INTO scan_progress (scan_id,updated_at) VALUES (?,?)", (scan_id, NOW))
    read = workbench_api["scan_history"].list_scans
    result = read(db, query_args(scan_id=scan_id.upper()))
    assert [row["scanId"] for row in result["scans"]] == [scan_id]
    assert read(db, query_args(scan_id=scan_id[:8]))["total"] == 0


def test_repository_activity_uses_all_scans_without_replacing_latest_scan(
    workbench_api, indexed_collections
):
    db, targets = indexed_collections
    target = stable_target_id(targets[0])
    db.execute(
        "UPDATE scans SET target_id = ?, status = 'running', started_at = ? WHERE id = ?",
        (target, "2030-01-01T01:00:00Z", SCAN_IDS[1]),
    )
    db.execute(
        "UPDATE scan_progress SET updated_at = '2030-01-01T03:00:00Z' WHERE scan_id = ?",
        (SCAN_IDS[0],),
    )
    db.execute("UPDATE scans SET updated_at = '2030-01-01T02:00:00Z' WHERE id = ?", (SCAN_IDS[2],))
    read = workbench_api["native_indexes"].list_repositories
    for sort, offset in (("updated_desc", 0), ("updated_asc", 1)):
        page = read(db, query_args(sort=sort, status="scanned", limit=1, offset=offset))
        (repository,) = page["repositories"]
        assert repository["targetId"] == target
        assert repository["latestScan"]["scanId"] == SCAN_IDS[1]


def test_running_repository_scan_uses_full_timestamp_precision(workbench_api, indexed_collections):
    db, targets = indexed_collections
    target = stable_target_id(targets[0])
    for scan_id, fraction in zip(SCAN_IDS[:2], ("123200", "123100")):
        db.execute(
            "UPDATE scans SET target_id = ?, status = 'running', started_at = ? WHERE id = ?",
            (target, f"2026-10-08T01:00:00.{fraction}Z", scan_id),
        )
    read = workbench_api["native_indexes"].list_repositories
    (row,) = read(db, query_args(sort="updated_desc", target_id=target))["repositories"]
    assert row["latestScan"]["scanId"] == SCAN_IDS[0]


def test_repository_duplicate_name_includes_unscanned_targets(workbench_api, indexed_collections):
    db, targets = indexed_collections
    db.execute("DELETE FROM scan_progress WHERE scan_id = ?", (SCAN_IDS[1],))
    db.execute(
        "UPDATE security_targets SET current_path = ? WHERE id = ?",
        (str(targets[1] / targets[0].name), stable_target_id(targets[1])),
    )
    read = workbench_api["native_indexes"].list_repositories
    for target in targets:
        args = query_args(sort="name_asc", target_id=stable_target_id(target))
        (row,) = read(db, args)["repositories"]
        assert row["duplicateName"] is (target != targets[2])


def test_sorted_index_pages_and_exact_scan_lookup(workbench_api, indexed_collections):
    db, targets = indexed_collections
    scans = workbench_api["scan_history"].list_scans
    repos = workbench_api["native_indexes"].list_repositories
    for read, collection in [(scans, "scans"), (repos, "repositories")]:
        page = read(db, query_args(sort="name_desc", limit=1, offset=1))
        assert page["total"] == 3 and page["nextOffset"] == 2
        assert page[collection][0]["targetPath"] == str(targets[1])
    for query in (SCAN_IDS[2], SCAN_IDS[2][-8:]):
        result = scans(db, query_args(query=query, limit=1))
        assert result["total"] == 1 and result["scans"][0]["scanId"] == SCAN_IDS[2]
    result = scans(db, query_args(scan_id=SCAN_IDS[2], target_id=stable_target_id(targets[0])))
    assert result["total"] == 0 and result["scans"] == []


def test_finding_page_and_total_share_triage_snapshot(
    workbench_api, indexed_collections, tmp_path, monkeypatch
):
    source, _ = indexed_collections
    with wal_history(source, tmp_path) as (reader, writer):
        with writer:
            writer.execute(
                "INSERT INTO finding_triage (occurrence_id,status,close_reason,updated_at) "
                "VALUES ('occurrence-0','closed','false_positive',?)",
                (NOW,),
            )

        history = workbench_api["scan_history"]
        read_rows = history.finding_occurrence_rows

        def reopen_after_read(*args, **kwargs):
            rows = read_rows(*args, **kwargs)
            with writer:
                writer.execute("DELETE FROM finding_triage WHERE occurrence_id = 'occurrence-0'")
            return rows

        args = query_args(scan_id=SCAN_IDS[0], status="open")
        query = workbench_api["list_findings"]
        with monkeypatch.context() as patch:
            patch.setattr(history, "finding_occurrence_rows", reopen_after_read)
            page = query(reader, args)["findingsPage"]
        assert page["findings"] == []
        assert page["nextOffset"] is None
        assert page["total"] == 0
        assert not reader.in_transaction
        assert query(reader, args)["findingsPage"]["total"] == 1


@pytest.mark.parametrize("sort", ["name_asc", "name_desc"])
@pytest.mark.parametrize(
    "newest",
    ["2026-01-01T11:30:00-01:00", "2026-01-01T12:00:00.000000001Z", "2026-01-02T03:30:00+15:00"],
)
def test_same_name_scan_pages_order_by_start_instant_then_id(
    workbench_api, indexed_collections, sort, newest
):
    db, targets = indexed_collections
    scans = workbench_api["scan_history"].list_scans
    starts = ["2026-01-01T12:00:00Z", "2026-01-01T13:00:00+01:00", newest]
    db.executemany(
        "UPDATE scans SET target_path = ?, started_at = ? WHERE id = ?",
        [(str(targets[0]), start, scan_id) for start, scan_id in zip(starts, SCAN_IDS)],
    )
    pages = [scans(db, query_args(sort=sort, limit=1, offset=i)) for i in range(3)]
    assert [page["scans"][0]["scanId"] for page in pages] == [SCAN_IDS[2], SCAN_IDS[0], SCAN_IDS[1]]


def test_occurrence_severity_sort_precedes_paging(workbench_api, indexed_collections):
    db, _ = indexed_collections
    add_occurrence(db, SCAN_IDS[0], "low", severity="low")
    query = workbench_api["scan_history"].finding_occurrence_rows
    first = query(db, SCAN_IDS[0], offset=0, limit=1, sort="severity_asc")
    assert first[0]["severity"] == "low"
    assert query(db, SCAN_IDS[0], offset=0, limit=1)[0]["severity"] == "high"


@pytest.mark.cross_platform
def test_occurrence_hash_is_scoped_to_one_scan(workbench_api, indexed_collections):
    db, _ = indexed_collections
    scan = SCAN_IDS[0]
    for i in range(19):
        add_occurrence(db, scan, f"extra-{i}")
    add_occurrence(db, scan, "historical-21", severity="low")
    key = hashlib.sha256(b"historical-21").hexdigest()

    def lookup(scan_id, occurrence_hash):
        args = query_args(scan_id=scan_id, occurrence_hash=occurrence_hash, limit=1)
        return workbench_api["list_findings"](db, args)["findingsPage"]

    page = lookup(scan, key)
    assert page["total"] == 1 and page["nextOffset"] is None
    assert page["findings"][0]["occurrenceId"] == "historical-21"
    assert lookup(SCAN_IDS[1], key)["total"] == 0
    assert lookup(scan, "0" * 64)["findings"] == []


@pytest.mark.parametrize(
    ("timestamps", "tied"), [(ORDER_CASES[0][0], False), (ORDER_CASES[1][0], True)]
)
def test_repository_pages_sort_by_activity_instant(
    workbench_api, indexed_collections, timestamps, tied
):
    connection, targets = indexed_collections
    for scan_id, timestamp in zip(SCAN_IDS, timestamps, strict=True):
        connection.execute("UPDATE scans SET updated_at = ? WHERE id = ?", (timestamp, scan_id))
        connection.execute(
            "UPDATE scan_progress SET updated_at = ? WHERE scan_id = ?", (timestamp, scan_id)
        )
    ids = [stable_target_id(target) for target in targets]
    read = workbench_api["native_indexes"].list_repositories
    for direction, ordered in (("desc", ids[::-1]), ("asc", ids)):
        expected = sorted(ids) if tied else ordered
        pages = [
            read(connection, query_args(sort=f"updated_{direction}", limit=1, offset=i))
            for i in range(3)
        ]
        assert [page["repositories"][0]["targetId"] for page in pages] == expected


@pytest.mark.parametrize(
    "coverage",
    [
        {},
        {"deferred": [{"reason": "General review work remains."}]},
        {
            "deferred": [{"candidateId": "candidate-1", "reason": "Review remains."}],
            "explicitExclusions": [{"candidateId": "candidate-1", "disposition": "not_applicable"}],
        },
    ],
    ids=["no-candidates", "general-review-work", "resolved-in-coverage"],
)
def test_scan_detail_skips_findings_artifacts_without_unresolved_candidates(
    workbench_api, indexed_collections, monkeypatch, coverage
):
    connection, _ = indexed_collections
    history = workbench_api["scan_history"]
    reads = []

    def read_artifact(scan_dir, name, label):
        reads.append((scan_dir.name, name))
        return (coverage if name == "coverage.json" else {"findings": []}), b""

    monkeypatch.setattr(history, "_read_scan_local_json_bytes", read_artifact)
    connection.execute("UPDATE scans SET status = 'running' WHERE id = ?", (SCAN_IDS[0],))
    scan = connection.execute("SELECT * FROM scans WHERE id = ?", (SCAN_IDS[0],)).fetchone()

    assert (
        history.saved_unresolved_candidate_count(scan, workbench_api["verify_manifest_binding"])
        == 0
    )
    assert reads == [(SCAN_IDS[0], "scan-manifest.json"), (SCAN_IDS[0], "coverage.json")]


def test_scan_detail_reads_findings_to_resolve_saved_candidates(
    workbench_api, indexed_collections, monkeypatch
):
    connection, _ = indexed_collections
    history = workbench_api["scan_history"]
    reads = []
    coverage = {
        "deferred": [
            {"candidateId": "candidate-confirmed", "reason": "Validation is pending."},
            {"candidateId": "candidate-pending", "reason": "Validation is pending."},
        ]
    }
    findings = {"findings": [{"provenance": {"candidateId": "candidate-confirmed"}}]}

    def read_artifact(scan_dir, name, label):
        reads.append((scan_dir.name, name))
        return (coverage if name == "coverage.json" else findings), b""

    monkeypatch.setattr(history, "_read_scan_local_json_bytes", read_artifact)
    connection.execute("UPDATE scans SET status = 'running' WHERE id = ?", (SCAN_IDS[0],))
    scan = connection.execute("SELECT * FROM scans WHERE id = ?", (SCAN_IDS[0],)).fetchone()

    assert (
        history.saved_unresolved_candidate_count(scan, workbench_api["verify_manifest_binding"])
        == 1
    )
    assert reads == [
        (SCAN_IDS[0], "scan-manifest.json"),
        (SCAN_IDS[0], "coverage.json"),
        (SCAN_IDS[0], "findings.json"),
    ]


@pytest.mark.parametrize(
    ("arguments", "expected_ids"),
    [
        (None, SCAN_IDS),
        ({"limit": None}, SCAN_IDS),
        ({"limit": 1}, SCAN_IDS[:1]),
        ({"limit": 1, "offset": 1}, SCAN_IDS[1:2]),
        ({"query": "missing"}, []),
    ],
)
def test_scan_list_does_not_read_candidate_artifacts(
    workbench_api, indexed_collections, monkeypatch, arguments, expected_ids
):
    connection, _ = indexed_collections
    history = workbench_api["scan_history"]

    def reject_artifact_read(*arguments):
        raise AssertionError("Listing scans must not load candidate artifacts.")

    monkeypatch.setattr(history, "_read_scan_local_json_bytes", reject_artifact_read)
    result = history.list_scans(connection, query_args(**arguments) if arguments else None)

    assert [scan["scanId"] for scan in result["scans"]] == expected_ids
    assert all("unresolved" not in scan["progress"]["candidates"] for scan in result["scans"])


@pytest.mark.parametrize(
    ("arguments", "expected_ids", "next_offset"),
    [
        (None, SCAN_IDS[::-1], None),
        ({"limit": 1}, [SCAN_IDS[2]], 1),
        ({"limit": 1, "offset": 1}, [SCAN_IDS[1]], 2),
        ({"limit": 1, "query": "needle"}, [SCAN_IDS[1]], 1),
        ({"query": "missing"}, [], None),
        ({"status": "not_scanned"}, [], None),
    ],
)
def test_repository_list_does_not_read_candidate_artifacts(
    workbench_api, indexed_collections, monkeypatch, tmp_path, arguments, expected_ids, next_offset
):
    connection, _ = indexed_collections
    for index, scan_id in enumerate(SCAN_IDS):
        history_id = f"20000000-0000-4000-8000-{index:012d}"
        connection.execute(
            """
            INSERT INTO scans (id, workspace_id, target_id, target_path, target_revision,
                scope, mode, scan_dir, status, phase, started_at, created_at, updated_at)
            SELECT ?, workspace_id, target_id, target_path, target_revision,
                scope, mode, ?, 'running', 'discovery', ?, created_at, updated_at
            FROM scans WHERE id = ?
            """,
            (history_id, str(tmp_path / history_id), "2025-01-01T00:00:00Z", scan_id),
        )
        connection.execute(
            "INSERT INTO scan_progress (scan_id, updated_at) VALUES (?, ?)",
            (history_id, "2026-08-02T00:00:00Z"),
        )
    history = workbench_api["scan_history"]

    def reject_artifact_read(*arguments):
        raise AssertionError("Listing repositories must not load candidate artifacts.")

    monkeypatch.setattr(history, "_read_scan_local_json_bytes", reject_artifact_read)
    result = workbench_api["native_indexes"].list_repositories(
        connection, query_args(**arguments) if arguments is not None else None
    )

    assert [repository["latestScan"]["scanId"] for repository in result["repositories"]] == (
        expected_ids
    )
    assert all(repository["scanCount"] == 2 for repository in result["repositories"])
    assert all(
        "unresolved" not in repository["latestScan"]["progress"]["candidates"]
        for repository in result["repositories"]
    )
    assert result.get("nextOffset") == next_offset


def test_repository_history_stops_reading_rows_at_invalid_summary(
    workbench_api, indexed_collections
):
    connection, _ = indexed_collections
    connection.execute("UPDATE scans SET cost_json = '{'")
    factory = connection.row_factory
    rows = []

    def track_rows(cursor, values):
        row = factory(cursor, values)
        if "repository_id" in row.keys():
            rows.append(row["id"])
        return row

    connection.row_factory = track_rows
    try:
        with pytest.raises(ValueError, match="Expecting property name"):
            workbench_api["native_indexes"].list_repositories(connection)
    finally:
        connection.row_factory = factory
    assert len(rows) == 1
