"""Upgrade the historical checkpoint-head schemas while preserving frozen scan evidence."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing

import pytest
from test_workbench_setup_and_migrations import (
    insert_deep_run,
    insert_historical_row,
    insert_legacy_scan,
)

HEAD_MIGRATION = "freeze stopped scan checkpoint selections"
OLD_TIMESTAMP = "2026-07-01T00:00:00Z"


@pytest.mark.parametrize(
    ("last_regular", "head_version", "gaps", "discovery_column"),
    [
        (56, None, (), True),
        (56, 57, (), True),
        (46, 47, (), False),
        (46, 47, (), True),
        (47, 48, (), True),
        (49, 50, (), True),
        (51, 52, (), True),
        (51, 53, (), True),
        (53, 54, (), True),
        (46, 47, (43,), False),
        (46, 47, (44, 45, 46), False),
    ],
)
def test_frozen_checkpoint_head_migration_preserves_scan_state(
    workbench_api, last_regular, head_version, gaps, discovery_column
):
    # A preview installed the heads column before its final migration number.
    history = [
        (v, name, sql)
        for v, name, sql in workbench_api["MIGRATIONS"]
        if v <= last_regular and v not in gaps
    ]
    if head_version:
        history.append(
            (
                head_version,
                HEAD_MIGRATION,
                "ALTER TABLE scans ADD COLUMN retained_checkpoint_heads_json TEXT;",
            )
        )
    heads = json.dumps({"workers/review": "workers/review/checkpoints/" + "a" * 64 + ".json"})
    sources = json.dumps({"workers/review/result.json": "b" * 64})
    context = json.dumps("Original discovery context") if discovery_column else None
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        workbench_api["apply_schema_migrations"](
            db, tuple(history), lambda: OLD_TIMESTAMP, workbench_api["backfill_security_targets"]
        )
        if discovery_column and last_regular < 47:
            db.execute("ALTER TABLE deep_scan_runs ADD COLUMN discovery_user_context_json TEXT")
        insert_historical_row(
            db,
            "security_targets",
            OLD_TIMESTAMP,
            id="target",
            current_path="target",
            display_name="Target",
        )
        insert_historical_row(db, "workspaces", OLD_TIMESTAMP, id="legacy-workspace")
        insert_legacy_scan(db, OLD_TIMESTAMP, id="running", mode="deep", target_id="target")
        insert_legacy_scan(
            db,
            OLD_TIMESTAMP,
            id="failed",
            mode="deep",
            scan_dir="failed",
            status="failed",
            target_id="target",
            failure_message="Original stop reason.",
            retained_source_digests_json=sources,
            **({"retained_checkpoint_heads_json": heads} if head_version else {}),
        )
        insert_deep_run(
            db,
            OLD_TIMESTAMP,
            scan_id="failed",
            status="failed",
            phase="terminal",
            stop_after_no_new=7,
            **({"discovery_user_context_json": context} if discovery_column else {}),
        )
        original = [dict(row) for row in db.execute("SELECT * FROM scans ORDER BY id")]

        workbench_api["apply_migrations"](db)
        for old, row in zip(original, db.execute("SELECT * FROM scans ORDER BY id"), strict=True):
            assert old.items() <= dict(row).items()
        if head_version is None:
            db.execute(
                "UPDATE scans SET retained_checkpoint_heads_json=? WHERE id='failed'", (heads,)
            )
        workbench_api["apply_migrations"](db)
        assert [
            row[0]
            for row in db.execute("SELECT retained_checkpoint_heads_json FROM scans ORDER BY id")
        ] == [heads, None]
        assert tuple(
            db.execute(
                "SELECT discovery_user_context_json,terminal_reviewed_surface_count FROM deep_scan_runs"
            ).fetchone()
        ) == (context, None)
        versions = db.execute(
            "SELECT version,name,applied_at FROM schema_migrations ORDER BY version"
        ).fetchall()
        assert [(v, name) for v, name, _ in versions] == [
            (v, name) for v, name, _ in workbench_api["MIGRATIONS"]
        ]
        times = {v: t for v, _, t in versions}
        if head_version:
            assert times[57] == OLD_TIMESTAMP
        if last_regular >= 47:
            assert times[47] == OLD_TIMESTAMP
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_current_checkpoint_schema_reader_does_not_wait_for_writer(workbench_api, tmp_path):
    database_path = tmp_path / "workbench.sqlite3"
    migrate = workbench_api["apply_migrations"]
    with closing(sqlite3.connect(database_path)) as writer:
        writer.row_factory = sqlite3.Row
        writer.execute("PRAGMA journal_mode = WAL")
        migrate(writer)
        writer.execute("BEGIN IMMEDIATE")
        with closing(sqlite3.connect(database_path, timeout=0)) as reader:
            reader.row_factory = sqlite3.Row
            migrate(reader)
