"""Exercise upgrades from Deep Scan preview schema histories."""

import pytest
from test_workbench_setup_and_migrations import (
    EXPECTED_MIGRATIONS,
    SCHEMA,
    apply_historical_migrations,
    historical_database,
)
from workbench_db import apply_migrations


@pytest.mark.parametrize(
    "snapshot",
    [
        "early",
        "previous",
        "current",
        "before-refresh",
        "f57",
        "f58",
        "previous-head",
        "before-worker-usage",
        "before-log-boundaries",
        "before-repository-migrations",
        "before-preview-coordination",
        "previous-writer",
        "pre-handoff",
    ],
)
def test_original_deep_scan_history_upgrades_without_skipping_local_embeddings(
    snapshot: str,
) -> None:
    original_versions = {
        "preserve original deep scan discovery context": 44,
        "retain deep scan attempts and exact merge inputs": 45,
        "persist selected deep scan finalization input": 46,
        "freeze stopped scan checkpoint selections": 47,
        "bind original deep scan parent usage turn": 48,
        "bind original deep scan execution settings": 51,
    }
    first_preview_version = {
        "before-worker-usage": 64,
        "before-log-boundaries": 64,
        "before-repository-migrations": 67,
        "before-preview-coordination": 73,
        "previous-writer": 82,
        "pre-handoff": 83,
    }.get(snapshot)
    if first_preview_version is not None:
        names = dict(EXPECTED_MIGRATIONS)
        original_versions = {
            names[version]: first_preview_version + index
            for index, version in enumerate((92, 93, 94, 95, 88))
        }
        if snapshot == "before-worker-usage":
            original_versions[names[88]] = 63
        elif snapshot == "pre-handoff":
            original_versions[names[88]] = 88
    elif snapshot != "early":
        original_versions = {
            name: version
            - {
                "previous": 7,
                "current": 6,
                "before-refresh": 4,
                "f57": 2,
                "f58": 1,
                "previous-head": 0,
            }[snapshot]
            for version, name in enumerate(original_versions, 54)
        }
    timestamp = "2026-01-01T00:00:00Z"
    historical = [
        (original_versions.get(name, version), name, sql)
        for version, name, sql in SCHEMA.MIGRATIONS
        if version
        <= (
            {
                "before-worker-usage": 62,
                "before-log-boundaries": 63,
                "before-repository-migrations": 66,
                "before-preview-coordination": 72,
                "previous-writer": 81,
                "pre-handoff": 82,
                "early": 43,
                "previous": 46,
                "current": 47,
                "before-refresh": 49,
                "f57": 51,
                "f58": 52,
                "previous-head": 53,
            }[snapshot]
        )
        or name in original_versions
    ]
    with historical_database(1) as connection:
        apply_historical_migrations(connection, historical, timestamp)
        connection.execute(
            "INSERT INTO workspaces (id, created_at, updated_at) VALUES ('workspace', ?, ?)",
            (timestamp, timestamp),
        )
        connection.execute(
            """INSERT INTO scans (id, workspace_id, target_path, target_revision, scope,
                mode, scan_dir, status, phase, started_at, created_at, updated_at)
            VALUES ('scan', 'workspace', '/synthetic/repository', 'revision', '.',
                'deep', '/synthetic/scan', 'running', 'discovery', ?, ?, ?)""",
            (timestamp, timestamp, timestamp),
        )
        connection.execute(
            """INSERT INTO deep_scan_runs (scan_id, schema_version, workflow_version,
                status, phase, workers, subagents, stop_after_no_new, max_discovery_runs,
                discovery_user_context, finalization_input_json, usage_owner_json,
                execution_settings_json, created_at, updated_at)
            VALUES ('scan', 1, 'deep-scan-mcp/v1', 'running', 'discovery', 2, 0, 2, 10,
                'original context', '{"result":"original"}', '{"turn":"original"}',
                '{"model":"synthetic"}', ?, ?)""",
            (timestamp, timestamp),
        )
        connection.commit()
        original = dict(connection.execute("SELECT * FROM deep_scan_runs").fetchone())

        apply_migrations(connection)

        upgraded = dict(connection.execute("SELECT * FROM deep_scan_runs").fetchone())
        assert {key: upgraded[key] for key in original} == original
        assert upgraded["discovery_user_context_json"] is None
        assert connection.execute("SELECT * FROM local_finding_embeddings").fetchall() == []
        assert "cache_key" in {
            row["name"] for row in connection.execute("PRAGMA table_info(finding_embeddings)")
        }
        assert (
            connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' "
                "AND name = 'invalidate_local_finding_embedding'"
            ).fetchone()
            is not None
        )
        recorded = [
            tuple(row)
            for row in connection.execute(
                "SELECT version, name, applied_at FROM schema_migrations ORDER BY version"
            )
        ]
        assert [(version, name) for version, name, _ in recorded] == EXPECTED_MIGRATIONS
        assert all(
            applied_at == timestamp for _, name, applied_at in recorded if name in original_versions
        )
        apply_migrations(connection)
        assert [
            tuple(row)
            for row in connection.execute(
                "SELECT version, name, applied_at FROM schema_migrations ORDER BY version"
            )
        ] == recorded


@pytest.mark.parametrize("version", [83, 88, 92, 93, 94, 95])
def test_conflicting_deep_scan_receipt_preserves_database(version: int) -> None:
    with historical_database(73) as connection:
        connection.execute(
            "INSERT INTO schema_migrations VALUES (?, 'other preview', 'original')", (version,)
        )
        connection.commit()
        before = list(connection.iterdump())
        with pytest.raises(
            SystemExit, match=f"Unsupported workbench migration receipt at version {version}"
        ):
            apply_migrations(connection)
        assert list(connection.iterdump()) == before


def test_repository_preview_history_keeps_original_application_times_after_budget_upgrade():
    with historical_database(72) as connection:
        connection.execute("DROP TRIGGER retain_unverified_deep_scan_worker_attempt")
        connection.execute("ALTER TABLE deep_scan_runs DROP COLUMN worker_usage_gap")
        connection.execute("DELETE FROM schema_migrations WHERE version = 63")
        for column in (
            "log_completed_at",
            "windows_resume_output_identity",
            "windows_resume_target_identity",
        ):
            connection.execute(f"ALTER TABLE scans DROP COLUMN {column}")
        connection.execute("DELETE FROM schema_migrations WHERE version BETWEEN 64 AND 66")
        for version in range(67, 72):
            connection.execute(
                "UPDATE schema_migrations SET version = ?, applied_at = ? WHERE version = ?",
                (version - 4, f"preview-{version - 4}", version),
            )

        apply_migrations(connection)
        apply_migrations(connection)
        assert [
            tuple(row)
            for row in connection.execute(
                "SELECT version, applied_at FROM schema_migrations "
                "WHERE version BETWEEN 67 AND 71 ORDER BY version"
            )
        ] == [(version, f"preview-{version - 4}") for version in range(67, 72)]
        assert (
            connection.execute("SELECT name FROM schema_migrations WHERE version = 63").fetchone()[
                0
            ]
            == "retain unverified Deep Scan worker attempts"
        )
        assert "worker_usage_gap" in {
            row["name"] for row in connection.execute("PRAGMA table_info(deep_scan_runs)")
        }
