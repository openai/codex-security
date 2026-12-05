"""Access persisted workbench rows directly in tests."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path


@contextmanager
def workbench_transaction(state_dir: Path) -> Iterator[sqlite3.Connection]:
    """Commit or roll back the test transaction before closing its connection."""
    with closing(sqlite3.connect(state_dir / "workbench.sqlite3")) as connection, connection:
        yield connection


def read_scan_fields(state_dir: Path, scan_id: str, *columns: str) -> tuple | None:
    with workbench_transaction(state_dir) as connection:
        return connection.execute(
            f"SELECT {', '.join(columns)} FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()


def set_scan_fields(state_dir: Path, scan_id: str, **fields: object) -> None:
    assignments = ", ".join(f"{column} = ?" for column in fields)
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            f"UPDATE scans SET {assignments} WHERE id = ?", (*fields.values(), scan_id)
        )


def set_run_age(state_dir: Path, scan_id: str, elapsed: timedelta) -> None:
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE deep_scan_runs SET created_at = ? WHERE scan_id = ?",
            ((datetime.now(timezone.utc) - elapsed).isoformat(), scan_id),
        )


def mark_run_saturated(state_dir: Path, scan_id: str, manifest: Path | None) -> None:
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            """
            UPDATE deep_scan_runs
            SET status = 'succeeded', phase = 'terminal', terminal_reason = 'saturated',
                manifest_path = ?, completed_at = updated_at
            WHERE scan_id = ?
            """,
            (str(manifest) if manifest is not None else None, scan_id),
        )
