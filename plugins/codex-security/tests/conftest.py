"""Provide an isolated in-memory workbench database for each test using a shared migrated schema."""

from __future__ import annotations

import argparse
import io
import runpy
import sqlite3
import sys
import uuid
from contextlib import closing
from pathlib import Path

import pytest

pytest.register_assert_rewrite("publication_fixtures")
from publication_fixtures import (  # noqa: F401 -- pytest discovers these shared fixtures here.
    deadline_scan,
    finish_after_crashes,
    publication_scan,
    saturated_scan,
)


@pytest.fixture(scope="session")
def workbench_api():
    """Return the script globals used to exercise the workbench directly without starting its CLI."""
    script = Path(__file__).resolve().parents[1] / "scripts" / "workbench_db.py"
    return runpy.run_path(str(script), run_name="codex_security_test_workbench")


@pytest.fixture(scope="session")
def workbench_schema(workbench_api):
    # Only the schema is shared. Each test receives its own database below.
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        workbench_api["apply_migrations"](connection)
        yield connection


@pytest.fixture
def workbench_db(workbench_schema):
    """Yield a fresh in-memory copy of the migrated schema with foreign keys enabled and named rows."""
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        workbench_schema.backup(connection)
        yield connection


@pytest.fixture
def pending_generation(workbench_api, tmp_path, monkeypatch):
    """Prepare a sealed scan and a claimed initial patch generation in the real workbench."""
    from workbench_test_support import (
        PendingGeneration,
        archive_registration_args,
        write_completed_contract,
    )

    state, target, output = tmp_path / "state", tmp_path / "target", tmp_path / "scan"
    target.mkdir()
    (target / "source.txt").write_bytes(b"before\n")
    output.mkdir(mode=0o700)
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "home"))
    with closing(workbench_api["connect"]()) as connection:
        scan_id = workbench_api["register_cli_scan"](
            connection, archive_registration_args(target, output)
        )["scanId"]
        write_completed_contract(output, scan_id, target, relative_path="source.txt")
        completed = workbench_api["complete_scan"](
            connection, argparse.Namespace(scan_id=scan_id, cost_json=None, claim_token=None)
        )["scan"]
        occurrence = completed["findings"][0]["occurrenceId"]
        with monkeypatch.context() as arg_patch:
            arg_patch.setattr(
                sys,
                "argv",
                [
                    "workbench",
                    "set-finding-remediation",
                    "--occurrence-id",
                    occurrence,
                    "--request-id",
                    str(uuid.uuid4()),
                    "--action-token",
                    str(uuid.uuid4()),
                    "--expected-version",
                    "1",
                    "--state",
                    "generated",
                    "--patch-stdin",
                ],
            )
            args = workbench_api["parse_args"]("")
        workbench_api["request_finding_remediation"](connection, args)
        patch = b"--- a/source.txt\n+++ b/source.txt\n@@ -1 +1 @@\n-before\n+after\n"
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(patch)))
        yield PendingGeneration(
            connection, state, target, output, scan_id, args, patch, workbench_api
        )
