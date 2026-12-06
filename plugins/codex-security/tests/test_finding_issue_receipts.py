"""Verify that issue receipts stay bound to their finding and that inspection preserves local state."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import uuid
from contextlib import closing
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import quote

import pytest
from workbench_test_support import load_script, run_workbench, write_completed_contract

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = load_script("validate_scan_contract")
SCHEMA = load_script("workbench_schema")
RECEIPT_MIGRATION = next(
    version
    for version, name, _ in SCHEMA.MIGRATIONS
    if name == "share finding issue receipts across trackers"
)
LINEAR = {"type": "linear", "teamId": "team-example"}
JIRA = {"type": "jira", "cloudId": "site-example", "projectId": "10001"}


@pytest.mark.cross_platform
@pytest.mark.parametrize("root", ["C:\\", "\\\\server\\share\\"])
@pytest.mark.parametrize("near_byte_limit", [False, True])
def test_inspection_windows_filename_spelling(source, monkeypatch, root, near_byte_limit) -> None:
    publication = load_script("workbench_publication")
    scan_dir, validated = source
    payload = {"action": "inspect", "scanDirectory": str(scan_dir), "destination": LINEAR}
    directory = PureWindowsPath(root) / ("s" * (240 - len(root))) / "state #% é"
    if near_byte_limit:
        directory /= "界" * 200
        remaining = 1030 - len(str(directory / "workbench.sqlite3").encode("utf-8")) - 1
        directory /= "s" * remaining
    ordinary = directory / "workbench.sqlite3"
    if near_byte_limit:
        assert len(str(ordinary).encode("utf-8")) == 1030
    else:
        assert len(str(directory)) < 260 <= len(str(ordinary))
    expected = (
        ("\\\\?\\UNC\\" + str(ordinary)[2:])
        if root.startswith("\\\\")
        else "\\\\?\\" + str(ordinary)
    )
    stat = Mock()

    class Filename(PureWindowsPath):
        def stat(self):
            return stat(str(self))

    path = Filename(ordinary)
    connect = Mock(return_value=sqlite3.connect(":memory:"))
    monkeypatch.setattr(publication, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(publication, "validate_contract", lambda _: validated)
    monkeypatch.setattr(publication, "Path", Filename)
    monkeypatch.setattr(publication.sqlite3, "connect", connect)

    result = publication.finding_issues(SimpleNamespace(database_path=lambda: path), payload)

    assert result["storeExists"] is True
    assert {"stat": stat.call_args.args[0], "uri": connect.call_args.args[0]} == {
        "stat": expected,
        "uri": f"file:{quote(str(ordinary) if near_byte_limit else expected, safe='')}?mode=ro",
    }
    assert connect.call_args.kwargs == {"uri": True, "timeout": 5}


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires native Windows extended-length paths")
@pytest.mark.parametrize("extended", [False, True])
def test_inspection_native_windows_filename_boundary(
    tmp_path: Path, source, issues, monkeypatch, extended: bool
) -> None:
    scan_dir, validated = source
    windows_files = load_script("windows_scan_local_files")
    directory = tmp_path / ("s" * (244 - len(str(tmp_path))) + " #% é")
    path = directory / "workbench.sqlite3"
    assert len(str(path)) >= 260
    native_path = Path(windows_files._extended_path(path))
    legacy_database(native_path, validated, LINEAR)
    original = native_path.read_bytes()

    monkeypatch.setenv(
        "CODEX_SECURITY_STATE_DIR", str(native_path.parent if extended else directory)
    )
    result = issues(scan_dir, "inspect")

    assert result["storeExists"] is True
    assert result["receipts"][0]["issueIdentifier"] == "SEC-101"
    assert native_path.read_bytes() == original
    assert list(native_path.parent.iterdir()) == [native_path]


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires native Windows SQLite")
def test_inspection_native_windows_sqlite_byte_limit(
    tmp_path: Path, source, issues, monkeypatch
) -> None:
    scan_dir, validated = source
    seed = tmp_path / "seed" / "workbench.sqlite3"
    legacy_database(seed, validated, LINEAR)
    original = seed.read_bytes()

    # Use multiple components so only the complete SQLite filename reaches the byte limit.
    directory = tmp_path
    while 1030 - len(str(directory / seed.name).encode("utf-8")) > 180:
        directory /= "界" * 40
    padding = 1030 - len(str(directory / seed.name).encode("utf-8")) - 1
    path = directory / ("s" * padding) / seed.name
    assert len(str(path).encode("utf-8")) == 1030
    native_path = Path(load_script("windows_scan_local_files")._extended_path(path))
    native_path.parent.mkdir(parents=True)
    native_path.write_bytes(original)

    # The compatibility case requires SQLite to support the ordinary name on this host.
    try:
        connection = sqlite3.connect(
            load_script("snapshot_sqlite").readonly_sqlite_uri(path), uri=True
        )
    except sqlite3.OperationalError as exc:
        if str(exc) == "unable to open database file":
            pytest.skip("native SQLite cannot open the ordinary 1,030-byte control filename")
        raise
    with closing(connection):
        assert connection.execute("SELECT external_id FROM finding_publications").fetchone() == (
            "SEC-101",
        )

    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(path.parent))
    result = issues(scan_dir, "inspect")
    assert result["storeExists"] is True
    assert result["receipts"][0]["issueIdentifier"] == "SEC-101"
    assert native_path.read_bytes() == original
    assert list(native_path.parent.iterdir()) == [native_path]


@pytest.fixture
def source(tmp_path: Path) -> tuple[Path, dict]:
    scan_dir = tmp_path / "scan"
    shutil.copytree(PLUGIN_ROOT / "examples" / "completed-scan", scan_dir)
    return scan_dir, VALIDATOR.validate_contract(scan_dir)


def receipt_for(validated: dict, **fields) -> dict:
    finding = validated["findings"]["findings"][0]
    return {
        "findingId": finding["findingId"],
        "occurrenceId": finding["occurrenceId"],
        "issueIdentifier": "SEC-101",
        "operation": "create",
        **fields,
    }


@pytest.fixture
def issues(workbench_api, monkeypatch, tmp_path):
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(tmp_path / "state"))

    def invoke(scan_dir, action, *, destination=LINEAR, **fields):
        return workbench_api["publication"].finding_issues(
            workbench_api["_WORKBENCH_PUBLICATION_CONTEXT"],
            {
                "action": action,
                "scanDirectory": str(scan_dir),
                "destination": destination,
                **fields,
            },
        )

    return invoke


def legacy_database(path: Path, validated: dict, destination: dict) -> None:
    path.parent.mkdir()
    with closing(sqlite3.connect(path)) as connection:
        connection.row_factory = sqlite3.Row
        SCHEMA.apply_migrations(
            connection,
            tuple(migration for migration in SCHEMA.MIGRATIONS if migration[0] < RECEIPT_MIGRATION),
            lambda: "2026-01-01T00:00:00Z",
            lambda _: None,
        )
        receipt = receipt_for(validated)
        connection.execute(
            "INSERT INTO finding_publications (scan_id, finding_id, occurrence_id, destination_type, "
            "team_id, project_id, external_id, external_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                validated["manifest"]["scan"]["id"],
                receipt["findingId"],
                receipt["occurrenceId"],
                "linear",
                destination["teamId"],
                destination.get("projectId"),
                "SEC-101",
                "https://linear.app/example/issue/SEC-101",
                "2026-01-01T00:00:00Z",
            ),
        )
        connection.commit()


def test_inspection_of_portable_source_does_not_create_state(tmp_path, source, issues) -> None:
    scan_dir, validated = source
    state = tmp_path / "state"
    result = issues(scan_dir, "inspect")
    assert result["scanId"] == validated["manifest"]["scan"]["id"]
    assert result["receipts"] == []
    assert result["storeExists"] is False
    assert not state.exists()


@pytest.mark.skipif(
    os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0,
    reason="requires Unix file permissions",
)
@pytest.mark.parametrize("action", ["inspect", "record"])
def test_inaccessible_state_preserves_sqlite_open_error(tmp_path, source, action) -> None:
    scan_dir, validated = source
    state = tmp_path / "state"
    state.mkdir(mode=0o000)
    try:
        with pytest.raises(PermissionError):
            (state / "workbench.sqlite3").stat()
        result = run_workbench(
            state,
            "finding-issues",
            input_text=json.dumps(
                {
                    "action": action,
                    "scanDirectory": str(scan_dir),
                    "destination": LINEAR,
                    **({"receipts": [receipt_for(validated)]} if action == "record" else {}),
                }
            ),
            check=False,
        )
        assert result["returncode"] != 0
        assert "sqlite3.OperationalError: unable to open database file" in result["stderr"]
    finally:
        state.chmod(0o700)


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux filename bytes")
def test_inspects_recorded_receipt_in_state_path_with_non_utf8_bytes(tmp_path, source) -> None:
    state = tmp_path / os.fsdecode(b"state-\xff?#%")
    scan_dir, validated = source
    receipt = receipt_for(validated)
    request = {"scanDirectory": str(scan_dir), "destination": LINEAR}
    run_workbench(
        state,
        "finding-issues",
        input_text=json.dumps({**request, "action": "record", "receipts": [receipt]}),
    )
    result = run_workbench(
        state, "finding-issues", input_text=json.dumps({**request, "action": "inspect"})
    )
    assert result["receipts"][0]["issueIdentifier"] == receipt["issueIdentifier"]


@pytest.mark.parametrize(
    "project,key",
    [
        (None, '["linear","équipe-example",null]'),
        ("project-example", '["linear","équipe-example","project-example"]'),
    ],
)
def test_legacy_receipts_are_read_without_migration_and_preserved_on_upgrade(
    tmp_path: Path, source, issues, project: str | None, key
) -> None:
    scan_dir, validated = source
    destination = {"type": "linear", "teamId": "équipe-example"}
    if project is not None:
        destination["projectId"] = project
    state = tmp_path / "state"
    path = state / "workbench.sqlite3"
    legacy_database(path, validated, destination)
    original = path.read_bytes()
    inspected = issues(scan_dir, "inspect", destination=destination)
    assert inspected["storeExists"] is True
    assert inspected["receipts"] == [
        {
            **receipt_for(validated),
            "scanId": validated["manifest"]["scan"]["id"],
            "url": "https://linear.app/example/issue/SEC-101",
        }
    ]
    assert path.read_bytes() == original
    prepared = issues(scan_dir, "prepare", destination=destination)
    assert prepared["receipts"] == []
    assert prepared["storeExists"] is True
    assert issues(scan_dir, "inspect", destination=destination) == inspected
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute(
            "SELECT destination_key FROM finding_issue_receipts"
        ).fetchone() == (key,)


def test_records_id_only_acceptance_and_preserves_url_across_readback(tmp_path, source, issues):
    directory, validated = source
    scan_id = validated["manifest"]["scan"]["id"]
    accepted = receipt_for(validated)
    url = "https://issues.example.test/browse/SEC-101"
    failed = {"status": "failed", "error": "Read denied; diagnostic sk-synthetic-value"}

    def record(**fields):
        result = issues(directory, "record", destination=JIRA, receipts=[{**accepted, **fields}])
        (receipt,) = result["receipts"]
        return receipt

    assert record() == {**accepted, "scanId": scan_id}
    record(url=url, readback={"status": "verified"})
    replay = record(url="https://issues.example.test/browse/SEC-999", readback=failed)
    assert replay == {**accepted, "scanId": scan_id, "url": url, "readback": failed}
    assert record() == replay
    updated = record(operation="update", readback={"status": "verified"})
    reused = record(operation="reuse", readback={"status": "verified"})
    assert [updated["operation"], reused["operation"]] == ["update", "reuse"]
    assert issues(directory, "inspect", destination=JIRA)["receipts"] == [replay, updated, reused]
    with closing(sqlite3.connect(tmp_path / "state" / "workbench.sqlite3")) as connection:
        assert connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_destination_scope_is_part_of_receipt_identity(source, issues) -> None:
    scan_dir, validated = source
    accepted = receipt_for(validated)
    destinations = (
        LINEAR,
        {**JIRA, "cloudId": "other-site"},
        {**JIRA, "projectId": "10002"},
        {"type": "github-issue", "hostname": "github.example.test", "repository": "example/repo"},
        {"type": "github-issue", "hostname": "github.com", "repository": "example/other"},
        {"type": "linear", "teamId": "different-team"},
        {"type": "linear", "teamId": "team-example", "projectId": "project-example"},
        JIRA,
        {"type": "github-issue", "hostname": "github.com", "repository": "example/repo"},
        {"type": "github-advisory", "hostname": "github.com", "repository": "example/repo"},
    )
    for index, destination in enumerate(destinations):
        issues(
            scan_dir,
            "record",
            destination=destination,
            receipts=[{**accepted, "issueIdentifier": f"SEC-{index}"}],
        )
    for index, destination in enumerate(destinations):
        (receipt,) = issues(scan_dir, "inspect", destination=destination)["receipts"]
        assert receipt["issueIdentifier"] == f"SEC-{index}"


def test_issue_tracks_occurrences_of_one_finding_per_destination(tmp_path, issues):
    target = tmp_path / "target"
    target.mkdir()

    def sealed(name, anchor, operation):
        directory = tmp_path / name
        directory.mkdir()
        write_completed_contract(directory, str(uuid.uuid4()), target, identity_anchor=anchor)
        VALIDATOR.FINALIZER.finalize_scan(directory)
        return directory, receipt_for(VALIDATOR.validate_contract(directory), operation=operation)

    first, create = sealed("first", "original", "create")
    second, reuse = sealed("second", "original", "reuse")
    other, conflict = sealed("different", "unrelated", "update")
    assert create["findingId"] == reuse["findingId"] != conflict["findingId"]
    assert create["occurrenceId"] != reuse["occurrenceId"]
    (created,) = issues(first, "record", receipts=[create])["receipts"]
    assert issues(second, "inspect")["receipts"] == [created]
    (reused,) = issues(second, "record", receipts=[reuse])["receipts"]
    assert reused["scanId"] != created["scanId"]
    with pytest.raises(SystemExit, match="already associated with another finding"):
        issues(other, "record", receipts=[{**conflict, "issueIdentifier": "SEC-102"}, conflict])
    assert issues(other, "inspect")["receipts"] == []
    assert issues(first, "inspect")["receipts"] == [created, reused]
    (receipt,) = issues(other, "record", destination=JIRA, receipts=[conflict])["receipts"]
    assert receipt["issueIdentifier"] == created["issueIdentifier"]
    assert receipt["findingId"] == conflict["findingId"]


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("finding", "finding IDs must belong to the sealed scan"),
        ("occurrence", "receipt does not belong"),
        ("scan", "selected scan identifier"),
        ("seal", "source validation failed"),
    ],
)
def test_invalid_source_is_rejected_before_creating_state(
    tmp_path, source, issues, mutation, error
) -> None:
    scan_dir, validated = source
    state = tmp_path / "state"
    receipt = receipt_for(validated)
    payload = {"receipts": [receipt]}
    if mutation == "finding":
        payload["findingIds"] = ["not-a-finding"]
    elif mutation == "occurrence":
        receipt["occurrenceId"] = "not-an-occurrence"
    elif mutation == "scan":
        payload["expectedScanId"] = "not-this-scan"
    else:
        (scan_dir / "findings.json").write_text("{}")
    with pytest.raises(SystemExit, match=error):
        issues(scan_dir, "record", **payload)
    assert not state.exists()
