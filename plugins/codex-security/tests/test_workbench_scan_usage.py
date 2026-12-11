"""Compute scan usage from session events and receipts, accounting for legacy duplicates and partial turns."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from workbench_test_support import (
    call_workbench,
    initialize_git_repository,
    mark_deep_coordinator_succeeded,
    register_scan,
    repository_recipe,
    run_workbench,
    scan_cost,
    write_completed_contract,
)
from workbench_test_support import (
    usage_counts as _counts,
)

pytestmark = pytest.mark.usefixtures("workbench_api")
START = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
COMPLETION = ("--thread-id", "scan-parent", "--turn-id", "turn-scan-parent")


@pytest.fixture(scope="session")
def scan_usage(workbench_api):
    return workbench_api["scan_usage"]


@dataclass(frozen=True)
class ScanFixture:
    state_dir: Path
    target: Path
    scan_id: str
    scan_dir: Path
    started_at: datetime
    environment: dict[str, str]
    mode: str
    diff_target: dict[str, Any] | None

    @property
    def state_db(self) -> Path:
        return (
            Path(self.environment["CODEX_SQLITE_HOME"] or self.environment["CODEX_HOME"])
            / "state_5.sqlite"
        )

    def index_thread(self, thread, path=None, *, parent=None):
        _index_thread(self.state_db, thread, path, parent)

    def write_rollout(self, thread, events, *, parent=None, **options):
        path = _rollout(self.target.parent, thread, events, parent_thread_id=parent, **options)
        self.index_thread(thread, path, parent=parent)
        return path

    def write_parent_rollout(self, events, *, originator=None) -> Path:
        return self.write_rollout("scan-parent", events, originator=originator)

    def command(self, name, *arguments):
        return call_workbench(
            self.state_dir,
            name,
            "--scan-id",
            self.scan_id,
            *arguments,
            environment=self.environment,
        )

    def saved(self):
        return self.command("get-scan")["scan"]

    def complete(self, *arguments):
        options = {"relative_path": "app.py"}
        if self.diff_target:
            options.update(
                relative_path="README.md",
                target_kind="git_diff",
                diff_base_revision=self.diff_target["baseRevision"],
                diff_head_revision=self.diff_target["headRevision"],
            )
        elif self.mode == "deep":
            options["coverage_mode"] = "deep_repository"
            mark_deep_coordinator_succeeded(self.state_dir, self.scan_id, self.scan_dir)
        write_completed_contract(self.scan_dir, self.scan_id, self.target, **options)
        return self.command("complete-scan", *arguments)

    def finalize(self, *arguments):
        return self.command("finalize-scan-usage", *arguments)["scan"]["usage"]

    def fail(self, *arguments, message="Fixture failure."):
        return self.command("fail-scan", "--message", message, *arguments)

    def read_usage(self, *arguments):
        return self.command("read-scan-usage", "--thread-id", "scan-parent", *arguments)

    def set_worker(self, worker_id, artifact, attempt, thread=None, kind="discovery"):
        prompt = artifact / "prompt.md"
        artifact.mkdir(parents=True, exist_ok=True)
        prompt.write_text("Review the target.", encoding="utf-8")
        self.command(
            "upsert-deep-scan-worker",
            "--worker-id",
            worker_id,
            "--kind",
            kind,
            "--status",
            "running",
            "--prompt-path",
            str(prompt),
            "--artifact-dir",
            str(artifact),
            "--attempt",
            str(attempt),
            *(["--sdk-thread-id", thread] if thread else []),
        )

    def locate_threads(self, locations):
        with closing(sqlite3.connect(self.state_db)) as db, db:
            db.executemany(
                "UPDATE threads SET cwd = ?, created_at = ? WHERE id = ?",
                [
                    (str(path), int(at.timestamp()), thread)
                    for thread, (path, at) in locations.items()
                ],
            )

    @property
    def receipts(self):
        return self.state_dir / "codex-home" / "worker-usage" / self.scan_id

    def receipt(self, thread, tokens, *, attempt=1, delay=0, directory=None, scan_id=None):
        attempt_id = str(uuid.UUID(int=attempt))
        path = (directory or self.receipts) / f"{attempt_id}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "schemaVersion": 1,
                    "source": "codex_sdk",
                    "usageScope": "thread_cumulative",
                    "scanId": scan_id or self.scan_id,
                    "kind": "discovery",
                    "attemptId": attempt_id,
                    "threadId": thread,
                    "startedAt": self.started_at.isoformat(),
                    "observedAt": (self.started_at + timedelta(microseconds=delay)).isoformat(),
                    "usage": tokens,
                }
            ),
            encoding="utf-8",
        )
        return path


def _start_scan(tmp_path: Path, *, mode="standard", registered=False) -> ScanFixture:
    state = tmp_path / "workbench-state"
    target = tmp_path / "target"
    env = {
        "CODEX_HOME": str(tmp_path / "codex-home"),
        "CODEX_SQLITE_HOME": str(tmp_path / "codex-sqlite"),
        "CODEX_STATE_DB": "",
    }
    work = ("--workspace-id", str(uuid.uuid4()))
    args = [*work, "--target-path", str(target), "--mode", mode]
    diff = None
    if mode == "diff":
        revision = initialize_git_repository(target)
        args.extend(["--diff-target-kind", "commit", "--diff-head-revision", revision])
    else:
        target.mkdir()
        (target / "app.py").write_text("print('fixture')\n", encoding="utf-8")
    if registered:
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir(mode=0o700)
        scan_id = register_scan(state, target, scan_dir, environment=env)["scanId"]
    else:
        call = partial(call_workbench, state, environment=env)
        call("create-workspace", *args, "--thread-id", "scan-parent")
        saved = call("save-workspace", *args, "--scope", ".")
        if mode == "diff":
            diff = saved["diffTarget"]
        started = call("start-scan", *work, "--scan-root", str(tmp_path / "scans"))["results"]
        scan_id, scan_dir = started["scanId"], Path(started["scanDir"])
    with closing(sqlite3.connect(state / "workbench.sqlite3")) as db, db:
        if not registered:
            db.execute("UPDATE scans SET handoff_status='delivered' WHERE id=?", (scan_id,))
        row = db.execute("SELECT started_at FROM scans WHERE id=?", (scan_id,)).fetchone()
    started_at = datetime.fromisoformat(row[0].replace("Z", "+00:00"))
    scan = ScanFixture(state, target, scan_id, scan_dir, started_at, env, mode, diff)
    if mode == "deep":
        scan.command("begin-deep-scan", "--thread-id", "scan-parent")
    return scan


@pytest.fixture
def scan(tmp_path):
    return _start_scan(tmp_path)


@pytest.fixture
def deep(tmp_path):
    return _start_scan(tmp_path, mode="deep")


def _event(timestamp: datetime, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
        "type": event_type,
        "payload": payload,
    }


def _tokens(input_tokens, output_tokens=0, *, cached_input_tokens=0, writes=0, reasoning=None):
    tokens = {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
    }
    if cached_input_tokens is not None:
        tokens["cached_input_tokens"] = cached_input_tokens
    if writes is not None:
        tokens["cache_write_input_tokens"] = writes
    if reasoning is not None:
        tokens["reasoning_output_tokens"] = reasoning
    return tokens


def _token_event(timestamp, input_tokens, output_tokens=0, **cache):
    tokens = _tokens(input_tokens, output_tokens, **cache)
    return _event(
        timestamp, "event_msg", {"type": "token_count", "info": {"total_token_usage": tokens}}
    )


def _task(at, kind, turn=None):
    payload = {"type": kind}
    if turn is not None:
        payload["turn_id"] = turn
    return _event(at, "event_msg", payload)


def _append(path, *records):
    with path.open("a", encoding="utf-8") as out:
        for record in records:
            print(json.dumps(record), file=out)


def _rollout(
    root: Path,
    thread_id: str,
    events: list[dict[str, Any]],
    *,
    parent_thread_id: str | None = None,
    recorded_thread_id: str | None = None,
    include_task_start: bool = True,
    include_task_complete: bool = True,
    include_task_start_timestamp: bool = True,
    task_started_at: datetime | None = None,
    session_started_at: datetime | None = None,
    copied_events: list[dict[str, Any]] | None = None,
    originator: str | None = None,
) -> Path:
    directory = root / "rollouts"
    directory.mkdir(exist_ok=True)
    rollout = directory / f"{thread_id}.jsonl"
    source: Any = "cli"
    if parent_thread_id is not None:
        source = {"subagent": {"thread_spawn": {"parent_thread_id": parent_thread_id}}}
    records: list[dict[str, Any]] = [
        {
            "type": "session_meta",
            "payload": {"id": recorded_thread_id or thread_id, "source": source},
        },
        *(copied_events or []),
    ]
    if originator is not None:
        records[0]["payload"]["originator"] = originator
    if session_started_at is not None:
        records[0]["payload"]["timestamp"] = session_started_at.isoformat().replace("+00:00", "Z")
    if parent_thread_id is not None and include_task_start:
        event: dict[str, Any] = {
            "type": "event_msg",
            "payload": {"type": "task_started", "turn_id": f"turn-{thread_id}"},
        }
        if include_task_start_timestamp:
            event["timestamp"] = (
                task_started_at.isoformat().replace("+00:00", "Z")
                if task_started_at is not None
                else next(item["timestamp"] for item in events if "timestamp" in item)
            )
        records.append(event)
    records.extend(events)
    if events and parent_thread_id is not None and include_task_complete:
        records.append(
            {
                "timestamp": events[-1]["timestamp"],
                "type": "event_msg",
                "payload": {"type": "task_complete"},
            }
        )
    rollout.write_text(
        "".join(f"{json.dumps(item, separators=(',', ':'))}\n" for item in records),
        encoding="utf-8",
    )
    return rollout.resolve()


def _measure_rollout(
    scan_usage,
    path: Path,
    started_at: datetime,
    completed_at: datetime,
    *,
    thread_id: str = "scan-parent",
    parent_id: str | None = None,
    **options: str | None,
):
    return scan_usage._read_rollout_usage(
        scan_usage.RolloutSession(thread_id, parent_id, path),
        started_at=started_at,
        completed_at=completed_at,
        **options,
    )


def _allowance_event(timestamp: datetime, percent: int, limit: str = "codex") -> dict[str, Any]:
    return _event(
        timestamp,
        "event_msg",
        {
            "type": "token_count",
            "info": None,
            "rate_limits": {
                "limit_id": limit,
                "primary": {
                    "used_percent": percent,
                    "window_minutes": 10080,
                    "resets_at": 1800000000,
                },
                "secondary": None,
            },
        },
    )


def _response_event(
    timestamp,
    thread_id,
    response_id,
    input_tokens,
    output_tokens,
    *,
    turn_usage=None,
    turn_id=None,
    cached_input_tokens=0,
):
    usage = _tokens(input_tokens, output_tokens, cached_input_tokens=cached_input_tokens)
    total = _tokens(*turn_usage) if turn_usage is not None else usage
    return _event(
        timestamp,
        "token_usage_record",
        {
            "thread_id": thread_id,
            "turn_id": turn_id or f"turn-{thread_id}",
            "response_id": response_id,
            "usage": usage,
            "turn_token_usage": total,
            "thread_token_usage": total,
        },
    )


@pytest.fixture
def measure(scan_usage, tmp_path):
    def read(*events):
        parent = _rollout(tmp_path, "scan-parent", list(events))
        return _measure_rollout(scan_usage, parent, START, START)

    return read


def _index_thread(database: Path, thread: str, path: Path | None, parent: str | None = None):
    database.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS threads "
            "(id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL, cwd TEXT, created_at INTEGER)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS thread_spawn_edges "
            "(parent_thread_id TEXT NOT NULL, child_thread_id TEXT NOT NULL)"
        )
        if path is not None:
            db.execute("INSERT INTO threads (id, rollout_path) VALUES (?, ?)", (thread, str(path)))
        if parent is not None:
            db.execute("INSERT INTO thread_spawn_edges VALUES (?, ?)", (parent, thread))


@pytest.mark.parametrize(
    ("fields", "invalid"), [({}, True), ({"info": None}, False), ({"info": {}}, True)]
)
def test_null_usage_is_a_valid_allowance_only_record(measure, fields, invalid):
    record = _event(START, "event_msg", {"type": "token_count", **fields})
    result = measure(record, _token_event(START, 20, 10))
    assert result.tokens == _counts(20, 0, 10)
    assert result.warnings == ({"token_record_invalid"} if invalid else set())


def test_completion_counts_native_responses_and_compaction_without_legacy_duplicates(
    scan,
) -> None:
    counted = scan.started_at
    compaction = _response_event(counted, "scan-parent", "compaction", 40, 3, turn_usage=(60, 5))
    scan.write_parent_rollout(
        [
            _token_event(scan.started_at - timedelta(seconds=1), 100, 10),
            _token_event(counted, 150, 15),
            _task(counted, "task_started", "turn-scan-parent"),
            _response_event(counted, "scan-parent", "first", 20, 2),
            _token_event(counted, 170, 17),
            compaction,
            _event(
                counted,
                "compacted",
                {
                    "message": "Summary.",
                    "replacement_history": [],
                    "compaction_response_id": "compaction",
                },
            ),
            _token_event(counted, 170, 17),
            compaction,
            _response_event(counted, "scan-parent", "last", 30, 4, turn_usage=(90, 9)),
            _task(counted, "task_complete"),
        ]
    )

    assert (
        scan.complete()["scan"]["usage"].items()
        >= {
            "coverage": "complete",
            "source": "codex_rollout",
            **_counts(140, 0, 14),
            "threadCount": 1,
        }.items()
    )


@pytest.mark.parametrize(
    ("scope", "native", "expected_warning"),
    [
        ("before", False, False),
        ("counted", False, True),
        ("after", False, False),
        ("completion_turn", False, True),
        ("counted", True, False),
        ("completion_turn", True, False),
        ("non_model", False, False),
    ],
)
def test_legacy_compaction_usage_is_unverifiable_only_inside_scan_window(
    scan_usage, tmp_path: Path, scope: str, native: bool, expected_warning: bool
) -> None:
    started = datetime.fromisoformat("2026-01-01T00:00:01+00:00")
    completed = started + timedelta(seconds=1)
    compacted_at = (
        started - timedelta(seconds=1)
        if scope == "before"
        else completed + timedelta(seconds=1)
        if scope in {"after", "completion_turn"}
        else started
    )
    marker = _event(compacted_at, "compacted", {"message": "Summary.", "replacement_history": []})
    if scope == "non_model":
        marker["payload"]["compaction_response_id"] = None
    events = [
        _task(started, "task_started", "turn-scan-parent"),
        _response_event(started, "scan-parent", "compaction", 10, 1)
        if native
        else _token_event(started, 10, 1),
    ]
    events.insert(0 if scope == "before" else len(events), marker)
    events.append(_task(completed, "task_complete"))
    parent = _rollout(tmp_path, "scan-parent", events)

    usage = _measure_rollout(
        scan_usage,
        parent,
        started,
        completed,
        completed_turn_id="turn-scan-parent" if scope == "completion_turn" else None,
    )

    assert usage.tokens == _counts(10, 0, 1)
    assert usage.warnings == ({"compaction_usage_unavailable"} if expected_warning else set())


def test_legacy_compaction_warning_survives_a_later_native_turn(scan_usage, tmp_path: Path) -> None:
    started = START
    parent = _rollout(
        tmp_path,
        "scan-parent",
        [
            _token_event(started, 10, 1),
            _event(started, "compacted", {"message": "Summary.", "replacement_history": []}),
            _task(started, "task_started", "native-turn"),
            _response_event(started, "scan-parent", "native", 20, 2, turn_id="native-turn"),
            _task(started, "task_complete"),
        ],
    )

    usage = _measure_rollout(scan_usage, parent, started, started)

    assert usage.tokens == _counts(30, 0, 3)
    assert usage.warnings == {"compaction_usage_unavailable"}


def test_native_usage_respects_scan_window_and_preserves_cache_details(
    scan_usage, tmp_path: Path
) -> None:
    started = START
    before = started - timedelta(seconds=1)
    completed = started + timedelta(seconds=1)
    response = _response_event(
        started, "scan-parent", "counted", 20, 2, turn_usage=(120, 12), cached_input_tokens=3
    )
    response["payload"]["usage"]["cache_write_input_tokens"] = 4
    response["payload"]["turn_token_usage"].update(
        cached_input_tokens=3, cache_write_input_tokens=4
    )
    parent = _rollout(
        tmp_path,
        "scan-parent",
        [
            _response_event(before, "scan-parent", "before", 100, 10),
            _token_event(before, 100, 10),
            response,
            _token_event(started, 120, 12),
            _task(completed, "task_complete"),
            _response_event(
                completed + timedelta(seconds=1),
                "scan-parent",
                "after",
                80,
                8,
                turn_usage=(200, 20),
            ),
        ],
    )

    usage = _measure_rollout(scan_usage, parent, started, completed)

    assert usage.tokens == _counts(20, 3, 2, cache_write_input_tokens=4)
    assert usage.warnings == set()


def test_native_worker_usage_excludes_inherited_totals_and_survives_resume(
    scan_usage, tmp_path: Path
) -> None:
    started = START
    inherited = _response_event(started, "scan-parent", "parent-response", 1_000, 100)
    owned = _response_event(started, "scan-worker", "worker-response", 20, 2)
    owned["payload"]["thread_token_usage"] = _token_event(started, 1_020, 102)["payload"]["info"][
        "total_token_usage"
    ]
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            owned,
            inherited,
            _token_event(started, 1_020, 102),
            _task(started, "task_complete"),
            _task(started, "task_started", "resumed-turn"),
            _response_event(
                started, "scan-worker", "resumed-response", 30, 3, turn_id="resumed-turn"
            ),
            _token_event(started, 1_050, 105),
            _task(started, "task_complete"),
            _task(started, "task_started", "legacy-turn"),
            _token_event(started, 1_060, 106),
        ],
        parent_thread_id="scan-parent",
        copied_events=[inherited, _token_event(started, 1_000, 100)],
    )

    usage = _measure_rollout(
        scan_usage, worker, started, started, thread_id="scan-worker", parent_id="scan-parent"
    )

    assert usage.tokens == _counts(60, 0, 6)
    assert usage.warnings == set()


@pytest.mark.parametrize("snapshot", [(150, 15, 30), (50, 5, 10)])
@pytest.mark.parametrize("first_snapshot", [False, True])
@pytest.mark.parametrize("replay", [False, True])
def test_native_receipt_baselines_a_later_snapshot_or_reset(
    measure, snapshot, first_snapshot, replay
):
    first = _response_event(
        START, "scan-parent", "r1", 100, 10, turn_id="first", cached_input_tokens=20
    )
    inputs, outputs, reads = snapshot
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        first,
        *([_token_event(START, 100, 10, cached_input_tokens=20)] if first_snapshot else []),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        *([first] if replay else []),
        _token_event(START, inputs, outputs, cached_input_tokens=reads),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(150, 30, 15)
    assert not usage.warnings


@pytest.mark.parametrize("order", ["snapshot_first", "receipt_first", "replay_after_resume"])
def test_reset_excludes_the_snapshot_before_scan_start(measure, order):
    receipt = _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first")
    reset = _token_event(START, 20, 2)
    if order == "replay_after_resume":
        events = [receipt, _task(START, "task_started", "first"), receipt, reset]
    else:
        events = [reset, receipt] if order == "snapshot_first" else [receipt, reset]
    usage = measure(
        _token_event(START - timedelta(seconds=1), 100, 10),
        _task(START, "task_started", "first"),
        *events,
        _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5)),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 60, 6),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(60, 0, 6)
    assert not usage.warnings


@pytest.mark.parametrize("reset_on_second", [False, True])
@pytest.mark.parametrize("reset_on_third", [False, True])
@pytest.mark.parametrize("snapshot", [False, True])
@pytest.mark.parametrize("resume_at_end", [False, True])
def test_two_resumes_keep_the_full_receipt_baseline(
    measure, reset_on_second, reset_on_third, snapshot, resume_at_end
):
    # Turn totals span both resumes. The thread counter can restart at either one.
    second_input = 30 if reset_on_second else 50
    third_input = 60 if reset_on_third else second_input + 60
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5))
    second["payload"]["thread_token_usage"] = _tokens(second_input, second_input // 10)
    third = _response_event(
        START, "scan-parent", "r3", 60, 6, turn_id="first", turn_usage=(110, 11)
    )
    third["payload"]["thread_token_usage"] = _tokens(third_input, third_input // 10)
    usage = measure(
        _token_event(START - timedelta(seconds=1), 100, 10),
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
        _task(START, "task_started", "first"),
        second,
        _task(START, "task_started", "first"),
        second,
        *([_token_event(START, second_input, second_input // 10)] if snapshot else []),
        third,
        *([_task(START, "task_started", "first")] if resume_at_end else []),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, third_input + 10, third_input // 10 + 1),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(120, 0, 12)
    assert not usage.warnings


def test_snapshot_after_resume_can_include_the_next_receipt(measure):
    usage = measure(
        _token_event(START - timedelta(seconds=1), 100, 10),
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
        _task(START, "task_started", "first"),
        _token_event(START, 50, 5),
        _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5)),
        _response_event(START, "scan-parent", "r3", 60, 6, turn_id="first", turn_usage=(110, 11)),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 120, 12),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(120, 0, 12)
    assert not usage.warnings


def _equal_sized_receipts_after_reset():
    first = _response_event(
        START, "scan-parent", "r1", 30, 3, turn_id="first", cached_input_tokens=25
    )
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first")
    third = _response_event(START, "scan-parent", "r3", 30, 3, turn_id="first")
    fourth = _response_event(START, "scan-parent", "r4", 30, 3, turn_id="first")
    for index, receipt in enumerate((second, third, fourth), 1):
        receipt["payload"].update(
            usage=_tokens(30, 3, writes=20),
            turn_token_usage=_tokens(
                30 * (index + 1), 3 * (index + 1), cached_input_tokens=25, writes=20 * index
            ),
            thread_token_usage=_tokens(30 * index, 3 * index, writes=20 * index),
        )
    return first, second, third, fourth


@pytest.mark.parametrize("snapshot_first", [True, False])
def test_snapshot_includes_an_equal_sized_receipt_after_reset(measure, snapshot_first):
    first, second, third, _ = _equal_sized_receipts_after_reset()
    # This snapshot covers r2 and r3. Borrowing r1's reads would classify 65 of 60 inputs.
    snapshot = _token_event(START, 60, 6, cached_input_tokens=None, writes=40)
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        *([snapshot, third] if snapshot_first else [third, snapshot]),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 70, 7, writes=40),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(100, 25, 10, cache_write_input_tokens=40)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [True, False])
@pytest.mark.parametrize("final_receipt", [True, False])
def test_two_snapshots_can_lead_the_receipts_after_reset(measure, snapshot_first, final_receipt):
    first, second, third, fourth = _equal_sized_receipts_after_reset()
    # Both snapshots omit reads. Only the counter that still includes r1
    # would put 25 reads and 40 writes into the first 60 inputs.
    snapshot = _token_event(START, 90, 9, cached_input_tokens=None, writes=60)
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 60, 6, cached_input_tokens=None, writes=40),
        *([snapshot, third] if snapshot_first else [third, snapshot]),
        *([fourth] if final_receipt else []),
        _task(START, "task_complete", "first"),
    )
    if final_receipt:
        assert usage.tokens == _counts(120, 25, 12, cache_write_input_tokens=60)
        assert not usage.warnings
    else:
        assert usage.tokens == _counts(90, 25, 9, cache_write_input_tokens=40)
        assert usage.warnings == {"token_breakdown_unavailable"}


def test_consistent_snapshots_keep_the_last_receipt_before_a_legacy_turn(measure):
    first, second, third, fourth = _equal_sized_receipts_after_reset()
    # Here the snapshots include r1. The fourth receipt has no snapshot,
    # so the next turn starts at 120 inputs and adds only ten.
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 60, 6, cached_input_tokens=None, writes=20),
        _token_event(START, 90, 9, cached_input_tokens=None, writes=40),
        third,
        fourth,
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 130, 13, cached_input_tokens=25, writes=60),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(130, 25, 13, cache_write_input_tokens=60)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [True, False])
@pytest.mark.parametrize("third_input", [20, 40])
def test_continuing_snapshots_survive_a_missing_final_snapshot(
    measure, snapshot_first, third_input
):
    # At 20 inputs the thread total also matches the earlier snapshot.
    # The later snapshot confirms the counter still includes r1.
    cumulative = 50 + third_input
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5))
    second["payload"]["thread_token_usage"] = _tokens(30, 3)
    third = _response_event(
        START,
        "scan-parent",
        "r3",
        third_input,
        third_input // 10,
        turn_id="first",
        turn_usage=(cumulative, cumulative // 10),
    )
    third["payload"]["thread_token_usage"] = _tokens(cumulative - 20, cumulative // 10 - 2)
    fourth = _response_event(
        START,
        "scan-parent",
        "r4",
        30,
        3,
        turn_id="first",
        turn_usage=(cumulative + 30, cumulative // 10 + 3),
    )
    fourth["payload"]["thread_token_usage"] = _tokens(cumulative + 10, cumulative // 10 + 1)
    snapshot = _token_event(START, cumulative, cumulative // 10)
    final_input = cumulative + 40
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 50, 5),
        *([snapshot, third] if snapshot_first else [third, snapshot]),
        fourth,
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, final_input, final_input // 10),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(final_input, 0, final_input // 10)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
def test_snapshot_drop_after_resume_resets_the_next_receipt(measure, snapshot_first):
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5))
    second["payload"]["thread_token_usage"] = _tokens(30, 3)
    third = _response_event(START, "scan-parent", "r3", 40, 4, turn_id="first", turn_usage=(90, 9))
    third["payload"]["thread_token_usage"] = _tokens(40, 4)
    # 40 exceeds the native count of 30 but drops from the last snapshot of 50.
    reset = _token_event(START, 40, 4)
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
        _token_event(START, 20, 2),
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 50, 5),
        *([reset, third] if snapshot_first else [third, reset]),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 50, 5),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(100, 0, 10)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("reads", [47, 48])
def test_final_continuation_validates_omitted_writes(measure, snapshot_first, reads):
    receipt = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first")
    receipt["payload"].update(
        usage=_tokens(30, 3, writes=3),
        turn_token_usage=_tokens(50, 5, writes=3),
        thread_token_usage=_tokens(30, 3, writes=3),
    )
    snapshot = _token_event(START, 50, 5, cached_input_tokens=reads, writes=None)
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
        _task(START, "task_started", "first"),
        *([snapshot, receipt] if snapshot_first else [receipt, snapshot]),
        _task(START, "task_complete", "first"),
    )
    assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 48 else set())
    assert usage.tokens == _counts(50, 0, 5, cache_write_input_tokens=3)


@pytest.mark.parametrize("completion_turn", [False, True])
def test_late_snapshot_after_resume_only_counts_for_the_completion_turn(
    scan_usage, tmp_path, completion_turn
):
    receipt = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first")
    receipt["payload"].update(
        usage=_tokens(30, 3, writes=3),
        turn_token_usage=_tokens(50, 5, writes=3),
        thread_token_usage=_tokens(30, 3, writes=3),
    )
    later = START + timedelta(seconds=1)
    snapshot = _token_event(later, 50, 5, cached_input_tokens=48, writes=None)
    done = _task(later if completion_turn else START, "task_complete", "first")
    path = _rollout(
        tmp_path,
        "scan-parent",
        [
            _task(START, "task_started", "first"),
            _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
            _task(START, "task_started", "first"),
            receipt,
            *([snapshot, done] if completion_turn else [done, snapshot]),
        ],
    )
    usage = _measure_rollout(
        scan_usage, path, START, START, completed_turn_id="first" if completion_turn else None
    )
    assert usage.warnings == ({"token_breakdown_unavailable"} if completion_turn else set())
    assert usage.tokens == _counts(50, 0, 5, cache_write_input_tokens=3)


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("reads", [47, 48])
def test_continuation_cache_conflict_survives_a_newer_snapshot(measure, snapshot_first, reads):
    first = _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first")
    first["payload"].update(
        usage=_tokens(20, 2, writes=3),
        turn_token_usage=_tokens(20, 2, writes=3),
        thread_token_usage=_tokens(20, 2, writes=3),
    )
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first")
    second["payload"].update(
        usage=_tokens(30, 3, writes=None),
        turn_token_usage=_tokens(50, 5, writes=None),
        thread_token_usage=_tokens(30, 3, writes=None),
    )
    third = _response_event(START, "scan-parent", "r3", 40, 4, turn_id="first", turn_usage=(90, 9))
    third["payload"]["thread_token_usage"] = _tokens(70, 7, writes=None)
    snapshot = _token_event(START, 90, 9, cached_input_tokens=None, writes=None)
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 50, 5, cached_input_tokens=reads, writes=None),
        *([snapshot, third] if snapshot_first else [third, snapshot]),
        _task(START, "task_complete", "first"),
    )
    # Three known writes leave room for at most 47 reads in the earlier snapshot.
    assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 48 else set())
    assert usage.tokens == {
        **_counts(90, 0, 9, cache_write_input_tokens=3),
        "cacheWriteInputTokensReported": False,
    }


@pytest.mark.parametrize("snapshot_first", [False, True])
def test_unreported_writes_keep_the_known_receipt_subtotal(measure, scan_usage, snapshot_first):
    first = _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first")
    first["payload"].update(
        usage=_tokens(20, 2, writes=5),
        turn_token_usage=_tokens(20, 2, writes=5),
        thread_token_usage=_tokens(20, 2, writes=5),
    )
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first")
    second["payload"].update(
        usage=_tokens(30, 3, writes=None),
        turn_token_usage=_tokens(50, 5, writes=None),
        thread_token_usage=_tokens(50, 5, writes=None),
    )
    snapshot = _token_event(START, 50, 5, writes=None)
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _token_event(START, 20, 2, writes=5),
        *([snapshot, second] if snapshot_first else [second, snapshot]),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 60, 6, writes=5),
        _task(START, "task_complete", "second"),
    )
    estimate = _counts(60, 0, 6, cache_write_input_tokens=5)
    assert scan_usage._cost_matches_usage(estimate, usage.tokens)
    assert usage.tokens == {**estimate, "cacheWriteInputTokensReported": False}
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize(("initial_reads", "expected_reads"), [(0, 10), (None, 5)])
def test_continuation_preserves_explicit_reads(
    measure, snapshot_first, initial_reads, expected_reads
):
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5))
    second["payload"]["thread_token_usage"] = _tokens(30, 3)
    third = _response_event(START, "scan-parent", "r3", 40, 4, turn_id="first", turn_usage=(90, 9))
    third["payload"]["thread_token_usage"] = _tokens(70, 7)
    snapshot = _token_event(START, 90, 9, cached_input_tokens=None)
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first", cached_input_tokens=5),
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 50, 5, cached_input_tokens=initial_reads),
        *([snapshot, third] if snapshot_first else [third, snapshot]),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 100, 10, cached_input_tokens=5),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == _counts(100, expected_reads, 10)
    assert not usage.warnings


def test_uncounted_snapshot_is_not_a_receipt_from_before_resume(measure):
    receipt = _response_event(START, "scan-parent", "only", 30, 3, turn_id="second")
    receipt["payload"]["thread_token_usage"] = _tokens(50, 5)
    usage = measure(
        _task(START, "task_started", "first"),
        _token_event(START, 0, 0),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 20, 2),
        receipt,
        _task(START, "task_complete", "second"),
        _task(START, "task_started", "third"),
        _token_event(START, 60, 6),
        _task(START, "task_complete", "third"),
    )
    assert usage.tokens == _counts(60, 0, 6)
    assert not usage.warnings


def test_delayed_snapshot_preserves_explicit_zero_thread_writes(measure, scan_usage):
    receipt = _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first")
    usage = measure(
        _token_event(START - timedelta(seconds=1), 100, 10),
        _task(START, "task_started", "first"),
        receipt,
        _task(START, "task_started", "first"),
        receipt,
        _token_event(START, 20, 2, writes=None),
        _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5)),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 10, 1),
        _task(START, "task_complete", "second"),
    )
    assert not scan_usage._cost_matches_usage(
        _counts(60, 0, 6, cache_write_input_tokens=5), usage.tokens
    )
    assert usage.tokens == _counts(60, 0, 6)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("writes", [None, 0, 3])
def test_resumed_receipt_keeps_reported_writes_when_snapshot_omits_them(
    measure, scan_usage, snapshot_first, writes
):
    receipt = _response_event(
        START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5)
    )
    receipt["payload"].update(
        usage=_tokens(30, 3, writes=writes),
        turn_token_usage=_tokens(50, 5, writes=writes),
        thread_token_usage=_tokens(30, 3, writes=writes),
    )
    snapshot = _token_event(START, 30, 3, writes=None)
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
        _task(START, "task_started", "first"),
        *([snapshot, receipt] if snapshot_first else [receipt, snapshot]),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 10, 1),
        _task(START, "task_complete", "second"),
    )
    estimate = _counts(60, 0, 6, cache_write_input_tokens=5)
    assert scan_usage._cost_matches_usage(estimate, usage.tokens) is (writes is None)
    expected = _counts(60, 0, 6, cache_write_input_tokens=writes or 0)
    if writes is None:
        expected["cacheWriteInputTokensReported"] = False
    assert usage.tokens == expected
    assert not usage.warnings


@pytest.mark.parametrize("order", ["snapshot_first", "receipt_first", "thread_only"])
@pytest.mark.parametrize("reads", [27, 28])
def test_receipt_writes_must_fit_with_reported_reads(measure, order, reads):
    receipt = _response_event(
        START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5)
    )
    receipt["payload"].update(
        usage=_tokens(30, 3, writes=3),
        turn_token_usage=_tokens(50, 5, writes=3),
        thread_token_usage=_tokens(30, 3, writes=3),
    )
    snapshot = _token_event(START, 30, 3, cached_input_tokens=reads, writes=None)
    if order == "thread_only":
        receipt["payload"]["thread_token_usage"] = _tokens(
            30, 3, cached_input_tokens=reads, writes=None
        )
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
        _task(START, "task_started", "first"),
        *([snapshot] if order == "snapshot_first" else []),
        receipt,
        *([snapshot] if order == "receipt_first" else []),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 40, 4, writes=3),
        _task(START, "task_complete", "second"),
    )
    assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 28 else set())
    assert usage.tokens == _counts(60, 0, 6, cache_write_input_tokens=3)


@pytest.mark.parametrize("first_snapshot_before_receipt", [False, True])
@pytest.mark.parametrize("second_snapshot_before_receipt", [False, True])
def test_sparse_snapshots_keep_zero_writes_across_resume(
    measure, scan_usage, first_snapshot_before_receipt, second_snapshot_before_receipt
):
    first = _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first")
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(50, 5))
    second["payload"]["thread_token_usage"] = _tokens(30, 3)
    before = _token_event(START, 20, 2, writes=None)
    after = _token_event(START, 50, 5, writes=None)
    usage = measure(
        _task(START, "task_started", "first"),
        *([before, first] if first_snapshot_before_receipt else [first, before]),
        _task(START, "task_started", "first"),
        *([after, second] if second_snapshot_before_receipt else [second, after]),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 10, 1),
        _task(START, "task_complete", "second"),
    )
    assert not scan_usage._cost_matches_usage(
        _counts(60, 0, 6, cache_write_input_tokens=5), usage.tokens
    )
    assert usage.tokens == _counts(60, 0, 6)
    assert not usage.warnings


@pytest.mark.parametrize("resume", [False, True])
@pytest.mark.parametrize("snapshot_order", ["before", "after", "missing"])
@pytest.mark.parametrize("explicit_zero", [False, True])
@pytest.mark.parametrize(
    ("before_reset", "reset_input", "next_input"),
    [
        (60, 30, 40),
        (60, 30, 100),
        (80, 30, 40),
        (80, 30, 100),
        # Only the native thread total drops. The last snapshot was 60.
        (80, 70, 100),
        (80, 60, 100),
    ],
)
def test_snapshot_reset_during_native_turn_starts_a_new_baseline(
    measure, snapshot_order, explicit_zero, before_reset, reset_input, next_input, resume
):
    turn_input = before_reset + reset_input
    intermediate = _response_event(
        START, "scan-parent", "r2", 20, 2, turn_id="first", turn_usage=(80, 8)
    )
    receipt = _response_event(
        START,
        "scan-parent",
        "r3",
        reset_input,
        reset_input // 10,
        turn_id="first",
        turn_usage=(turn_input, turn_input // 10),
    )
    receipt["payload"]["thread_token_usage"] = _tokens(reset_input, reset_input // 10)
    reset = _token_event(START, reset_input, reset_input // 10)
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 60, 6, turn_id="first"),
        _token_event(START, 60, 6),
        *([intermediate] if before_reset == 80 else []),
        *([_task(START, "task_started", "first")] if resume else []),
        *([_token_event(START, 0)] if explicit_zero else []),
        *([reset] if snapshot_order == "before" else []),
        receipt,
        *([reset] if snapshot_order == "after" else []),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, next_input, next_input // 10),
        _task(START, "task_complete", "second"),
    )
    expected = before_reset + next_input
    assert usage.tokens == _counts(expected, 0, expected // 10)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("snapshot_reasoning", [None, 0, 1])
@pytest.mark.parametrize(
    ("reads", "thread_reads", "thread_writes", "resume"),
    [(0, 0, None, False), (5, 5, None, True), (5, None, 5, True), (5, None, None, True)],
)
def test_reset_fills_missing_cache_counts_from_response(
    measure, snapshot_first, snapshot_reasoning, reads, thread_reads, thread_writes, resume
):
    reasoning = 1 if resume else 0
    receipt = _response_event(
        START, "scan-parent", "r2", 30, 3, turn_id="first", turn_usage=(90, 9)
    )
    receipt["payload"].update(
        usage=_tokens(30, 3, cached_input_tokens=reads, writes=5, reasoning=reasoning),
        turn_token_usage=_tokens(90, 9, cached_input_tokens=reads, writes=5, reasoning=reasoning),
        thread_token_usage=_tokens(
            30,
            3,
            cached_input_tokens=thread_reads,
            writes=thread_writes,
            reasoning=reasoning if snapshot_reasoning is None else None,
        ),
    )
    snapshot = _token_event(
        START,
        30,
        3,
        cached_input_tokens=reads,
        writes=5,
        reasoning=snapshot_reasoning if resume else 0,
    )
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 60, 6, turn_id="first"),
        _token_event(START, 60, 6),
        *([_task(START, "task_started", "first")] if resume else []),
        *([snapshot, receipt] if snapshot_first else [receipt, snapshot]),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 40, 4, cached_input_tokens=reads, writes=5, reasoning=reasoning),
        _task(START, "task_complete", "second"),
    )
    assert usage.tokens == {
        **_counts(100, reads, 10, cache_write_input_tokens=5),
        "reasoningOutputTokens": reasoning * (2 if snapshot_reasoning == 0 else 1),
    }
    assert not usage.warnings


@pytest.mark.parametrize("prefix", [1000, 30])
def test_worker_baseline_includes_inherited_counts_and_only_new_receipts(
    scan_usage, tmp_path, prefix
):
    # With a 30-token prefix the first snapshot happens to match the second thread total.
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            _response_event(START, "scan-worker", "one", 20, 2),
            _token_event(START, prefix + 20, prefix // 10 + 2),
            _response_event(START, "scan-worker", "two", 30, 3, turn_usage=(50, 5)),
            _task(START, "task_complete", "turn-scan-worker"),
            _task(START, "task_started", "legacy"),
            _token_event(START, prefix + 60, prefix // 10 + 6),
        ],
        parent_thread_id="scan-parent",
        copied_events=[_token_event(START, prefix, prefix // 10)],
    )
    usage = _measure_rollout(
        scan_usage, worker, START, START, thread_id="scan-worker", parent_id="scan-parent"
    )
    assert usage.tokens == _counts(60, 0, 6)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
def test_worker_reset_drops_inherited_prefix_before_another_resume(
    scan_usage, tmp_path, snapshot_first
):
    def response(number, thread_input):
        turn_input = 20 + 30 * (number - 1)
        receipt = _response_event(
            START, "scan-worker", f"r{number}", 30, 3, turn_usage=(turn_input, turn_input // 10)
        )
        receipt["payload"]["thread_token_usage"] = _tokens(thread_input, thread_input // 10)
        return receipt

    snapshot = _token_event(START, 30, 3)
    second = response(2, 30)
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            _response_event(START, "scan-worker", "r1", 20, 2),
            _token_event(START, 1020, 102),
            _task(START, "task_started", "turn-scan-worker"),
            *([snapshot, second] if snapshot_first else [second, snapshot]),
            _task(START, "task_started", "turn-scan-worker"),
            response(3, 30),
            _token_event(START, 60, 6),
            response(4, 60),
            _task(START, "task_complete", "turn-scan-worker"),
            _task(START, "task_started", "legacy"),
            _token_event(START, 70, 7),
            _task(START, "task_complete", "legacy"),
        ],
        parent_thread_id="scan-parent",
        copied_events=[_token_event(START, 1000, 100)],
    )
    usage = _measure_rollout(
        scan_usage, worker, START, START, thread_id="scan-worker", parent_id="scan-parent"
    )
    assert usage.tokens == _counts(120, 0, 12)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("extra_input", [0, 30])
@pytest.mark.parametrize(("snapshot_reads", "expected_reads"), [(None, 5), (0, 10), (5, 5)])
def test_resumed_worker_fills_only_omitted_reads(
    scan_usage, tmp_path, snapshot_first, extra_input, snapshot_reads, expected_reads
):
    receipt = _response_event(START, "scan-worker", "two", 20, 2, cached_input_tokens=5)
    receipt["payload"]["turn_token_usage"] = _tokens(40, 4, cached_input_tokens=5)
    snapshot = _token_event(START, 1040, 104, cached_input_tokens=snapshot_reads)
    extra = _response_event(START, "scan-worker", "three", 30, 3)
    extra["payload"].update(
        turn_token_usage=_tokens(70, 7, cached_input_tokens=5),
        thread_token_usage=_tokens(50, 5, cached_input_tokens=5),
    )
    final_input = 1050 + extra_input
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            _response_event(START, "scan-worker", "one", 20, 2),
            _token_event(START, 1020, 102),
            _task(START, "task_started", "turn-scan-worker"),
            *([snapshot, receipt] if snapshot_first else [receipt, snapshot]),
            *([extra] if extra_input else []),
            _task(START, "task_complete", "turn-scan-worker"),
            _task(START, "task_started", "legacy"),
            _token_event(START, final_input, final_input // 10, cached_input_tokens=5),
            _task(START, "task_complete", "legacy"),
        ],
        parent_thread_id="scan-parent",
        copied_events=[_token_event(START, 1000, 100)],
    )
    usage = _measure_rollout(
        scan_usage, worker, START, START, thread_id="scan-worker", parent_id="scan-parent"
    )
    assert usage.tokens == _counts(50 + extra_input, expected_reads, 5 + extra_input // 10)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize(("prefix", "snapshot_input"), [(1000, 20), (1000, 1040), (10, 50)])
@pytest.mark.parametrize("extra_input", [0, 30])
@pytest.mark.parametrize("snapshot_writes", [None, 0])
def test_resumed_worker_reset_with_or_without_inherited_snapshot_counts(
    scan_usage, tmp_path, snapshot_first, prefix, snapshot_input, extra_input, snapshot_writes
):
    receipt = _response_event(START, "scan-worker", "two", 20, 2, turn_usage=(40, 4))
    receipt["payload"]["thread_token_usage"] = _tokens(20, 2)
    snapshot = _token_event(START, snapshot_input, snapshot_input // 10, writes=snapshot_writes)
    # With a 10-token prefix, the extra receipt's thread total matches
    # the earlier snapshot even though this receipt is new.
    extra = _response_event(START, "scan-worker", "three", 30, 3, turn_usage=(70, 7))
    extra["payload"]["thread_token_usage"] = _tokens(50, 5)
    final_input = snapshot_input + extra_input + 10
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            _response_event(START, "scan-worker", "one", 20, 2),
            _token_event(START, prefix + 20, prefix // 10 + 2),
            _task(START, "task_started", "turn-scan-worker"),
            *([snapshot, receipt] if snapshot_first else [receipt, snapshot]),
            *([extra] if extra_input else []),
            _task(START, "task_complete", "turn-scan-worker"),
            _task(START, "task_started", "legacy"),
            _token_event(START, final_input, final_input // 10),
            _task(START, "task_complete", "legacy"),
        ],
        parent_thread_id="scan-parent",
        copied_events=[_token_event(START, prefix, prefix // 10)],
    )
    usage = _measure_rollout(
        scan_usage, worker, START, START, thread_id="scan-worker", parent_id="scan-parent"
    )
    assert usage.tokens == _counts(50 + extra_input, 0, 5 + extra_input // 10)
    assert not usage.warnings


@pytest.mark.parametrize(("cumulative", "gap"), [(150, False), (151, True)])
def test_native_usage_only_marks_receipt_gaps_inside_scan_window(measure, cumulative, gap):
    usage = measure(
        _response_event(
            START - timedelta(seconds=1), "scan-parent", "before", 20, 0, turn_usage=(120, 0)
        ),
        _response_event(START, "scan-parent", "counted", 30, 0, turn_usage=(cumulative, 0)),
        _task(START, "task_complete"),
        _response_event(
            START + timedelta(seconds=1), "scan-parent", "after", 10, 0, turn_usage=(999, 0)
        ),
    )
    assert usage.tokens == _counts(30, 0, 0)
    assert usage.warnings == ({"token_record_incomplete"} if gap else set())


def test_missing_first_native_response_is_a_gap(measure):
    usage = measure(_response_event(START, "scan-parent", "only", 20, 2, turn_usage=(30, 3)))
    assert usage.tokens == _counts(20, 0, 2)
    assert usage.warnings == {"token_record_incomplete", "turn_in_progress"}


def test_replayed_response_still_suppresses_legacy_duplicate_on_same_turn_resume(measure):
    first = _response_event(START, "scan-parent", "response", 100, 10, turn_id="first")
    result = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        first,
        _token_event(START, 100, 10),
        _task(START, "task_complete", "first"),
    )
    assert result.tokens == _counts(100, 0, 10)
    assert result.warnings == set()


def test_native_usage_continues_cumulative_baseline_when_recovering_same_turn(
    scan_usage,
    tmp_path: Path,
) -> None:
    started = START
    turn_started = _task(started, "task_started", "turn-scan-parent")
    parent = _rollout(
        tmp_path,
        "scan-parent",
        [
            turn_started,
            _response_event(started, "scan-parent", "first", 10, 1),
            _token_event(started, 10, 1),
            turn_started,
            _response_event(started, "scan-parent", "recovered", 20, 2, turn_usage=(30, 3)),
            _token_event(started, 30, 3),
            _task(started, "task_complete"),
        ],
    )

    usage = _measure_rollout(scan_usage, parent, started, started)

    assert usage.tokens == _counts(30, 0, 3)
    assert usage.warnings == set()


@pytest.mark.parametrize(("field", "value"), [("usage", {}), ("timestamp", None)])
def test_invalid_native_record_preserves_prior_tokens(measure, field, value):
    second = _response_event(START, "scan-parent", "second", 20, 2, turn_usage=(30, 3))
    if field == "usage":
        second["payload"]["usage"] = value
    else:
        second["timestamp"] = value
    usage = measure(_response_event(START, "scan-parent", "first", 10, 1), second)
    assert usage.tokens == _counts(10, 0, 1)
    assert usage.warnings == {"token_record_invalid", "turn_in_progress"}


def test_incomplete_last_line_preserves_prior_tokens(scan_usage, tmp_path):
    first = _response_event(START, "scan-parent", "first", 10, 1)
    second = _response_event(START, "scan-parent", "second", 20, 2, turn_usage=(30, 3))
    path = _rollout(tmp_path, "scan-parent", [first, second])
    path.write_bytes(path.read_bytes().removesuffix(b"\n"))
    usage = _measure_rollout(scan_usage, path, START, START)
    assert usage.tokens == _counts(10, 0, 1)
    assert usage.warnings == {"rollout_record_incomplete", "turn_in_progress"}


@pytest.mark.native_macos
@pytest.mark.parametrize("mode", ["standard", "diff"])
def test_completion_counts_only_scan_owned_parent_and_descendants(tmp_path, mode):
    scan = _start_scan(tmp_path, mode=mode)
    at = scan.started_at
    before = at - timedelta(seconds=1)
    early = _token_event(before, 100, 10, cached_input_tokens=20)
    late = _token_event(at, 150, 25, cached_input_tokens=45)
    scan.environment.update(CODEX_HOME=str(tmp_path / "native home"), CODEX_SQLITE_HOME="")
    scan.write_parent_rollout([early, late])
    scan.write_rollout(
        "first",
        [_token_event(at, 108, 13, cached_input_tokens=22)],
        parent="scan-parent",
        copied_events=[early],
    )
    scan.write_rollout(
        "second",
        [_token_event(at, 180, 32, cached_input_tokens=55)],
        parent="scan-parent",
        copied_events=[late],
    )
    scan.write_rollout("nested", [_token_event(at, 2, 1)], parent="first")
    scan.write_rollout("old", [_token_event(at, 400)], parent="scan-parent", task_started_at=before)
    scan.write_rollout("old-child", [_token_event(at, 500)], parent="old")
    scan.write_rollout("unrelated", [_token_event(at, 600)])
    completed = scan.complete()
    usage = completed["scan"]["usage"]
    assert usage["coverage"] == "complete"
    assert usage["source"] == "codex_rollout"
    assert usage["totalTokens"] == 116
    assert usage["byRole"] == {
        "parent": {**_counts(50, 25, 15), "threadCount": 1},
        "workers": {**_counts(40, 12, 11), "threadCount": 3},
    }
    assert datetime.fromisoformat(usage["window"]["startedAt"]) == at
    assert datetime.fromisoformat(usage["tokensUpdatedAt"]) == at
    assert datetime.fromisoformat(usage["observedAt"]) >= datetime.fromisoformat(
        usage["window"]["endedAt"]
    )
    assert completed["workspace"]["results"]["usage"] == usage
    listed = run_workbench(scan.state_dir, "list-scans", environment=scan.environment)
    assert listed["scans"][0]["usage"] == usage


def test_scan_usage_helper_preserves_cached_token_totals(scan_usage):
    usage = {**_tokens(120, 15, cached_input_tokens=30, writes=None), "cache_write_tokens": 12}
    assert scan_usage._token_snapshot({"info": {"total_token_usage": usage}}) == _counts(
        120, 30, 15, cache_write_input_tokens=12
    )


@pytest.mark.parametrize(
    ("canonical", "legacy", "expected"),
    [(0, 12, 12), (0, 0, 0), (0, 91, 0), (5, 12, 5), (False, 12, None), (0.0, 12, None)],
)
def test_scan_usage_helper_requires_integer_cache_write_placeholder(
    scan_usage, canonical: object, legacy: int, expected: int | None
) -> None:
    usage = {
        "input_tokens": 120,
        "cached_input_tokens": 30,
        "cache_write_input_tokens": canonical,
        "cache_write_tokens": legacy,
        "output_tokens": 15,
        "total_tokens": 135,
    }

    assert scan_usage._usage_counts(usage) == (
        None if expected is None else _counts(120, 30, 15, cache_write_input_tokens=expected)
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0001-01-01T00:00:00+00:01", None),
        ("9999-12-31T23:59:59-00:01", None),
        ("0001-01-01T00:00:00Z", "0001-01-01T00:00:00+00:00"),
        ("9999-12-31T23:59:59Z", "9999-12-31T23:59:59+00:00"),
        ("2026-01-01T01:00:00+01:00", "2026-01-01T00:00:00+00:00"),
        ("2026-01-01T00:00:00", None),
    ],
)
def test_scan_usage_timestamp_handles_utc_boundaries(
    scan_usage, value: str, expected: str | None
) -> None:
    assert scan_usage._timestamp(value) == (
        datetime.fromisoformat(expected) if expected is not None else None
    )


def test_scan_cost_preserves_diagnostics_for_overflowing_amount(workbench_api):
    parse = workbench_api["parse_scan_cost"]
    cost = scan_cost("model", input_tokens=12, output_tokens=3, usd=10**400)
    usage = {
        "coverage": "complete",
        "source": "codex_rollout",
        "threadCount": 1,
        **_counts(12, 0, 3),
    }
    with pytest.raises(SystemExit, match="estimated USD amount"):
        parse(json.dumps(cost))
    with pytest.raises(SystemExit, match="invalid measured token usage"):
        parse(json.dumps({"usage": usage, "cost": cost}))


@pytest.mark.parametrize(
    "fields",
    [
        {"coverage": ["complete"]},
        {"accountRateLimits": {"limitId": "codex"}},
        {"accountRateLimits": [{"limitId": "codex"}]},
    ],
)
def test_scan_cost_rejects_invalid_metadata_without_token_usage(workbench_api, fields):
    usage = {"coverage": "unavailable", "source": "codex_rollout", "threadCount": 0, **fields}
    with pytest.raises(SystemExit, match="invalid measured token usage"):
        workbench_api["parse_scan_cost"](json.dumps({"usage": usage}))


@pytest.mark.parametrize(
    "warning", ["cost_estimate_covers_earlier_usage", "token_usage_unavailable"]
)
def test_only_price_warning_can_accompany_complete_token_coverage(workbench_api, warning) -> None:
    value = {
        "usage": {
            "coverage": "complete",
            "source": "codex_runtime",
            "threadCount": 1,
            "warnings": [warning],
            **_counts(120, 30, 15),
        }
    }
    if warning == "cost_estimate_covers_earlier_usage":
        assert json.loads(workbench_api["parse_scan_cost"](json.dumps(value))) == value
    else:
        with pytest.raises(SystemExit, match="invalid measured token usage"):
            workbench_api["parse_scan_cost"](json.dumps(value))


@pytest.mark.parametrize("writes", [None, 0, 12])
def test_completion_distinguishes_missing_cache_writes_from_zero(scan, writes):
    scan.write_parent_rollout(
        [_token_event(scan.started_at, 120, 15, cached_input_tokens=30, writes=writes)]
    )
    assert scan.read_usage()["cacheWriteInputTokensReported"] is (writes is not None)
    usage = scan.complete()["scan"]["usage"]
    assert usage["coverage"] == "complete"
    assert usage["cachedInputTokens"] == 30
    assert usage["cacheWriteInputTokens"] == (writes or 0)
    if writes is None:
        assert usage["cacheWriteInputTokensReported"] is False
        assert usage["byRole"]["parent"]["cacheWriteInputTokensReported"] is False
    else:
        assert "cacheWriteInputTokensReported" not in usage


@pytest.mark.parametrize(
    ("snapshots", "counts"),
    [
        ([(100, 20, 30), (100, None, None), (100, 20, 30)], (100, 20, 30)),
        ([(100, 20, 30), (200, None, None), (300, 40, 60)], (300, 40, 60)),
        ([(100, 20, 30), (200, None, 40), (300, 30, None), (350, 35, 45)], (350, 35, 45)),
        ([(100, 20, 30), (20, None, None), (100, 10, 15)], (200, 30, 45)),
        ([(100, 20, 30), (200, 5, 10), (300, 7, 12)], (300, 27, 42)),
        ([(100, None, None), (100, 20, 30)], (100, 20, 30)),
    ],
    ids=[
        "same-total",
        "new-tokens",
        "alternating-omissions",
        "epoch-reset",
        "explicit-decrease",
        "initial-omission",
    ],
)
def test_cache_baseline_survives_omitted_fields(measure, snapshots, counts):
    result = measure(
        *(
            _token_event(START, total, cached_input_tokens=read, writes=write)
            for total, read, write in snapshots
        )
    )
    assert result.warnings == set()
    assert (
        result.tokens["inputTokens"],
        result.tokens["cachedInputTokens"],
        result.tokens["cacheWriteInputTokens"],
    ) == counts


def test_legacy_cache_write_name_is_an_explicit_snapshot(measure):
    event = _token_event(START, 200, writes=None)
    event["payload"]["info"]["total_token_usage"]["cache_write_tokens"] = 20
    result = measure(
        _token_event(START, 100, writes=40), event, _token_event(START, 300, writes=30)
    )
    assert result.tokens == _counts(300, 0, 0, cache_write_input_tokens=70)
    assert result.warnings == set()


def test_inconsistent_partial_cache_snapshot_cannot_establish_a_baseline(measure):
    initial = _token_event(START, 100, cached_input_tokens=80)
    impossible = _token_event(START, 100, cached_input_tokens=None, writes=50)
    recovered = _token_event(START, 140, cached_input_tokens=80, writes=60)
    assert measure(initial, impossible).tokens == _counts(100, 80, 0)
    result = measure(initial, impossible, recovered)
    assert result.warnings == {"token_breakdown_unavailable"}
    assert result.tokens == _counts(140, 80, 0, cache_write_input_tokens=60)


@pytest.mark.parametrize(
    ("prefix_reads", "prefix_writes", "total", "reads", "writes", "expected"),
    [
        (None, 0, 3000, 1000, 0, None),
        (0, None, 2000, 0, 1000, None),
        (None, 0, 2000, None, 1000, 1035),
        (0, None, 3000, 1000, None, 2035),
        (0, 0, 2000, 0, 1000, 1035),
    ],
)
def test_late_cache_classification_only_excludes_ambiguous_categories(
    scan, prefix_reads, prefix_writes, total, reads, writes, expected
):
    at = scan.started_at
    prior = {"cached_input_tokens": prefix_reads, "writes": prefix_writes}
    scan.write_parent_rollout(
        [
            _token_event(at - timedelta(seconds=1), 1000, **prior),
            _token_event(at, 2000, **prior),
            _token_event(at, total, cached_input_tokens=reads, writes=writes),
        ]
    )
    scan.write_rollout("child", [_token_event(at, 30, 5)], parent="scan-parent")
    usage = scan.read_usage()
    if expected is None:
        assert usage["coverage"] == "partial"
        assert usage["totalTokens"] == 35
        assert usage["byRole"]["parent"]["threadCount"] == 0
        assert usage["warnings"] == ["token_breakdown_unavailable"]
    else:
        assert usage["coverage"] == "complete"
        assert usage["totalTokens"] == expected
        assert (usage["cachedInputTokens"], usage["cacheWriteInputTokens"]) == (
            reads or 0,
            writes or 0,
        )


@pytest.mark.parametrize("previous_native", [False, True])
@pytest.mark.parametrize("current_native", [False, True])
def test_legacy_cache_refinement_survives_turn_boundaries(
    scan_usage, tmp_path: Path, previous_native: bool, current_native: bool
) -> None:
    started = START
    initial = _token_event(started, 100, 10)
    initial["payload"]["info"]["total_token_usage"].pop("cache_write_input_tokens")
    refined = _token_event(started, 100, 10, cached_input_tokens=20)
    refined["payload"]["info"]["total_token_usage"]["cache_write_input_tokens"] = 30
    later = _token_event(started, 150, 20, cached_input_tokens=20)
    later["payload"]["info"]["total_token_usage"]["cache_write_input_tokens"] = 30
    events = [
        _task(started, "task_started", "previous"),
        initial,
    ]
    if previous_native:
        events.append(
            _response_event(
                started,
                "scan-parent",
                "previous",
                100,
                10,
                turn_id="previous",
                cached_input_tokens=7,
            )
        )
    events.extend(
        [
            _task(started, "task_started", "current"),
            refined,
        ]
    )
    if current_native:
        events.append(
            _response_event(
                started,
                "scan-parent",
                "current",
                50,
                10,
                turn_id="current",
                cached_input_tokens=5,
            )
        )
    events.append(later)
    events.extend(_task(started, "task_complete", turn) for turn in ("previous", "current"))
    parent = _rollout(tmp_path, "scan-parent", events)
    result = _measure_rollout(scan_usage, parent, started, started)

    expected = _counts(
        150,
        (7 if previous_native else 20) + (5 if current_native else 0),
        20,
        cache_write_input_tokens=0 if previous_native else 30,
    )
    # Native per-response receipts establish both cache counters. Legacy
    # measurements retain their omission marker alongside the refined subtotal.
    if not (previous_native and current_native):
        expected["cacheWriteInputTokensReported"] = False
    assert result.tokens == expected
    assert result.warnings == set()


def test_unverifiable_workers_cannot_inflate_usage(scan):
    at = scan.started_at
    scan.write_parent_rollout([_token_event(at, 12, 4)])
    for thread, options in [
        ("wrong", {"recorded_thread_id": "other"}),
        ("missing-start", {"include_task_start": False}),
        ("untimed", {"include_task_start_timestamp": False}),
    ]:
        scan.write_rollout(thread, [_token_event(at, 800)], parent="scan-parent", **options)
    usage = scan.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    assert usage["threadCount"] == 1
    assert usage["missingThreadCount"] == 3
    assert usage["warnings"] == ["thread_identity_mismatch", "thread_ownership_unavailable"]
    assert usage["totalTokens"] == 16


@pytest.mark.cross_platform
@pytest.mark.parametrize("home_variable", ["CODEX_HOME", "CODEX_SQLITE_HOME"])
@pytest.mark.parametrize("home_kind", ["absolute", "literal_tilde", "relative_home", "home"])
def test_usage_finds_state_database_in_configured_home(
    tmp_path: Path,
    home_variable: str,
    home_kind: str,
    monkeypatch: pytest.MonkeyPatch,
    scan_usage,
) -> None:
    home = tmp_path / ("native home" if sys.platform == "win32" else "native home ")
    if home_kind == "literal_tilde":
        home = tmp_path / ("~ literal" if sys.platform == "win32" else "~ ")
    home.mkdir()
    database = home / "state_5.sqlite"
    database.touch()
    monkeypatch.setenv("CODEX_STATE_DB", "")
    monkeypatch.setenv("CODEX_SQLITE_HOME", "")
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "unused"))
    configured_home = str(home)
    if home_kind == "literal_tilde":
        monkeypatch.chdir(tmp_path)
        configured_home = home.name
    elif home_kind in {"relative_home", "home"}:
        monkeypatch.setenv("HOME", str(home if home_kind == "home" else tmp_path))
        monkeypatch.setenv("USERPROFILE", str(home if home_kind == "home" else tmp_path))
        configured_home = "~" if home_kind == "home" else f"~/{home.name}"
    monkeypatch.setenv(home_variable, configured_home)

    assert scan_usage._codex_state_database() == database.resolve()


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("spelling", "filename"),
    [
        ("leading-relative", " usage.sqlite"),
        (
            "trailing-absolute",
            "usage.sqlite\N{NO-BREAK SPACE}" if sys.platform == "win32" else "usage.sqlite ",
        ),
    ]
    + ([] if sys.platform == "win32" else [("literal-tilde", "~synthetic-usage.sqlite")])
    + ([("filesystem-bytes", b"usage-\xff?#%.sqlite")] if sys.platform == "linux" else []),
)
def test_completion_reads_the_literal_usage_database(
    scan, tmp_path: Path, spelling: str, filename: str | bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    counted = scan.started_at
    scan.write_parent_rollout([_token_event(counted, 18, 2)])
    original = scan.state_db
    selected = tmp_path / os.fsdecode(filename)
    original.rename(selected)

    neighbor = tmp_path / "neighbor"
    neighbor.mkdir()
    other_rollout = _rollout(neighbor, "scan-parent", [_token_event(counted, 96, 2)])
    scan.index_thread("scan-parent", other_rollout)
    original.rename(tmp_path / "usage.sqlite")
    monkeypatch.chdir(tmp_path)
    scan.environment["CODEX_STATE_DB"] = (
        str(selected) if spelling == "trailing-absolute" else selected.name
    )

    usage = scan.complete()["scan"]["usage"]
    assert usage["coverage"] == "complete"
    assert usage["totalTokens"] == 20


@pytest.mark.parametrize("receipt", ["none", "legacy", "native"])
def test_completion_distinguishes_missing_usage_from_observed_zero(scan, receipt):
    at = scan.started_at
    events = [
        _token_event(at - timedelta(seconds=1), 10),
        _event(at, "event_msg", {"type": "token_count", "info": None}),
    ]
    if receipt == "legacy":
        events.append(_token_event(at, 0))
    elif receipt == "native":
        events.extend(
            [
                _response_event(at, "scan-parent", "zero", 0, 0),
                _task(at, "task_complete", "turn-scan-parent"),
            ]
        )
    scan.write_parent_rollout(events)
    usage = scan.complete()["scan"]["usage"]
    if receipt == "none":
        assert usage["coverage"] == "unavailable"
        assert usage["warnings"] == ["token_record_missing", "token_usage_unavailable"]
        assert "totalTokens" not in usage
    else:
        assert usage["coverage"] == "complete"
        assert usage["totalTokens"] == 0


@pytest.mark.parametrize("missing_thread", ["scan-parent", "scan-worker"])
def test_missing_usage_preserves_measured_parent_or_descendant(scan, missing_thread: str) -> None:
    counted = scan.started_at
    for thread in ["scan-parent", "scan-worker"]:
        scan.write_rollout(
            thread,
            [] if thread == missing_thread else [_token_event(counted, 10, 2)],
            parent="scan-parent" if thread == "scan-worker" else None,
            task_started_at=counted,
        )

    expected = {
        "coverage": "partial",
        "source": "codex_rollout",
        **_counts(10, 0, 2),
        "threadCount": 1,
        "missingThreadCount": 1,
        "warnings": [
            "token_record_missing",
            "token_usage_unavailable",
            *(["turn_in_progress"] if missing_thread == "scan-worker" else []),
        ],
    }
    assert scan.complete()["scan"]["usage"].items() >= expected.items()


@pytest.mark.native_macos
@pytest.mark.skipif(sys.platform != "darwin", reason="macOS system path aliases")
@pytest.mark.parametrize("temporary_root", [None, "/tmp"], ids=["var", "tmp"])
def test_completion_accepts_macos_system_rollout_alias(
    scan,
    temporary_root: str | None,
) -> None:
    if temporary_root is None:
        temporary_root = subprocess.check_output(
            ["getconf", "DARWIN_USER_TEMP_DIR"], text=True
        ).strip()
    counted = scan.started_at
    with tempfile.TemporaryDirectory(dir=temporary_root) as directory:
        root = Path(directory)
        canonical = _rollout(root, "scan-parent", [_token_event(counted, 10, 3)])
        alias = root / "rollouts" / "scan-parent.jsonl"
        assert alias != canonical
        assert alias.resolve() == canonical
        scan.index_thread("scan-parent", alias)
        usage = scan.complete()["scan"]["usage"]
    assert usage["coverage"] == "complete"
    assert usage["totalTokens"] == 13


@pytest.mark.native_macos
def test_completion_rejects_non_system_rollout_symlink(scan, tmp_path: Path) -> None:
    counted = scan.started_at
    canonical = _rollout(tmp_path, "scan-parent", [_token_event(counted, 10, 3)])
    symlink = canonical.with_name("linked-rollout.jsonl")
    symlink.symlink_to(canonical)
    scan.index_thread("scan-parent", symlink)
    assert (
        scan.complete()["scan"]["usage"].items()
        >= {
            "coverage": "unavailable",
            "source": "codex_rollout",
            "threadCount": 0,
            "warnings": ["rollout_unavailable", "scan_thread_unavailable"],
        }.items()
    )


def test_completion_counts_deep_worker_retries_and_descendants(deep):
    at = deep.started_at
    worker = str(uuid.uuid4())
    for attempt, thread in [(1, "earlier"), (2, "retry"), (2, "retry")]:
        deep.set_worker(worker, deep.scan_dir / "artifacts" / "worker", attempt, thread)
    deep.write_parent_rollout([_token_event(at, 10, 3)])
    for thread, tokens in [("earlier", 20), ("retry", 30)]:
        deep.write_rollout(thread, [_token_event(at, tokens)])
    deep.write_rollout("child", [_token_event(at, 7)], parent="earlier")
    usage = deep.complete()["scan"]["usage"]
    assert usage["coverage"] == "complete"
    assert usage["totalTokens"] == 70
    assert usage["coverageScope"] == [
        "thread:child",
        "thread:earlier",
        "thread:retry",
        "thread:scan-parent",
    ]


@pytest.mark.parametrize("owner_first", [True, False])
def test_usage_counts_registered_worker_when_its_parent_rollout_is_missing(
    scan_usage, scan, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owner_first: bool
) -> None:
    counted = scan.started_at
    inherited = _token_event(counted, 100, 10)
    scan.write_parent_rollout([_token_event(counted, 10, 3)])
    scan.index_thread("missing-parent", tmp_path / "missing.jsonl", parent="scan-parent")
    scan.write_rollout(
        "registered-worker",
        [_token_event(counted, 120, 15)],
        parent="missing-parent",
        copied_events=[inherited],
    )
    scan.write_rollout("worker-child", [_token_event(counted, 7, 2)], parent="registered-worker")
    for key, value in scan.environment.items():
        monkeypatch.setenv(key, value)
    with sqlite3.connect(scan.state_dir / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        connection.execute(
            "UPDATE scans SET continuation_thread_id = ? WHERE id = ?",
            ("registered-worker", scan.scan_id),
        )
        row = connection.execute("SELECT * FROM scans WHERE id = ?", (scan.scan_id,)).fetchone()
        usage = scan_usage.collect_scan_usage(
            connection,
            row,
            thread_id="scan-parent" if owner_first else None,
            completed_at=counted.isoformat(),
        )

    assert (
        usage.items()
        >= {
            "coverage": "partial",
            "source": "codex_rollout",
            **_counts(37, 0, 10),
            "threadCount": 3,
            "missingThreadCount": 1,
            "warnings": ["rollout_unavailable"],
        }.items()
    )


@pytest.mark.parametrize("delayed_cache_counts", [False, True])
def test_completion_preserves_large_legacy_cost(scan, delayed_cache_counts: bool) -> None:
    counted = scan.started_at
    scan.write_parent_rollout(
        [
            _token_event(scan.started_at - timedelta(seconds=1), 100, 0),
            _token_event(counted, 115, 6, cached_input_tokens=100 if delayed_cache_counts else 0),
            _allowance_event(counted, 6),
        ]
    )
    cost = scan_cost("gpt-5.6-sol", input_tokens=15, cached=4, output_tokens=6, usd=0.002)
    completed = scan.complete("--cost-json", json.dumps(cost) + " " * 8192)["scan"]
    assert completed["cost"] == cost
    assert completed["usage"]["accountRateLimits"][0]["primary"]["usedPercent"] == 6
    if delayed_cache_counts:
        assert completed["usage"]["coverage"] == "unavailable"
        assert completed["usage"]["warnings"] == ["token_breakdown_unavailable"]
        assert "totalTokens" not in completed["usage"]
    else:
        assert completed["usage"]["totalTokens"] == 21


@pytest.mark.parametrize(
    "native_state",
    ["complete", "missing-worker", "missing-turn", "unavailable", "unavailable-turn"],
)
def test_completion_reconciles_supplied_usage_with_native_evidence(scan, native_state: str) -> None:
    counted = scan.started_at
    events = [_token_event(counted, 15, 6), _allowance_event(counted, 6)]
    if native_state == "missing-turn":
        events.extend(
            _event(counted, "event_msg", {"type": kind, "turn_id": "unmeasured-turn"})
            for kind in ("task_started", "task_complete")
        )
    if native_state not in {"unavailable", "unavailable-turn"}:
        scan.write_parent_rollout(events)
        if native_state == "missing-worker":
            scan.index_thread("missing-worker", parent="scan-parent")
    runtime = {
        "source": "codex_runtime",
        "coverage": "complete",
        "observedAt": counted.isoformat(),
        "threadCount": 1,
        "missingThreadCount": 0,
        "coverageScope": ["thread:scan-parent"],
        **_counts(15, 0, 6),
    }
    cost = scan_cost("gpt-5.6-sol", input_tokens=15, output_tokens=6, usd=0.002)
    arguments = ["--cost-json", json.dumps({"usage": runtime, "cost": cost})]
    if native_state == "unavailable-turn":
        arguments.extend(["--thread-id", "scan-parent", "--turn-id", "completion-turn"])
    completed = scan.complete(*arguments)["scan"]
    assert completed["cost"] == cost
    usage = completed["usage"]
    if native_state == "unavailable":
        assert usage == runtime
        return
    if native_state == "unavailable-turn":
        assert usage == {
            **runtime,
            "coverage": "partial",
            "warnings": ["turn_in_progress"],
            "completion": {
                "threadId": "scan-parent",
                "turnId": "completion-turn",
                "finalized": False,
            },
        }
        return
    assert usage["totalTokens"] == 21
    assert usage["source"] == "codex_rollout"
    assert usage["byRole"] == {
        "parent": {**_counts(15, 0, 6), "threadCount": 1},
        "workers": {**_counts(0, 0, 0), "threadCount": 0},
    }
    assert datetime.fromisoformat(usage["window"]["startedAt"]) == scan.started_at
    assert datetime.fromisoformat(usage["tokensUpdatedAt"]) == counted
    assert usage["accountRateLimits"][0]["primary"]["usedPercent"] == 6
    assert usage["coverage"] == ("complete" if native_state == "complete" else "partial")
    if native_state == "missing-worker":
        assert usage["missingThreadCount"] == 1
        assert usage["coverageScope"] == ["thread:missing-worker", "thread:scan-parent"]
        assert usage["warnings"] == ["rollout_unavailable"]
    elif native_state == "missing-turn":
        assert usage["warnings"] == ["token_record_missing"]
    else:
        assert not usage.get("warnings")


def test_direct_control_owner_without_model_turn_reports_zero(deep):
    deep.write_parent_rollout(
        [
            _event(deep.started_at, "turn_context", {}),
            _event(deep.started_at, "response_item", {"type": "message"}),
        ],
        originator="codex_security_deep_scan",
    )
    completed = deep.complete()["scan"]
    usage = completed["usage"]
    assert usage["coverage"] == "complete"
    assert usage["byRole"]["parent"] == {**_counts(0, 0, 0), "threadCount": 1}
    assert usage["totalTokens"] == 0
    assert "cost" not in completed
    assert deep.command("complete-scan")["scan"]["usage"] == usage


def test_direct_control_zero_does_not_hide_missing_workers(deep):
    at = deep.started_at
    originator = "codex_security_deep_scan"
    deep.write_parent_rollout([], originator=originator)
    deep.write_rollout("measured", [_token_event(at, 100, 10)], parent="scan-parent")
    deep.write_rollout(
        "unmeasured", [], parent="scan-parent", task_started_at=at, originator=originator
    )
    deep.index_thread("missing-graph", parent="scan-parent")
    deep.set_worker(
        str(uuid.uuid4()), deep.scan_dir / "artifacts" / "worker", 1, "missing-registered"
    )
    usage = deep.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    assert usage["missingThreadCount"] == 3
    assert usage["warnings"] == [
        "rollout_unavailable",
        "scan_root_unavailable",
        "token_record_missing",
        "token_usage_unavailable",
        "turn_in_progress",
    ]
    assert usage["byRole"] == {
        "parent": {**_counts(0, 0, 0), "threadCount": 1},
        "workers": {**_counts(100, 0, 10), "threadCount": 1},
    }


@pytest.mark.parametrize(
    ("delay", "warning"),
    [
        (-1, "turn_in_progress"),
        (0, "turn_in_progress"),
        (None, "turn_record_invalid"),
        (86400, None),
    ],
)
def test_direct_control_resumed_model_turn_requires_a_usage_receipt(deep, delay, warning):
    event = _task(deep.started_at + timedelta(seconds=delay or 0), "task_started", "resumed-turn")
    if delay is None:
        del event["timestamp"]
    deep.write_parent_rollout([event], originator="codex_security_deep_scan")
    deep.write_rollout("worker", [_token_event(deep.started_at, 100, 10)], parent="scan-parent")
    usage = deep.complete()["scan"]["usage"]
    assert usage["totalTokens"] == 110
    if warning:
        assert usage["coverage"] == "partial"
        assert usage["missingThreadCount"] == 1
        assert usage["warnings"] == ["token_record_missing", "token_usage_unavailable", warning]
    else:
        assert usage["coverage"] == "complete"
        assert usage["threadCount"] == 2


@pytest.mark.parametrize("originator", ["codex_sdk_ts", None])
def test_metadata_only_deep_owner_requires_direct_control_originator(deep, originator):
    deep.write_parent_rollout([], originator=originator)
    usage = deep.complete()["scan"]["usage"]
    assert usage["coverage"] == "unavailable"
    assert "totalTokens" not in usage


def test_budget_keeps_measured_totals_when_a_started_worker_has_no_thread(deep):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, 10)])
    deep.set_worker(str(uuid.uuid4()), deep.scan_dir / "artifacts" / "worker", 1)
    usage = deep.read_usage()
    assert usage["coverage"] == "partial"
    assert usage["totalTokens"] == 110
    assert "worker_thread_unavailable" in usage["warnings"]


@pytest.mark.parametrize("resume", [False, True])
def test_budget_distinguishes_fresh_retry_from_resumed_worker(deep, resume):
    worker = str(uuid.uuid4())
    artifact = deep.scan_dir / "artifacts" / "worker"
    at = deep.started_at
    deep.write_parent_rollout([_token_event(at, 10)])
    for thread, tokens in [("earlier", 100), ("later", 5)]:
        deep.write_rollout(thread, [_token_event(at, tokens)])
    deep.locate_threads({"earlier": (artifact, at)})
    deep.set_worker(worker, artifact, 1, "earlier")
    deep.set_worker(worker, artifact, 2, "earlier" if resume else None)
    deep.set_worker(worker, artifact, 2)
    before = deep.read_usage()
    deep.set_worker(worker, artifact, 3, "later")
    after = deep.read_usage()
    assert (before["totalTokens"], after["totalTokens"]) == (110, 115)
    for usage in (before, after):
        assert usage["coverage"] == ("complete" if resume else "partial")
        assert ("worker_thread_unavailable" in usage.get("warnings", [])) == (not resume)


@pytest.mark.cross_platform
@pytest.mark.parametrize("truncated", [False, True])
@pytest.mark.parametrize("indexed_archive", [False, True])
def test_budget_counts_compressed_comparison_or_reports_partial_usage(
    deep, tmp_path: Path, truncated: bool, indexed_archive: bool
) -> None:
    try:
        from compression import zstd
    except ImportError:
        zstd = pytest.importorskip("backports.zstd")
    counted = deep.started_at
    parent = _rollout(tmp_path, "scan-parent", [_token_event(counted, 100, 10)])
    comparison = _rollout(tmp_path, "comparison", [_token_event(counted, 10, 5)])
    archive = comparison.with_suffix(".jsonl.zst")
    frames = zstd.compress(comparison.read_bytes()) + zstd.compress(b"")
    archive.write_bytes(frames[:-1] if truncated else frames)
    comparison.unlink()
    deep.index_thread("scan-parent", parent)
    deep.index_thread("comparison", archive if indexed_archive else comparison)
    with sqlite3.connect(deep.state_db) as db:
        db.execute(
            "UPDATE threads SET cwd = ?, created_at = ? WHERE id = 'comparison'",
            (str(deep.scan_dir / "artifacts" / "deep_discovery"), int(counted.timestamp())),
        )
    usage = deep.read_usage()
    assert usage["coverage"] == ("partial" if truncated else "complete")
    assert usage["totalTokens"] == (110 if truncated else 125)


@pytest.mark.parametrize("missing_child", [False, True])
def test_budget_usage_includes_final_receipts_and_validation_after_completion(
    scan, tmp_path: Path, missing_child: bool
) -> None:
    stored = scan.complete()["scan"]["usage"]
    after = datetime.now(scan.started_at.tzinfo)
    scan.write_parent_rollout([_token_event(after, 8, 2)])
    scan.write_rollout("validation", [_token_event(after, 40, 10)])
    if missing_child:
        scan.index_thread("validation-child", tmp_path / "missing.jsonl", parent="validation")
    else:
        scan.write_rollout("validation-child", [_token_event(after, 20, 5)], parent="validation")
    usage = scan.read_usage("--validation-thread-id", "validation")
    assert usage["coverage"] == ("partial" if missing_child else "complete")
    assert usage["totalTokens"] == (60 if missing_child else 85)
    assert usage["byRole"]["parent"]["threadCount"] == 2
    assert scan.saved()["usage"] == stored


@pytest.mark.parametrize("input_tokens", [15, 40])
def test_cli_completion_refresh_preserves_native_detail_and_sdk_subtotal(tmp_path, input_tokens):
    scan = _start_scan(tmp_path, registered=True)
    thread = str(uuid.uuid4())
    turn = "completion-turn"
    scan.command("set-scan-thread", "--thread-id", thread)
    at = scan.started_at
    path = _rollout(
        tmp_path,
        thread,
        [
            _task(at, "task_started", turn),
            _token_event(at, 15, 6),
            _allowance_event(at, 6),
            _task(at, "task_complete", turn),
        ],
    )
    scan.index_thread(thread, path)
    args = ("--thread-id", thread, "--turn-id", turn)
    initial = scan.complete(*args)["scan"]["usage"]
    runtime = {
        "source": "codex_runtime",
        "coverage": "complete",
        "observedAt": datetime.now().astimezone().isoformat(),
        "threadCount": 1,
        "coverageScope": [f"thread:{thread}"],
        **_counts(input_tokens, 0, 6),
    }
    refreshed = scan.command("complete-scan", "--cost-json", json.dumps({"usage": runtime}))[
        "scan"
    ]["usage"]
    assert refreshed["totalTokens"] == input_tokens + 6
    assert refreshed["completion"] == initial["completion"]
    assert refreshed["coverage"] == "partial"
    assert refreshed["warnings"] == ["turn_in_progress"]
    assert refreshed["accountRateLimits"] == initial["accountRateLimits"]
    if input_tokens == 15:
        for key in ("byRole", "window", "tokensUpdatedAt"):
            assert refreshed[key] == initial[key]
    finalized = scan.finalize(*args)
    assert finalized["totalTokens"] == input_tokens + 6
    assert finalized["completion"] == {**initial["completion"], "finalized": True}
    assert finalized["coverage"] == "complete"
    assert not finalized.get("warnings")
    assert finalized["accountRateLimits"] == initial["accountRateLimits"]


def test_finalized_completion_identity_survives_unknown_usage_scope(scan) -> None:
    counted = scan.started_at
    turn_id = "completion-turn"
    scan.write_parent_rollout(
        [
            _task(counted, "task_started", turn_id),
            _token_event(counted, 15, 6),
            _task(counted, "task_complete", turn_id),
        ]
    )
    supplied = {
        "source": "codex_runtime",
        "coverage": "partial",
        "threadCount": 1,
        "missingThreadCount": 1,
        "warnings": ["worker_usage_unavailable"],
        "observedAt": counted.isoformat(),
        **_counts(40, 0, 6),
    }
    arguments = ["--thread-id", "scan-parent", "--turn-id", turn_id]
    scan.complete(*arguments, "--cost-json", json.dumps({"usage": supplied}))
    finalized = scan.finalize(*arguments)
    assert finalized["totalTokens"] == 46
    assert finalized["coverage"] == "partial"
    assert finalized["missingThreadCount"] == 1
    assert "worker_usage_unavailable" in finalized["warnings"]
    assert finalized["completion"] == {
        "threadId": "scan-parent",
        "turnId": turn_id,
        "finalized": True,
    }


@pytest.mark.parametrize("native", [True, False])
def test_host_finalizes_exact_completion_turn_without_changing_artifacts(scan, native):
    at = scan.started_at
    turn = "turn-scan-parent"
    initial_receipt = (
        _response_event(at, "scan-parent", "initial", 10, 2) if native else _token_event(at, 10, 2)
    )
    parent = scan.write_parent_rollout([_task(at, "task_started", turn), initial_receipt])
    scan.write_rollout("worker", [_token_event(at, 20, 3)], parent="scan-parent")
    initial = scan.complete(*COMPLETION)["scan"]["usage"]
    completion = {"threadId": "scan-parent", "turnId": turn, "finalized": False}
    assert initial["totalTokens"] == 35
    assert initial["completion"] == completion
    assert initial["warnings"] == ["turn_in_progress"]
    paths = [scan.scan_dir / name for name in ("scan-manifest.json", "findings.json", "report.md")]
    sealed = [path.read_bytes() for path in paths]
    late = datetime.fromisoformat(initial["window"]["endedAt"]) + timedelta(seconds=1)
    if native:
        _append(
            parent,
            _response_event(late, "scan-parent", "final-response", 30, 4, turn_usage=(40, 6)),
            _response_event(late, "scan-parent", "compaction", 50, 5, turn_usage=(90, 11)),
        )
    else:
        _append(parent, _token_event(late, 90, 11))
    _append(
        parent,
        _task(late, "task_complete", turn),
        _task(late, "task_started", "later"),
        _response_event(late, "scan-parent", "unrelated", 900, 90, turn_id="later")
        if native
        else _token_event(late, 990, 101),
    )
    with pytest.raises(SystemExit, match="different completion turn"):
        scan.finalize("--thread-id", "scan-parent", "--turn-id", "another-turn")
    assert scan.saved()["usage"] == initial
    final = scan.finalize(*COMPLETION)
    assert final["coverage"] == "complete"
    assert final["source"] == "codex_rollout"
    assert final.items() >= _counts(110, 0, 14).items()
    assert final["completion"] == {**completion, "finalized": True}
    assert datetime.fromisoformat(final["tokensUpdatedAt"]) == late
    assert datetime.fromisoformat(final["window"]["endedAt"]) == late
    parent.unlink()
    assert scan.finalize(*COMPLETION) == final
    assert [path.read_bytes() for path in paths] == sealed


@pytest.mark.parametrize("turn_status", ["completed", "interrupted", "failed"])
def test_host_final_usage_preserves_missing_worker_warning(
    scan, tmp_path: Path, turn_status: str
) -> None:
    counted = scan.started_at
    turn_id = "turn-scan-parent"
    scan.write_parent_rollout([_response_event(counted, "scan-parent", "final-response", 10, 2)])
    scan.index_thread("scan-worker", tmp_path / "missing-worker.jsonl", parent="scan-parent")
    scan.complete("--thread-id", "scan-parent", "--turn-id", turn_id)
    usage = scan.finalize(
        "--thread-id",
        "scan-parent",
        "--turn-id",
        turn_id,
        "--turn-status",
        turn_status,
    )
    assert (
        usage.items()
        >= {
            "coverage": "partial",
            "source": "codex_rollout",
            **_counts(10, 0, 2),
            "threadCount": 1,
            "missingThreadCount": 1,
            "warnings": ["rollout_unavailable"]
            + ([] if turn_status == "completed" else [f"scan_turn_{turn_status}"]),
            "completion": {"threadId": "scan-parent", "turnId": turn_id, "finalized": True},
        }.items()
    )


@pytest.mark.native_macos
def test_host_final_usage_retries_a_locked_native_database_without_losing_counts(
    scan,
) -> None:
    counted = scan.started_at
    parent = scan.write_parent_rollout([_response_event(counted, "scan-parent", "first", 10, 2)])
    arguments = ("--thread-id", "scan-parent", "--turn-id", "turn-scan-parent")
    initial = scan.complete(*arguments)["scan"]["usage"]
    with parent.open("a", encoding="utf-8") as output:
        final_response = _response_event(counted, "scan-parent", "final", 20, 3, turn_usage=(30, 5))
        output.write(f"{json.dumps(final_response)}\n")
    with sqlite3.connect(scan.state_db) as native_database:
        native_database.execute("BEGIN EXCLUSIVE")
        pending = scan.finalize(*arguments)
        assert pending == initial
        assert pending["totalTokens"] == 12
        assert pending["completion"]["finalized"] is False

    finalized = scan.finalize(*arguments)
    assert (
        finalized.items()
        >= {
            "coverage": "complete",
            "source": "codex_rollout",
            **_counts(30, 0, 5),
            "threadCount": 1,
            "completion": {**initial["completion"], "finalized": True},
        }.items()
    )


def test_host_final_usage_does_not_invent_an_unrecorded_completion_turn(scan) -> None:
    arguments = ("--thread-id", "scan-parent", "--turn-id", "unrecorded-turn")
    scan.write_parent_rollout(
        [
            _response_event(scan.started_at, "scan-parent", "earlier-response", 10, 2),
            _task(scan.started_at, "task_complete"),
        ]
    )
    scan.complete(*arguments)
    finalized = scan.finalize(*arguments)
    assert finalized["coverage"] == "partial"
    assert finalized["totalTokens"] == 12
    assert finalized["warnings"] == ["completion_turn_unavailable"]
    assert finalized["completion"]["finalized"] is True


@pytest.mark.parametrize("outcome", ["failed", "canceled"])
def test_stopped_scan_retains_measured_usage(scan, outcome: str) -> None:
    counted = scan.started_at
    scan.write_parent_rollout([_token_event(counted, 21, 8)])
    if outcome == "failed":
        scan.fail()
    else:
        scan.command("cancel-scan", "--thread-id", "scan-parent")
    stopped = scan.saved()
    assert stopped["progress"]["status"] == outcome
    assert stopped["usage"]["totalTokens"] == 29
    assert stopped["usage"]["coverage"] == "complete"
    assert "cost" not in stopped


@pytest.mark.parametrize(("cached", "writes"), [(10, 0), (0, 10)])
def test_corrected_cache_counts_invalidate_a_saved_price(scan, cached, writes) -> None:
    cost = scan_cost("fixture-model", input_tokens=40, output_tokens=5, usd=0.01)
    scan.fail("--cost-json", json.dumps(cost))
    scan.write_parent_rollout(
        [_token_event(scan.started_at, 40, 5, cached_input_tokens=cached, writes=writes)]
    )
    reconciled = scan.fail()["scan"]
    assert reconciled["usage"]["totalTokens"] == 45
    assert reconciled["usage"]["coverage"] == "complete"
    assert reconciled["usage"]["warnings"] == ["cost_estimate_covers_earlier_usage"]
    assert reconciled["cost"] == cost

    refreshed = {
        **cost,
        "cachedInputTokens": cached,
        "cacheWriteInputTokens": writes,
        "estimatedUsd": 0.02,
    }
    updated = scan.fail("--cost-json", json.dumps(refreshed))["scan"]
    assert updated["cost"] == refreshed
    assert "cost_estimate_covers_earlier_usage" not in updated["usage"].get("warnings", [])


@pytest.mark.parametrize("writes", [None, 0])
def test_only_reported_cache_writes_can_invalidate_a_price(scan, writes) -> None:
    cost = scan_cost("fixture-model", input_tokens=40, cache_write=10, output_tokens=5, usd=0.012)
    scan.fail("--cost-json", json.dumps(cost))
    scan.write_parent_rollout([_token_event(scan.started_at, 40, 5, writes=writes)])

    usage = scan.fail()["scan"]["usage"]
    stale = "cost_estimate_covers_earlier_usage" in usage.get("warnings", [])
    assert stale is (writes is not None)


@pytest.mark.parametrize("priced_writes", [0, 12])
def test_stale_price_respects_observed_worker_writes(scan, priced_writes):
    cost = scan_cost(
        "fixture-model", input_tokens=40, cache_write=priced_writes, output_tokens=5, usd=0.012
    )
    scan.fail("--cost-json", json.dumps(cost))
    at = scan.started_at
    scan.write_parent_rollout([_token_event(at, 20, 2, writes=10)])
    scan.write_rollout("child", [_token_event(at, 20, 3, writes=None)], parent="scan-parent")
    usage = scan.fail()["scan"]["usage"]
    assert usage["cacheWriteInputTokens"] == 10
    assert usage["cacheWriteInputTokensReported"] is False
    stale = "cost_estimate_covers_earlier_usage" in usage.get("warnings", [])
    assert stale is (priced_writes == 0)


def test_failed_scan_reconciles_runtime_subtotals_without_double_counting(scan) -> None:
    runtime = {
        "coverage": "partial",
        "coverageScope": ["thread:scan-parent"],
        "source": "codex_runtime",
        "threadCount": 1,
        "missingThreadCount": 1,
        "cacheWriteInputTokensReported": False,
        **_counts(40, 0, 5),
    }
    cost = scan_cost("fixture-model", input_tokens=40, output_tokens=5, usd=0.01)
    for _ in range(2):
        failed = scan.fail("--cost-json", json.dumps({"usage": runtime, "cost": cost}))["scan"]
        assert failed["usage"] == runtime
        assert failed["cost"] == cost

    counted = scan.started_at
    scan.write_parent_rollout([_token_event(counted, 50, 8)])
    # A terminal retry can reconcile records flushed after the original stop.
    reconciled = scan.fail(message="Do not replace failure.")["scan"]
    assert reconciled["usage"]["totalTokens"] == 58
    assert reconciled["usage"]["source"] == "codex_rollout"
    assert reconciled["usage"]["coverage"] == "complete"
    assert reconciled["usage"]["warnings"] == ["cost_estimate_covers_earlier_usage"]
    assert reconciled["cost"] == cost
    assert reconciled["failureMessage"] == "Fixture failure."
    assert reconciled["progress"] == failed["progress"]
    refreshed_cost = {**cost, "inputTokens": 50, "outputTokens": 8, "estimatedUsd": 0.02}
    reconciled = scan.fail(
        "--cost-json", json.dumps(refreshed_cost), message="Do not replace failure."
    )["scan"]
    assert reconciled["cost"] == refreshed_cost
    assert reconciled["usage"]["coverage"] == "complete"
    assert "cost_estimate_covers_earlier_usage" not in reconciled["usage"].get("warnings", [])

    # A delayed copy of the original receipt can arrive after the price refresh.
    replay = scan.fail("--cost-json", json.dumps({"usage": runtime, "cost": cost}))["scan"]
    assert replay["cost"] == refreshed_cost
    assert replay["usage"]["totalTokens"] == 58
    assert replay["usage"]["coverage"] == "complete"
    assert "cost_estimate_covers_earlier_usage" not in replay["usage"].get("warnings", [])
    assert replay["failureMessage"] == failed["failureMessage"]

    corrected = {**refreshed_cost, "estimatedUsd": 0.009}
    assert scan.fail("--cost-json", json.dumps(corrected))["scan"]["cost"] == corrected


def test_replayed_estimate_keeps_the_price_for_the_corrected_cache_breakdown(scan) -> None:
    def receipt(second: int, cached: int, usd: float) -> str:
        usage = {
            "coverage": "complete",
            "source": "codex_runtime",
            "threadCount": 1,
            "observedAt": (START + timedelta(seconds=second)).isoformat(),
            **_counts(40, cached, 5),
        }
        cost = scan_cost("fixture-model", input_tokens=40, cached=cached, output_tokens=5, usd=usd)
        return json.dumps({"usage": usage, "cost": cost})

    original = receipt(1, 0, 0.01)
    scan.fail("--cost-json", original)
    scan.fail("--cost-json", receipt(2, 12, 0.009))
    replay = scan.fail("--cost-json", original)["scan"]
    assert replay["usage"]["cachedInputTokens"] == 12
    assert replay["cost"]["cachedInputTokens"] == 12
    assert replay["cost"]["estimatedUsd"] == 0.009


@pytest.mark.parametrize("writes", [None, 0])
def test_price_correction_respects_only_reported_cache_writes(scan, writes) -> None:
    scan.write_parent_rollout([_token_event(scan.started_at, 40, 5, writes=writes)])
    original = scan_cost("fixture-model", input_tokens=40, output_tokens=5, usd=0.01)
    scan.fail("--cost-json", json.dumps(original))

    corrected = {**original, "cacheWriteInputTokens": 10, "estimatedUsd": 0.012}
    updated = scan.fail("--cost-json", json.dumps(corrected))["scan"]
    assert updated["cost"] == (corrected if writes is None else original)


@pytest.mark.parametrize("priced_writes", [10, 12])
def test_replayed_price_cannot_undercut_observed_worker_writes(scan, priced_writes):
    at = scan.started_at
    scan.write_parent_rollout([_token_event(at, 20, 2, writes=10)])
    scan.write_rollout("child", [_token_event(at, 20, 3, writes=None)], parent="scan-parent")
    original = scan_cost("fixture-model", input_tokens=40, output_tokens=5, usd=0.01)
    scan.fail("--cost-json", json.dumps(original))
    corrected = {**original, "cacheWriteInputTokens": priced_writes, "estimatedUsd": 0.012}
    scan.fail("--cost-json", json.dumps(corrected))
    replay = scan.fail("--cost-json", json.dumps(original))["scan"]
    assert replay["usage"]["cacheWriteInputTokens"] == 10
    assert replay["usage"]["cacheWriteInputTokensReported"] is False
    assert replay["cost"] == corrected


def test_price_refresh_sees_cache_updates_in_the_same_retry(scan) -> None:
    path = scan.write_parent_rollout([_token_event(scan.started_at, 40, 5, cached_input_tokens=0)])
    original = scan_cost("fixture-model", input_tokens=40, output_tokens=5, usd=0.01)
    scan.fail("--cost-json", json.dumps(original))

    _append(path, _token_event(scan.started_at, 40, 5, cached_input_tokens=10))
    corrected = {**original, "cachedInputTokens": 10, "estimatedUsd": 0.008}
    refreshed = scan.fail("--cost-json", json.dumps(corrected))["scan"]
    assert refreshed["usage"]["cachedInputTokens"] == 10
    assert refreshed["cost"] == corrected


def test_scan_accounting_failure_does_not_replace_stopped_outcome(
    scan, workbench_api, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    context = workbench_api["_WORKBENCH_DB_CONTEXT"]

    def unavailable(*args, **kwargs):
        raise OSError("Synthetic accounting storage failure.")

    monkeypatch.setattr(context.scan_usage, "collect_scan_usage", unavailable)
    with sqlite3.connect(scan.state_dir / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        failed = context.saved_results.fail_scan_locked(
            context,
            connection,
            SimpleNamespace(
                scan_id=scan.scan_id,
                message="Original scan failure.",
                claim_token=None,
                cost_json=None,
            ),
        )["scan"]
    assert failed["progress"]["status"] == "failed"
    assert failed["failureMessage"] == "Original scan failure."
    assert failed["usage"]["coverage"] == "unavailable"
    assert failed["usage"]["warnings"] == ["usage_collection_failed"]
    assert "Synthetic accounting storage failure." in capsys.readouterr().err


@pytest.mark.parametrize(("previous", "corrected"), [(12, 3), (3, 12)])
def test_rereading_an_old_rollout_keeps_a_newer_cache_correction(scan, previous, corrected):
    updated = scan.started_at + timedelta(microseconds=1)
    scan.write_parent_rollout([_token_event(updated, 150, writes=corrected)])
    initial = scan.fail()["scan"]["usage"]
    assert initial["cacheWriteInputTokens"] == corrected

    _rollout(
        scan.target.parent, "scan-parent", [_token_event(scan.started_at, 150, writes=previous)]
    )
    replayed = scan.fail()["scan"]["usage"]
    assert replayed["cacheWriteInputTokens"] == corrected
    assert replayed["tokensUpdatedAt"] == updated.isoformat()
    assert replayed["observedAt"] > initial["observedAt"]

    later = updated + timedelta(microseconds=1)
    _rollout(scan.target.parent, "scan-parent", [_token_event(later, 150, writes=7)])
    assert scan.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 7


@pytest.mark.parametrize("runtime_ahead", [False, True])
def test_late_missing_worker_invalidates_saved_complete_coverage(
    scan, tmp_path: Path, runtime_ahead: bool
) -> None:
    counted = scan.started_at
    parent = scan.write_parent_rollout([_token_event(counted, 21, 8)])
    arguments = (
        (
            "--cost-json",
            json.dumps(
                {
                    "usage": {
                        "coverage": "complete",
                        "coverageScope": ["thread:scan-parent"],
                        "source": "codex_runtime",
                        "threadCount": 1,
                        "observedAt": counted.isoformat(),
                        "tokensUpdatedAt": counted.isoformat(),
                        **_counts(37, 0, 8),
                    }
                }
            ),
        )
        if runtime_ahead
        else ()
    )
    complete = scan.fail(*arguments)["scan"]["usage"]
    assert complete["coverage"] == "complete"
    with sqlite3.connect(scan.state_db) as connection:
        connection.execute(
            "INSERT INTO thread_spawn_edges (parent_thread_id, child_thread_id) VALUES (?, ?)",
            ("scan-parent", "late-worker"),
        )
    partial = scan.fail()["scan"]["usage"]
    assert partial["totalTokens"] == complete["totalTokens"] == (45 if runtime_ahead else 29)
    assert partial["coverage"] == "partial"
    assert partial["missingThreadCount"] == 1
    assert partial["coverageScope"] == ["thread:late-worker", "thread:scan-parent"]
    assert partial["observedAt"] > complete["observedAt"]
    assert partial["tokensUpdatedAt"] == complete["tokensUpdatedAt"]

    # A delayed complete snapshot and vanished logs cannot erase the newer gap
    # or make the retained observation appear fresh.
    parent.unlink()
    replayed = scan.fail("--cost-json", json.dumps({"usage": complete}))["scan"]["usage"]
    assert replayed == partial

    _rollout(tmp_path, "scan-parent", [_token_event(counted, 21, 8)])
    worker = _rollout(
        tmp_path,
        "late-worker",
        [_token_event(counted, 0, 0)],
        parent_thread_id="scan-parent",
    )
    with sqlite3.connect(scan.state_db) as connection:
        connection.execute(
            "INSERT INTO threads (id, rollout_path) VALUES (?, ?)", ("late-worker", str(worker))
        )
    resolved = scan.fail()["scan"]["usage"]
    assert resolved["totalTokens"] == partial["totalTokens"]
    assert resolved["coverage"] == "complete"
    assert resolved["threadCount"] == 2
    if runtime_ahead:
        assert "byRole" not in resolved
    else:
        assert resolved["byRole"]["parent"]["threadCount"] == 1
        assert resolved["byRole"]["workers"]["threadCount"] == 1
    assert resolved.get("missingThreadCount", 0) == 0
    assert not resolved.get("warnings")
    assert resolved["observedAt"] > partial["observedAt"]

    parent.unlink()
    worker.unlink()
    replayed = scan.fail("--cost-json", json.dumps({"usage": partial}))["scan"]["usage"]
    assert replayed == resolved


def test_narrower_observations_preserve_other_thread_gaps(scan, tmp_path: Path) -> None:
    counted = scan.started_at
    parent = scan.write_parent_rollout([_token_event(counted, 21, 8)])
    runtime = {
        "coverage": "partial",
        "coverageScope": ["thread:scan-parent", "thread:validation", "thread:validation-child"],
        "source": "codex_runtime",
        "threadCount": 2,
        "missingThreadCount": 1,
        "observedAt": counted.isoformat(),
        **_counts(37, 0, 8),
    }
    partial = scan.fail("--cost-json", json.dumps({"usage": runtime}))["scan"]["usage"]
    assert partial["coverage"] == "partial"
    assert partial["totalTokens"] == 45
    assert partial["missingThreadCount"] == 1
    assert partial["coverageScope"] == runtime["coverageScope"]
    with sqlite3.connect(scan.state_db) as connection:
        connection.execute(
            "INSERT INTO thread_spawn_edges (parent_thread_id, child_thread_id) VALUES (?, ?)",
            ("scan-parent", "late-worker"),
        )
    narrower_partial = scan.fail()["scan"]["usage"]
    assert narrower_partial["coverage"] == "partial"
    assert narrower_partial["coverageScope"] == [
        "thread:late-worker",
        *runtime["coverageScope"],
    ]
    worker = _rollout(
        tmp_path,
        "late-worker",
        [_token_event(counted, 0, 0)],
        parent_thread_id="scan-parent",
    )
    with sqlite3.connect(scan.state_db) as connection:
        connection.execute(
            "INSERT INTO threads (id, rollout_path) VALUES (?, ?)", ("late-worker", str(worker))
        )
    narrower_complete = scan.fail()["scan"]["usage"]
    assert narrower_complete["coverage"] == "partial"
    assert narrower_complete["coverageScope"] == narrower_partial["coverageScope"]
    assert narrower_complete["totalTokens"] == 45

    # Complete evidence must include every retained branch before it can clear
    # the gap, even when its native subtotal is behind the SDK receipt.
    for thread in ["validation", "validation-child"]:
        path = _rollout(
            tmp_path,
            thread,
            [_token_event(counted, 0, 0)],
            parent_thread_id="scan-parent" if thread == "validation" else "validation",
        )
        with sqlite3.connect(scan.state_db) as connection:
            connection.execute(
                "INSERT INTO threads (id, rollout_path) VALUES (?, ?)", (thread, str(path))
            )
            connection.execute(
                "INSERT INTO thread_spawn_edges (parent_thread_id, child_thread_id) VALUES (?, ?)",
                ("scan-parent" if thread == "validation" else "validation", thread),
            )
    complete = scan.fail()["scan"]["usage"]
    assert complete["coverage"] == "complete"
    assert complete["totalTokens"] == 45
    assert complete["threadCount"] == 4
    assert "byRole" not in complete
    assert complete["coverageScope"] == narrower_partial["coverageScope"]
    assert not complete.get("missingThreadCount")
    assert not complete.get("warnings")
    parent.unlink()
    worker.unlink()
    # Entirely unavailable fresh reads and stale partial payloads cannot
    # resurrect a gap covered by the newer encompassing observation.
    replayed = scan.fail("--cost-json", json.dumps({"usage": narrower_partial}))["scan"]["usage"]
    assert replayed == complete


def test_stopped_scan_preserves_incomparable_scope_uncertainty(scan) -> None:
    counted = scan.started_at
    scan.write_parent_rollout([_token_event(counted, 800, 0)])
    scan.write_rollout("late-worker", [_token_event(counted, 400, 0)], parent="scan-parent")
    # SDK usage includes 800 parent + 200 independent validation tokens, while
    # native collection sees 800 parent + 400 late-worker tokens. Neither
    # aggregate measures the full 1,400-token execution.
    runtime = {
        "coverage": "complete",
        "coverageScope": ["thread:scan-parent", "thread:validation"],
        "source": "codex_runtime",
        "threadCount": 2,
        "observedAt": counted.isoformat(),
        **_counts(1_000, 0, 0),
    }
    cost = scan_cost("fixture-model", input_tokens=1_000, output_tokens=0, usd=0.01)
    stopped = scan.fail("--cost-json", json.dumps({"usage": runtime, "cost": cost}))["scan"]
    usage = stopped["usage"]
    assert usage["totalTokens"] == 1_200
    assert usage["coverage"] == "partial"
    assert usage["coverageScope"] == [
        "thread:late-worker",
        "thread:scan-parent",
        "thread:validation",
    ]
    assert usage["warnings"] == [
        "cost_estimate_covers_earlier_usage",
        "usage_scope_incomplete",
    ]
    assert scan.saved()["usage"] == usage
    # Refreshing the price of this lower bound must not restore complete usage.
    repriced = scan.fail(
        "--cost-json", json.dumps({**cost, "inputTokens": 1_200, "estimatedUsd": 0.012})
    )["scan"]["usage"]
    assert repriced["totalTokens"] == 1_200
    assert repriced["coverage"] == "partial"
    assert repriced["warnings"] == ["usage_scope_incomplete"]


def test_large_measured_scope_survives_saved_scan_round_trip(scan) -> None:
    runtime = {
        "coverage": "partial",
        "coverageScope": [f"thread:{uuid.UUID(int=index)}" for index in range(1, 401)],
        "source": "codex_runtime",
        "threadCount": 399,
        "missingThreadCount": 1,
        **_counts(400, 0, 5),
    }
    encoded = json.dumps({"usage": runtime})
    assert len(encoded.encode("utf-8")) > 8192
    stopped = scan.fail("--cost-json", encoded)["scan"]["usage"]
    assert stopped == runtime
    assert scan.saved()["usage"] == runtime


def test_completed_scan_reconciles_late_unscoped_runtime_usage(tmp_path):
    scan = _start_scan(tmp_path, registered=True)
    thread = str(uuid.uuid4())
    scan.command("set-scan-thread", "--thread-id", thread)
    scan.write_rollout(thread, [_token_event(scan.started_at, 21, 8)])
    assert scan.complete()["scan"]["usage"]["totalTokens"] == 29
    runtime = {
        "coverage": "complete",
        "source": "codex_runtime",
        "threadCount": 1,
        **_counts(40, 0, 5),
    }
    for _ in range(2):
        scan.command("complete-scan", "--cost-json", json.dumps({"usage": runtime}))
        saved = scan.saved()
        assert saved["usage"].items() >= {**runtime, "coverageScope": [f"thread:{thread}"]}.items()
        assert "cost" not in saved


@pytest.mark.parametrize("mode", ["standard", "deep"])
def test_only_protected_receipts_for_this_scan_can_change_accounting(tmp_path, mode):
    scan = _start_scan(tmp_path, mode=mode)
    scan.write_parent_rollout([_token_event(scan.started_at, 10, 2)])
    model = scan.scan_dir / "artifacts" / "deep_discovery" / "usage"
    scan.receipt("scan-parent", _tokens(1_000_000), directory=model)
    scan.receipt("unrelated", _tokens(1_000_000), attempt=2, directory=model)
    scan.write_rollout("unrelated", [_token_event(scan.started_at, 1000000)])
    other = str(uuid.uuid4())
    path = scan.receipt(
        "unrelated", _tokens(1_000_000), directory=scan.receipts.parent / other, scan_id=other
    )
    usage = scan.fail()["scan"]["usage"]
    assert usage["coverage"] == "complete"
    assert usage["totalTokens"] == 12
    assert usage["coverageScope"] == ["thread:scan-parent"]
    scan.receipts.mkdir(exist_ok=True)
    path.rename(scan.receipts / path.name)
    foreign = scan.read_usage()
    assert foreign["totalTokens"] == 12
    assert "thread:unrelated" not in foreign["coverageScope"]
    assert ("worker_usage_receipt_unavailable" in foreign.get("warnings", [])) == (mode == "deep")


def test_cumulative_worker_receipts_count_once_without_native_database(deep):
    deep.receipt("receipt-worker", _tokens(100))
    deep.receipt("receipt-worker", _tokens(150), attempt=2)
    deep.receipt("unmeasured", None, attempt=3)
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["source"] == "codex_runtime"
        assert usage["coverage"] == "partial"
        assert usage["totalTokens"] == usage["byRole"]["workers"]["totalTokens"] == 150
        assert usage["threadCount"] == 1
        assert usage["missingThreadCount"] == 3
        assert "worker_usage_unavailable" in usage["warnings"]


def test_native_receipt_supersedes_equal_cumulative_sdk_measurement(deep):
    at = deep.started_at
    deep.write_parent_rollout([_token_event(at, 10)])
    deep.receipt("worker", _tokens(100))
    deep.receipt("worker", _tokens(150), attempt=2)
    before = deep.fail()["scan"]["usage"]
    assert (before["source"], before["coverage"], before["totalTokens"]) == (
        "codex_runtime",
        "partial",
        160,
    )
    deep.write_rollout("worker", [_token_event(at, 150)], parent="scan-parent")
    after = deep.fail()["scan"]["usage"]
    assert (after["source"], after["coverage"], after["totalTokens"]) == (
        "codex_rollout",
        "complete",
        160,
    )


@pytest.mark.parametrize("native_workers", [True, False])
def test_worker_receipts_preserve_cumulative_totals_and_known_cache_writes(deep, native_workers):
    # Attempt order differs from observation order. The best receipt is in the middle.
    deep.receipt("first", _tokens(150, writes=8), attempt=4, delay=1)
    deep.receipt("first", _tokens(150, writes=12), attempt=2, delay=2)
    deep.receipt(
        "first", {**_tokens(150), "cache_write_input_tokens_reported": False}, attempt=3, delay=3
    )
    deep.receipt("first", _tokens(100, writes=5), attempt=1, delay=4)
    deep.receipt("second", _tokens(40, writes=4), attempt=5)
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    if native_workers:
        for worker, total in [("first", 150), ("second", 40)]:
            event = _token_event(deep.started_at, total, writes=None)
            deep.write_rollout(worker, [event], parent="scan-parent")
    usage = deep.fail()["scan"]["usage"]
    assert usage["totalTokens"] == 190
    assert usage["cacheWriteInputTokens"] == 16
    assert "cacheWriteInputTokensReported" not in usage
    assert usage["source"] == "codex_runtime"
    assert usage["threadCount"] == 3
    assert usage["coverage"] == ("complete" if native_workers else "partial")
    assert usage.get("missingThreadCount", 0) == (0 if native_workers else 2)


@pytest.mark.parametrize(
    ("state", "total", "resolved"),
    [
        ("late_identity", 25, True),
        ("unknown_thread", 25, False),
        ("open_turn", 25, False),
        ("sdk_ahead", 30, False),
    ],
)
def test_stopped_deep_scan_reconciles_missing_sdk_receipts_with_native_usage(
    deep, tmp_path, state, total, resolved
):
    who = "worker"
    first = deep.receipt(None if state in {"late_identity", "unknown_thread"} else who, None)
    scope = [f"worker-attempt:{first.stem}"]
    if state == "sdk_ahead":
        later = deep.receipt(who, _tokens(30), attempt=2)
        scope.append(f"worker-attempt:{later.stem}")
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    deep.index_thread(who, tmp_path / "rollouts" / "worker.jsonl", parent="scan-parent")
    initial = deep.fail()["scan"]["usage"]
    assert initial["coverage"] == "partial"
    assert initial["totalTokens"] == (30 if state == "sdk_ahead" else 0)
    assert "worker_usage_unavailable" in initial["warnings"]
    if state == "late_identity":
        deep.receipt(who, None)
    _rollout(
        tmp_path,
        who,
        [_token_event(deep.started_at, 20, 5)],
        parent_thread_id="scan-parent",
        include_task_complete=state != "open_turn",
    )
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["coverage"] == ("complete" if resolved else "partial")
        assert usage["totalTokens"] == total
        assert usage.get("missingThreadCount", 0) == (0 if resolved else 1)
        assert ("worker_usage_unavailable" in usage.get("warnings", [])) is not resolved
        assert set(scope) <= set(usage["coverageScope"])
        if state == "open_turn":
            assert "turn_in_progress" in usage["warnings"]


def test_cancel_scan_retains_runtime_usage_on_repeated_cancellation(scan) -> None:
    cost = scan_cost("fixture-model", input_tokens=40, output_tokens=5, usd=0.01)
    with sqlite3.connect(scan.state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE scans SET cost_json = ? WHERE id = ?", (json.dumps(cost), scan.scan_id)
        )
    runtime = {
        "coverage": "complete",
        "source": "codex_runtime",
        "threadCount": 1,
        **_counts(40, 0, 5),
    }
    for _ in range(2):
        scan.command("cancel-scan", "--cost-json", json.dumps({"usage": runtime}))
        saved = scan.saved()
        assert saved["progress"]["status"] == "canceled"
        assert saved["usage"] == runtime
        assert saved["cost"] == cost


@pytest.mark.parametrize(
    ("kind", "archive"),
    [
        ("dedup", "current"),
        ("discovery", "current"),
        ("discovery", "legacy"),
        pytest.param(
            "discovery",
            "short",
            marks=pytest.mark.skipif(sys.platform == "win32", reason="POSIX archive naming"),
        ),
    ],
)
def test_completion_recovers_replaced_deep_worker_threads(deep, tmp_path, kind, archive):
    at = (deep.started_at - timedelta(seconds=1)).replace(microsecond=500123)
    before = at.replace(microsecond=400000)
    artifacts = deep.scan_dir / "artifacts"
    artifact = artifacts / "usage-worker"
    cwd = artifact if kind == "discovery" else artifacts
    comparison = artifacts / "deep_discovery"
    worker_id = str(uuid.uuid4())
    with sqlite3.connect(deep.state_dir / "workbench.sqlite3") as db:
        db.execute("UPDATE scans SET started_at = ? WHERE id = ?", (at.isoformat(), deep.scan_id))
        if kind == "dedup":
            db.execute(
                "INSERT INTO deep_scan_workers (id,scan_id,kind,status,prompt_path,artifact_dir,created_at,updated_at) VALUES (?,?,'dedup','queued',?,?,?,?)",
                (
                    worker_id,
                    deep.scan_id,
                    str(artifact / "prompt.md"),
                    str(artifact),
                    at.isoformat(),
                    at.isoformat(),
                ),
            )
    # Only the current attempt is bound in the workbench. Recover its predecessor by cwd.
    deep.set_worker(worker_id, artifact, 1, "current", kind)
    deep.set_worker(worker_id, artifact, 2, "current", kind)
    deep.write_parent_rollout([_token_event(at, 10)])

    def worker(thread, cost, path, started):
        log = deep.write_rollout(thread, [_token_event(at, cost)], session_started_at=started)
        deep.locate_threads({thread: (path, started)})
        return log

    worker("current", 20, cwd, before)
    earlier = worker("first", 30, cwd, at.replace(microsecond=500000))
    deep.write_rollout("child", [_token_event(at, 5)], parent="first")
    worker("comparison", 40, comparison, at)
    worker("unrelated", 100, tmp_path / "other-scan", at)
    worker("boundary", 200, cwd, before)
    deep.index_thread("old-child", parent="boundary")
    for thread, offset in [("past", -1), ("future", 1)]:
        deep.index_thread(thread, tmp_path / f"{thread}.jsonl")
        deep.locate_threads({thread: (cwd, at + timedelta(days=offset))})
    initial = deep.complete(*COMPLETION)["scan"]["usage"]
    assert initial["warnings"] == ["turn_in_progress"]
    assert (initial["totalTokens"], initial["threadCount"]) == (105, 5)

    arguments = []
    if archive == "short":
        digest = hashlib.sha256(deep.scan_dir.name.encode()).hexdigest()
        moved = deep.scan_dir.with_name(f".previous-{digest}-fixture")
        deep.scan_dir.rename(moved)
        deep.scan_dir.mkdir(mode=0o700)
        arguments = ["--archived-scan-dir", str(moved)]
    register_scan(
        deep.state_dir,
        deep.target,
        deep.scan_dir,
        "--archive-existing",
        *arguments,
        recipe=repository_recipe(deep.target, "deep"),
        environment=deep.environment,
    )
    if archive != "current":
        with sqlite3.connect(deep.state_dir / "workbench.sqlite3") as db:
            db.execute(
                "UPDATE deep_scan_workers SET artifact_dir=? WHERE id=?", (str(artifact), worker_id)
            )
    ended = datetime.fromisoformat(initial["window"]["endedAt"])
    worker("replacement", 400, comparison, ended + timedelta(microseconds=1))
    _append(earlier, _token_event(at, 50))
    finalized = deep.finalize(*COMPLETION)
    assert finalized["completion"]["finalized"] is True
    assert (finalized["totalTokens"], finalized["threadCount"]) == (125, 5)


@pytest.mark.parametrize("missing", ["cwd", "created_at"])
def test_deep_usage_retains_bound_sessions_without_directory_metadata(deep, missing: str) -> None:
    deep.write_parent_rollout([_token_event(deep.started_at, 10, 3)])
    with sqlite3.connect(deep.state_db) as db:
        db.execute(f"ALTER TABLE threads DROP COLUMN {missing}")
    usage = deep.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    assert usage["warnings"] == ["worker_directories_unavailable"]
    assert (usage["totalTokens"], usage["threadCount"]) == (13, 1)


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("platform_name", "directory", "recorded_cwd", "matches"),
    [
        ("nt", r"C:\Scans\Job\output", "\\\\?\\c:\\scans\\job\\OUTPUT\\", True),
        ("nt", r"C:\Scans\Job\output", "C:/scans/job/output/", True),
        (
            "nt",
            r"\\server\share\Scans\Job\output",
            "\\\\?\\UNC\\SERVER\\share\\scans\\job\\output\\",
            True,
        ),
        ("nt", r"C:\Scans\Job\output", r"\\?\C:\Scans\Job\other-output", False),
        ("posix", "/scans/Job/output", "/scans/Job/output", True),
        ("posix", "/scans/Job/output", "/scans/job/output", False),
    ],
)
def test_worker_discovery_matches_platform_path_spelling(
    scan_usage,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    platform_name: str,
    directory: str,
    recorded_cwd: str,
    matches: bool,
) -> None:
    started = START
    environment = {"CODEX_SQLITE_HOME": str(tmp_path / "codex-sqlite")}
    state_database = Path(environment["CODEX_SQLITE_HOME"]) / "state_5.sqlite"
    for thread in ("current-worker", "replaced-worker"):
        _index_thread(state_database, thread, _rollout(tmp_path, thread, []))
    with sqlite3.connect(state_database) as connection:
        connection.execute(
            "UPDATE threads SET cwd = ?, created_at = ? WHERE id = ?",
            (recorded_cwd, int(started.timestamp()), "replaced-worker"),
        )
    monkeypatch.setattr(scan_usage, "os", SimpleNamespace(name=platform_name))
    warnings: set[str] = set()

    sessions, missing = scan_usage._discover_rollout_sessions(
        state_database,
        ["current-worker"],
        warnings,
        worker_directories={directory: False},
        started_at=started,
        completed_at=started + timedelta(seconds=1),
    )

    expected_threads = {"current-worker", "replaced-worker"} if matches else {"current-worker"}
    assert {session.thread_id for session in sessions} == expected_threads
    assert missing == set()
    assert warnings == set()


def test_unmeasured_worker_still_contributes_the_latest_owned_account_snapshot(scan):
    first = scan.started_at
    latest = first + timedelta(microseconds=1)
    without_windows = {"type": "token_count", "info": None, "rate_limits": {}}
    scan.write_parent_rollout(
        [
            _token_event(first, 10, 3),
            _allowance_event(first, 6),
            _allowance_event(first, 2, "another-limit"),
            _event(latest + timedelta(microseconds=1), "event_msg", without_windows),
            _allowance_event(first + timedelta(days=1), 99),
        ]
    )
    scan.write_rollout(
        "child", [_allowance_event(latest, 69), _allowance_event(first, 6)], parent="scan-parent"
    )
    scan.write_rollout("unrelated", [_allowance_event(latest + timedelta(microseconds=1), 100)])
    usage = scan.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    assert usage["warnings"] == ["token_record_missing", "token_usage_unavailable"]
    assert usage["totalTokens"] == 13
    assert datetime.fromisoformat(usage["tokensUpdatedAt"]) == first
    limits = {item["limitId"]: item for item in usage["accountRateLimits"]}
    assert limits["codex"] == {
        "limitId": "codex",
        "observedAt": latest.isoformat(),
        "primary": {"usedPercent": 69, "windowMinutes": 10080, "resetsAt": 1800000000},
        "secondary": None,
    }
    assert limits["another-limit"]["primary"]["usedPercent"] == 2
    assert scan.saved()["usage"] == usage


def test_completion_collects_large_usage_from_owned_rollouts(scan) -> None:
    counted = scan.started_at
    limit_ids = {f"fixture-limit-{index}" for index in range(60)}
    scan.write_parent_rollout(
        [
            _token_event(counted, 120, 15, cached_input_tokens=30),
            *[_allowance_event(counted, 6, limit_id) for limit_id in sorted(limit_ids)],
        ]
    )

    completed = scan.complete()["scan"]

    assert completed["progress"]["status"] == "complete"
    usage = completed["usage"]
    assert len(json.dumps({"usage": usage}, separators=(",", ":")).encode("utf-8")) > 8192
    assert usage["coverage"] == "complete"
    assert usage["threadCount"] == 1
    assert usage.items() >= _counts(120, 30, 15).items()
    assert {limit["limitId"] for limit in usage["accountRateLimits"]} == limit_ids
    assert scan.saved()["usage"] == usage


def test_host_final_usage_recovers_missing_records_and_late_allowances(scan):
    initial = scan.complete(*COMPLETION)["scan"]["usage"]
    assert initial["coverage"] == "unavailable"
    assert initial["warnings"] == ["codex_state_unavailable", "turn_in_progress"]
    assert initial["completion"]["finalized"] is False
    assert "totalTokens" not in initial
    assert scan.finalize(*COMPLETION) == initial
    parent = scan.write_parent_rollout([_allowance_event(scan.started_at, 6)])
    pending = scan.finalize(*COMPLETION)
    assert pending["completion"] == initial["completion"]
    assert "totalTokens" not in pending
    assert pending["accountRateLimits"][0]["primary"]["usedPercent"] == 6
    assert scan.saved()["usage"] == pending
    _append(parent, _response_event(scan.started_at, "scan-parent", "final-response", 10, 2))
    final = scan.finalize(*COMPLETION)
    assert final["coverage"] == "complete"
    assert final["totalTokens"] == 12
    assert final["completion"]["finalized"] is True
    assert final["accountRateLimits"] == pending["accountRateLimits"]


@pytest.mark.parametrize(
    ("receipt", "terminal", "warnings"),
    [
        (
            False,
            "turn_aborted",
            ["token_record_missing", "token_usage_unavailable", "turn_interrupted"],
        ),
        (True, "turn_aborted", ["turn_interrupted"]),
        (True, None, ["turn_in_progress"]),
    ],
)
def test_completion_counts_only_observed_tokens_from_unfinished_workers(
    scan, receipt, terminal, warnings
):
    at = scan.started_at
    scan.write_parent_rollout([_token_event(at, 12, 3)])
    events = []
    if receipt:
        events.append(_response_event(at, "worker", "response", 20, 5))
    if terminal:
        events.append(_task(at, terminal))
    scan.write_rollout(
        "worker", events, parent="scan-parent", task_started_at=at, include_task_complete=False
    )
    usage = scan.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    assert usage["warnings"] == warnings
    assert usage["totalTokens"] == (40 if receipt else 15)
    assert usage["byRole"]["workers"]["totalTokens"] == (25 if receipt else 0)
    assert usage.get("missingThreadCount", 0) == (0 if receipt else 1)


def test_completion_marks_in_flight_usage_partial_even_with_earlier_receipts(
    scan,
) -> None:
    counted = scan.started_at
    scan.write_parent_rollout(
        [
            _task(counted, "task_started", "scan-turn"),
            _token_event(counted, 12, 3),
            _task(counted + timedelta(days=1), "task_complete"),
        ]
    )
    usage = scan.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    assert usage["totalTokens"] == 15
    assert usage["warnings"] == ["turn_in_progress"]


@pytest.mark.parametrize(
    ("terminal", "first", "warnings"),
    [
        ("task_complete", None, {"token_record_missing"}),
        ("turn_aborted", None, {"token_record_missing", "turn_interrupted"}),
        (
            "turn_aborted",
            _response_event(START, "scan-parent", "zero", 0, 0, turn_id="first"),
            {"turn_interrupted"},
        ),
        ("task_complete", _token_event(START, 0), set()),
    ],
)
def test_closed_turn_coverage_survives_later_success(measure, terminal, first, warnings):
    result = measure(
        _task(START, "task_started", "first"),
        *([first] if first else []),
        _task(START, terminal, "first"),
        _task(START, "task_started", "second"),
        _response_event(START, "scan-parent", "second", 10, 2, turn_id="second"),
        _task(START, "task_complete", "second"),
    )
    assert result.tokens == _counts(10, 0, 2)
    assert result.warnings == warnings


@pytest.mark.parametrize("receipt", [None, "legacy", "native"])
def test_closed_turn_coverage_retains_before_window_receipt_evidence(
    scan_usage, tmp_path: Path, receipt: str | None
) -> None:
    started = datetime.fromisoformat("2026-01-01T00:00:01+00:00")
    before = started - timedelta(seconds=1)
    events = [_task(before, "task_started", "first")]
    if receipt:
        events.append(
            _response_event(before, "scan-parent", "before", 20, 3, turn_id="first")
            if receipt == "native"
            else _token_event(before, 20, 3)
        )
    events.extend(
        [
            _task(started, "task_complete", "first"),
            _task(started, "task_started", "second"),
            _response_event(started, "scan-parent", "counted", 10, 2, turn_id="second"),
            _task(started, "task_complete", "second"),
        ]
    )
    rollout = _rollout(tmp_path, "scan-parent", events)
    usage = _measure_rollout(scan_usage, rollout, started, started)
    assert usage.tokens == _counts(10, 0, 2)
    assert usage.warnings == (set() if receipt else {"token_record_missing"})


def test_closed_turn_coverage_accepts_delayed_receipt_for_same_turn(
    scan_usage, tmp_path: Path
) -> None:
    started = START
    rollout = _rollout(
        tmp_path,
        "scan-parent",
        [
            _task(started, "task_started", "first"),
            _task(started, "task_complete", "first"),
            _response_event(started, "scan-parent", "late", 10, 2, turn_id="first"),
        ],
    )
    usage = _measure_rollout(scan_usage, rollout, started, started)
    assert usage.tokens == _counts(10, 0, 2)
    assert usage.warnings == set()


def test_closed_turn_coverage_preserves_interruption_after_same_turn_resumes(
    scan_usage,
    tmp_path: Path,
) -> None:
    started = START
    rollout = _rollout(
        tmp_path,
        "scan-parent",
        [
            _task(started, "task_started", "same-turn"),
            _task(started, "turn_aborted", "same-turn"),
            _task(started, "task_started", "same-turn"),
            _response_event(started, "scan-parent", "recovered", 10, 2, turn_id="same-turn"),
            _task(started, "task_complete", "same-turn"),
        ],
    )
    usage = _measure_rollout(scan_usage, rollout, started, started)
    assert usage.tokens == _counts(10, 0, 2)
    assert usage.warnings == {"turn_interrupted"}


def test_closed_turn_coverage_ignores_inherited_and_outside_window_interruptions(
    scan_usage,
    tmp_path: Path,
) -> None:
    started = START
    before = started - timedelta(seconds=1)
    after = started + timedelta(seconds=1)
    rollout = _rollout(
        tmp_path,
        "worker",
        [
            _response_event(started, "worker", "counted", 10, 2),
            _task(started, "task_complete", "turn-worker"),
            _task(after, "task_started", "later"),
            _task(after, "turn_aborted", "later"),
        ],
        parent_thread_id="scan-parent",
        copied_events=[
            _task(before, "turn_aborted", "inherited"),
        ],
    )
    usage = _measure_rollout(
        scan_usage, rollout, started, started, thread_id="worker", parent_id="scan-parent"
    )
    assert usage.tokens == _counts(10, 0, 2)
    assert usage.warnings == set()


def test_empty_later_worker_turn_does_not_mask_an_earlier_receipt(scan):
    at = scan.started_at
    scan.write_parent_rollout([_token_event(at, 12, 3)])
    scan.write_rollout(
        "worker",
        [
            _response_event(at, "worker", "measured", 20, 5),
            _task(at, "task_complete"),
            _task(at, "task_started", "empty"),
            _task(at, "task_complete", "empty"),
        ],
        parent="scan-parent",
        include_task_complete=False,
    )
    usage = scan.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    assert usage["warnings"] == ["token_record_missing"]
    assert usage["totalTokens"] == 40
    assert usage["byRole"]["workers"]["totalTokens"] == 25
