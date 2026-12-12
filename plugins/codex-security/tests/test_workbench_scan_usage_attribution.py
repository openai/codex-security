"""Exercise native receipt attribution, saved owner boundaries, and worker recovery."""

from __future__ import annotations

import json
import sqlite3
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_workbench_scan_usage import (
    ScanFixture,
    _allowance_event,
    _counts,
    _event,
    _measure_rollout,
    _response_event,
    _rollout,
    _start_scan,
    _state_graph,
    _token_event,
)
from test_workbench_scan_usage import (
    scan_usage as scan_usage,
)
from workbench_test_support import fail_scan, run_workbench, upsert_deep_worker, worker_paths


def _tokens(input_tokens, output_tokens=0, **breakdown):
    return {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
        **breakdown,
    }


def _receipt(at, response_id, usage, *, thread_id="parent", model="gpt-5.6-sol", **details):
    return _event(
        at,
        "token_usage_record",
        {
            "thread_id": thread_id,
            "response_id": response_id,
            "model": model,
            "usage": usage,
            **details,
        },
    )


def _counted_receipt(at, response_id, count, cumulative):
    return _receipt(
        at,
        response_id,
        _tokens(count, cache_write_input_tokens=0),
        thread_token_usage=_tokens(cumulative, cache_write_input_tokens=0),
    )


@pytest.mark.parametrize(
    "worker_home",
    [
        "recorded",
        "recorded-committed",
        "recorded-tampered",
        "recorded-owner",
        "external-owner",
        "current",
        "inherited-sqlite",
        "current-prefix",
        "recorded-prefix",
        "current-unreadable",
        "current-mismatched",
        "external-sqlite",
        "external-archived",
        "external-late-parent",
        "external-shared-home",
        "external-missing-copy",
        "external-missing-child",
        "unavailable",
    ],
)
def test_completion_keeps_owner_and_workers_in_their_recorded_homes(
    tmp_path: Path, worker_home: str
) -> None:
    current_home = tmp_path / "current-home"
    copied_rollout = worker_home in {
        "current-prefix",
        "recorded-prefix",
        "current-unreadable",
        "current-mismatched",
    }
    environment = {
        "CODEX_HOME": str(current_home),
        "CODEX_SQLITE_HOME": str(current_home / "sqlite"),
        "CODEX_STATE_DB": str(current_home / "sqlite" / "state_5.sqlite"),
    }
    owners = {
        f"owner-{index}": _rollout(
            tmp_path,
            f"owner-{index}",
            [_event(datetime.now().astimezone(), "turn_context", {"turn_id": "original"})],
        )
        for index in (1, 2)
    }
    _state_graph(environment, owners, [])

    def complete(index: int) -> dict[str, Any]:
        root = tmp_path / f"scan-{index}"
        root.mkdir(mode=0o700)
        target = root / "target"
        target.mkdir()
        selected_home = current_home if worker_home == "current" else root / "original-home"
        if worker_home == "external-shared-home":
            selected_home = tmp_path / "shared-original-home"
        deep = run_workbench(
            root / "state",
            "begin-deep-scan",
            "--thread-id",
            f"owner-{index}",
            "--target-path",
            str(target),
            "--scan-root",
            str(root / "scans"),
            environment=environment,
        )["deepScan"]
        scan_id, scan_dir = deep["scanId"], Path(deep["scanDir"])
        snapshot = scan_dir / "artifacts/deep_discovery/execution-settings.json"
        assert not snapshot.exists()
        # These original facts were persisted by a newer writer release.
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        snapshot.write_text(
            json.dumps(
                {
                    "version": 1,
                    "settings": {
                        "codexHome": str(selected_home),
                        "codexPath": sys.executable,
                    },
                }
            )
        )
        owner_json = json.dumps(
            {
                "threadId": f"owner-{index}",
                "turnId": "original",
                "startedAt": deep["createdAt"],
                "dedicated": False,
            }
        )
        with sqlite3.connect(root / "state" / "workbench.sqlite3") as connection:
            (captured,) = connection.execute(
                "SELECT usage_owner_json FROM deep_scan_runs WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            assert json.loads(captured) == json.loads(owner_json)
            owner_json = captured
            connection.execute(
                "UPDATE deep_scan_runs SET execution_settings_json = ? WHERE scan_id = ?",
                (snapshot.read_text(), scan_id),
            )
        if worker_home == "recorded-committed":
            snapshot.unlink()
        elif worker_home == "recorded-tampered":
            snapshot.write_text(
                json.dumps({"version": 1, "settings": {"codexHome": str(current_home)}})
            )
        original_bytes = snapshot.read_bytes() if snapshot.exists() else None
        fixture = ScanFixture(
            root / "state",
            target,
            scan_id,
            scan_dir,
            datetime.fromisoformat(deep["createdAt"].replace("Z", "+00:00")),
            environment,
            "deep",
        )
        counted = fixture.started_at + timedelta(microseconds=1)
        with owners[f"owner-{index}"].open("a") as stream:
            stream.write(json.dumps(_token_event(counted, index * 10, 2)) + "\n")
            stream.write(json.dumps(_event(counted, "turn_context", {"turn_id": "later"})) + "\n")
            stream.write(json.dumps(_token_event(counted, 9000, 900)) + "\n")
        worker_threads = {}
        if worker_home in {"recorded-owner", "external-owner"}:
            owner_id = f"owner-{index}"
            worker_threads[owner_id] = owners[owner_id]
            worker_threads[f"unrelated-owner-child-{index}"] = _rollout(
                root,
                f"unrelated-owner-child-{index}",
                [_token_event(counted, 7000, 700)],
                parent_thread_id=owner_id,
            )
            with sqlite3.connect(environment["CODEX_STATE_DB"]) as connection:
                connection.execute("DELETE FROM threads WHERE id = ?", (owner_id,))
        for kind in ("discovery", "second-discovery"):
            thread_id = f"{kind}-{index}"
            artifact = scan_dir / "artifacts" / thread_id
            artifact.mkdir()
            prompt = artifact / "prompt.md"
            prompt.write_text("Review the synthetic target.\n")
            run_workbench(
                fixture.state_dir,
                "upsert-deep-scan-worker",
                "--scan-id",
                scan_id,
                "--worker-id",
                str(uuid.uuid4()),
                "--kind",
                "discovery",
                "--status",
                "running",
                "--prompt-path",
                str(prompt),
                "--artifact-dir",
                str(artifact),
                "--sdk-thread-id",
                thread_id,
                environment=environment,
            )
            worker_threads[thread_id] = _rollout(
                root,
                thread_id,
                [
                    *(
                        [_event(counted, "turn_context", {"model": "model-alpha"})]
                        if copied_rollout and kind == "discovery"
                        else []
                    ),
                    _token_event(counted, index * 20, 3),
                    _event(
                        counted,
                        "turn_context",
                        {
                            "turn_id": "resumed",
                            **(
                                {"model": "model-beta"}
                                if copied_rollout and kind == "discovery"
                                else {}
                            ),
                        },
                    ),
                    _token_event(counted, index * 30, 5),
                ],
            )
        middle_id = f"middle-{index}"
        if worker_home == "external-late-parent":
            worker_threads[middle_id] = _rollout(
                root,
                middle_id,
                [_token_event(counted, index * 9, 2)],
                parent_thread_id=f"discovery-{index}",
            )
        child_id = f"child-{index}"
        worker_threads[child_id] = _rollout(
            root,
            child_id,
            [_token_event(counted, index * 7, 1)],
            parent_thread_id=(
                middle_id if worker_home == "external-late-parent" else f"discovery-{index}"
            ),
        )
        if worker_home in {"current", "inherited-sqlite"}:
            with sqlite3.connect(environment["CODEX_STATE_DB"]) as connection:
                connection.executemany(
                    "INSERT INTO threads (id, rollout_path) VALUES (?, ?)",
                    [(key, str(path)) for key, path in worker_threads.items()],
                )
                connection.execute(
                    "INSERT INTO thread_spawn_edges VALUES (?, ?)", (f"discovery-{index}", child_id)
                )
            if worker_home == "inherited-sqlite":
                # Earlier launches used A; the resumed process forwards its
                # explicit SQLite home C even while workers keep Codex home A.
                _state_graph(
                    {"CODEX_SQLITE_HOME": str(selected_home)},
                    {f"discovery-{index}": worker_threads[f"discovery-{index}"]},
                    [],
                )
        elif worker_home in {
            "recorded",
            "recorded-committed",
            "recorded-tampered",
            "recorded-owner",
            "current-prefix",
            "recorded-prefix",
            "current-unreadable",
            "current-mismatched",
        }:
            recorded_threads = dict(worker_threads)
            if worker_home not in {"recorded", "recorded-committed", "recorded-tampered"}:
                thread_id = f"discovery-{index}"
                full = worker_threads[thread_id]
                copied = full.with_name(f"copied-{thread_id}.jsonl")
                copied.write_bytes(b"\n".join(full.read_bytes().splitlines()[:3]) + b"\n")
                if worker_home == "current-unreadable":
                    copied.write_text("invalid session metadata\n")
                elif worker_home == "current-mismatched":
                    copied.write_text(full.read_text().replace(thread_id, "unrelated-thread"))
                current_copy = copied
                if worker_home == "recorded-prefix":
                    recorded_threads[thread_id] = copied
                    current_copy = full
                with sqlite3.connect(environment["CODEX_STATE_DB"]) as connection:
                    connection.execute(
                        "INSERT INTO threads (id, rollout_path) VALUES (?, ?)",
                        (thread_id, str(current_copy)),
                    )
            _state_graph(
                {"CODEX_SQLITE_HOME": str(selected_home)},
                recorded_threads,
                [
                    (f"discovery-{index}", child_id),
                    *(
                        [(f"owner-{index}", f"unrelated-owner-child-{index}")]
                        if worker_home == "recorded-owner"
                        else []
                    ),
                ],
            )
        elif worker_home in {
            "external-sqlite",
            "external-archived",
            "external-owner",
            "external-late-parent",
            "external-shared-home",
            "external-missing-copy",
            "external-missing-child",
        }:
            # Native keeps rollouts in its Codex home even when its SQLite
            # index lives elsewhere and recovery chooses a different index.
            sessions = (
                selected_home / "archived_sessions"
                if worker_home == "external-archived"
                else selected_home / "sessions" / "2026" / "01" / "01"
            )
            sessions.mkdir(parents=True, exist_ok=True)
            for thread_id, path in worker_threads.items():
                recorded = sessions / f"rollout-{thread_id}.jsonl"
                path.rename(recorded)
                worker_threads[thread_id] = recorded
            _state_graph(
                {"CODEX_SQLITE_HOME": str(root / "original-external-sqlite")},
                worker_threads,
                (
                    [(f"discovery-{index}", middle_id), (middle_id, child_id)]
                    if worker_home == "external-late-parent"
                    else [
                        (f"discovery-{index}", child_id),
                        *(
                            [(f"owner-{index}", f"unrelated-owner-child-{index}")]
                            if worker_home == "external-owner"
                            else []
                        ),
                    ]
                ),
            )
        if worker_home == "external-late-parent":
            # Recovery's index knows the grandchild; its parent remains only
            # in the recorded worker home after the external index changed.
            with sqlite3.connect(environment["CODEX_STATE_DB"]) as connection:
                connection.executemany(
                    "INSERT INTO threads (id, rollout_path) VALUES (?, ?)",
                    [
                        (thread_id, str(worker_threads[thread_id]))
                        for thread_id in (f"discovery-{index}", child_id)
                    ],
                )
                connection.executemany(
                    "INSERT INTO thread_spawn_edges VALUES (?, ?)",
                    [(f"discovery-{index}", middle_id), (middle_id, child_id)],
                )
        if worker_home in {"external-missing-copy", "external-missing-child"}:
            first_id = f"discovery-{index}"
            with sqlite3.connect(environment["CODEX_STATE_DB"]) as connection:
                connection.execute(
                    "INSERT INTO threads (id, rollout_path) VALUES (?, ?)",
                    (
                        first_id,
                        str(root / "missing-copy.jsonl")
                        if worker_home == "external-missing-copy"
                        else str(worker_threads[first_id]),
                    ),
                )
                if worker_home == "external-missing-child":
                    connection.execute(
                        "INSERT INTO thread_spawn_edges VALUES (?, ?)", (first_id, child_id)
                    )
                    worker_threads[child_id].unlink()
        fixture.write_completed_draft()
        result = run_workbench(
            fixture.state_dir, "complete-scan", "--scan-id", scan_id, environment=environment
        )["scan"]["usage"]
        assert (snapshot.read_bytes() if snapshot.exists() else None) == original_bytes
        with sqlite3.connect(fixture.state_dir / "workbench.sqlite3") as connection:
            assert connection.execute(
                "SELECT usage_owner_json FROM deep_scan_runs WHERE scan_id = ?", (scan_id,)
            ).fetchone() == (owner_json,)
        return result

    # Both completions share current home B; each scan retains its own worker home A.
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(complete, (1, 2)))
    for index, usage in enumerate(results, 1):
        if worker_home == "unavailable":
            assert usage["coverage"] == "partial"
            assert usage["inputTokens"] == index * 10
            assert usage["outputTokens"] == 2
            assert usage["threadCount"] == 1
            assert usage["missingThreadCount"] == 2
        elif worker_home == "external-missing-child":
            assert (
                usage.items()
                >= {
                    "coverage": "partial",
                    "source": "codex_rollout",
                    **_counts(index * 70, 0, 12),
                    "threadCount": 3,
                    "missingThreadCount": 1,
                    "warnings": [
                        "codex_state_unavailable",
                        "rollout_unavailable",
                        "scan_root_unavailable",
                    ],
                    "modelUsage": [{"model": None, **_counts(index * 70, 0, 12)}],
                }.items()
            )
        else:
            expected_input = index * (86 if worker_home == "external-late-parent" else 77)
            expected_output = 15 if worker_home == "external-late-parent" else 13
            assert (
                usage.items()
                >= {
                    "coverage": "complete",
                    "source": "codex_rollout",
                    **_counts(expected_input, 0, expected_output),
                    "threadCount": 5 if worker_home == "external-late-parent" else 4,
                    "modelUsage": (
                        [
                            {"model": None, **_counts(index * 47, 0, 8)},
                            {"model": "model-alpha", **_counts(index * 20, 0, 3)},
                            {"model": "model-beta", **_counts(index * 10, 0, 2)},
                        ]
                        if copied_rollout
                        else [{"model": None, **_counts(expected_input, 0, expected_output)}]
                    ),
                }.items()
            )


def test_attempt_history_without_owner_binding_preserves_legacy_usage(
    tmp_path: Path, workbench_api, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _start_scan(tmp_path, mode="deep")
    counted = fixture.started_at + timedelta(microseconds=1)
    parent = _rollout(tmp_path, "scan-parent", [_token_event(counted, 12, 3)])
    worker = _rollout(
        tmp_path,
        "worker",
        [_token_event(counted, 20, 5)],
        parent_thread_id="scan-parent",
    )
    _state_graph(
        fixture.environment, {"scan-parent": parent, "worker": worker}, [("scan-parent", "worker")]
    )
    worker_id = str(uuid.uuid4())
    prompt, artifacts, _ = worker_paths(fixture.scan_dir, "discovery")
    upsert_deep_worker(
        fixture.state_dir,
        fixture.scan_id,
        worker_id,
        "discovery",
        "running",
        str(prompt),
        str(artifacts),
        "--sdk-thread-id",
        "worker",
        environment=fixture.environment,
    )
    for name, value in fixture.environment.items():
        monkeypatch.setenv(name, value)
    usage_reader = workbench_api["scan_usage"]
    with sqlite3.connect(fixture.state_dir / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        scan = connection.execute("SELECT * FROM scans WHERE id = ?", (fixture.scan_id,)).fetchone()
        # Simulate a run from the compatibility-reader release.
        connection.execute(
            "UPDATE deep_scan_runs SET usage_owner_json=NULL WHERE scan_id=?", (fixture.scan_id,)
        )
        connection.execute(
            "DELETE FROM deep_scan_attempt_sessions WHERE scan_id=?", (fixture.scan_id,)
        )
        connection.execute("DELETE FROM deep_scan_attempts WHERE scan_id=?", (fixture.scan_id,))
        before = usage_reader.collect_scan_usage(connection, scan, completed_at=counted.isoformat())
        assert before["coverage"] == "complete"
        assert before["totalTokens"] == 40
        connection.execute(
            "INSERT INTO deep_scan_attempts "
            "(scan_id, worker_id, attempt, status, started_at) VALUES (?, ?, 1, 'running', ?)",
            (fixture.scan_id, worker_id, fixture.started_at.isoformat()),
        )
        after = usage_reader.collect_scan_usage(connection, scan, completed_at=counted.isoformat())
    assert after["coverage"] == "complete"
    assert after["totalTokens"] == 40
    assert after["byRole"] == before["byRole"]


def test_rollout_usage_reconciles_stale_cumulative_events_and_models(
    tmp_path: Path, workbench_api
) -> None:
    usage_reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    events = [
        _event(start, "turn_context", {"turn_id": "own-turn", "model": "gpt-5.6-sol"}),
        _token_event(start, 100, 10),
        _token_event(start, 60, 6),
        _event(start, "turn_context", {"turn_id": "own-turn", "model": "gpt-6-astra"}),
        _token_event(start, 200, 20),
    ]
    rollout = _rollout(tmp_path, "worker", events)
    measurement = usage_reader._read_rollout_usage(
        usage_reader.RolloutSession("worker", None, rollout),
        started_at=start,
        completed_at=None,
    )
    counts, warnings = measurement.tokens, measurement.warnings
    assert counts == _counts(200, 0, 20)
    assert warnings == {"token_counter_regressed"}
    models = {}
    measurement = usage_reader._read_rollout_usage(
        usage_reader.RolloutSession("worker", None, rollout),
        started_at=start,
        completed_at=None,
        model_usage=models,
    )
    counts, warnings = measurement.tokens, measurement.warnings
    assert counts == _counts(200, 0, 20)
    assert warnings == {"token_counter_regressed"}
    assert models == {"gpt-5.6-sol": _counts(100, 0, 10), "gpt-6-astra": _counts(100, 0, 10)}


@pytest.mark.parametrize("prior_receipt", [False, True])
def test_shared_parent_usage_requires_original_turn_and_scan_interval(
    tmp_path: Path, workbench_api, prior_receipt: bool
) -> None:
    usage_reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    end = start + timedelta(seconds=5)
    events = [
        _event(
            start - timedelta(seconds=1),
            "turn_context",
            {"turn_id": "prior", "model": "gpt-5.6-sol"},
        ),
        _token_event(start - timedelta(seconds=1), 100, 10),
        _event(start, "turn_context", {"turn_id": "scan-turn", "model": "gpt-6-astra"}),
        _token_event(start, 110, 12),
        _event(start, "turn_context", {"turn_id": "unrelated", "model": "gpt-5.6-sol"}),
        _token_event(start, 910, 92),
        _event(
            end + timedelta(seconds=1),
            "turn_context",
            {"turn_id": "scan-turn", "model": "gpt-6-astra"},
        ),
        _token_event(end + timedelta(seconds=1), 1000, 100),
    ]
    if prior_receipt:
        events.insert(
            0,
            _response_event(
                start - timedelta(seconds=1),
                "parent",
                "prior-response",
                100,
                10,
                turn_id="prior",
            ),
        )
    models = {}
    measurement = usage_reader._read_rollout_usage(
        usage_reader.RolloutSession("parent", None, _rollout(tmp_path, "parent", events)),
        started_at=start,
        completed_at=end,
        owner_turn_id="scan-turn",
        model_usage=models,
    )
    counts, warnings = measurement.tokens, measurement.warnings
    assert counts == _counts(10, 0, 2)
    assert warnings == set()
    assert models == {"gpt-6-astra": _counts(10, 0, 2)}


@pytest.mark.parametrize(
    "counter_info,receipt_state,expected_warning",
    [
        (None, "complete", None),
        ({}, "complete", "token_record_invalid"),
        ({"total_token_usage": {"input_tokens": -1}}, "complete", "token_record_invalid"),
        (None, "missing-response", "token_receipts_incomplete"),
        (None, "incomplete-line", "rollout_record_incomplete"),
        (None, "invalid-timestamp", "token_record_invalid"),
    ],
    ids=[
        "null-counter",
        "empty-info",
        "malformed-usage",
        "missing-response",
        "incomplete-line",
        "invalid-timestamp",
    ],
)
def test_completion_handles_no_usage_counter_without_hiding_incomplete_receipts(
    tmp_path: Path, counter_info: Any, receipt_state: str, expected_warning: str | None
) -> None:
    fixture = _start_scan(tmp_path)
    counted = fixture.started_at + timedelta(microseconds=1)
    tokens = dict(
        input_tokens=100,
        cached_input_tokens=20,
        cache_write_input_tokens=0,
        output_tokens=10,
        total_tokens=110,
    )
    response = _event(
        counted,
        "token_usage_record",
        dict(
            response_id="response-one",
            thread_id="scan-parent",
            model="gpt-5.6-sol",
            usage=tokens,
            thread_token_usage=(
                {**tokens, "input_tokens": 150, "total_tokens": 160}
                if receipt_state == "missing-response"
                else tokens
            ),
        ),
    )
    counter = _event(
        counted,
        "event_msg",
        {"type": "token_count", "info": counter_info, "rate_limits": None},
    )
    events = [counter, response, counter]
    if receipt_state == "invalid-timestamp":
        events.append(
            {
                **response,
                "timestamp": None,
                "payload": {**response["payload"], "response_id": "response-two"},
            }
        )
    parent = _rollout(tmp_path, "scan-parent", events)
    if receipt_state == "incomplete-line":
        with parent.open("a") as stream:
            stream.write('{"type":"token_usage_record"')
    _state_graph(fixture.environment, {"scan-parent": parent}, [])
    usage = fixture.complete()["scan"]["usage"]
    assert usage["totalTokens"] == 110
    assert usage["modelUsage"] == [{"model": "gpt-5.6-sol", **_counts(100, 20, 10)}]
    assert usage["coverage"] == ("partial" if expected_warning else "complete")
    assert usage.get("warnings", []) == ([expected_warning] if expected_warning else [])


@pytest.mark.parametrize("counters", [False, True])
def test_response_receipts_count_compaction_once_across_resets(
    tmp_path: Path, workbench_api, counters: bool
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")

    def usage(input_tokens, cached, output):
        return dict(
            input_tokens=input_tokens,
            cached_input_tokens=cached,
            cache_write_input_tokens=0,
            output_tokens=output,
            reasoning_output_tokens=0,
            total_tokens=input_tokens + output,
        )

    def receipt(response, count, cumulative, model="gpt-5.6-sol", turn="scan-turn", second=1):
        return _event(
            start + timedelta(seconds=second),
            "token_usage_record",
            dict(
                response_id=response,
                thread_id="parent",
                turn_id=turn,
                model=model,
                usage=count,
                thread_token_usage=cumulative,
            ),
        )

    first = receipt("first", usage(100, 80, 10), usage(100, 80, 10))
    compact = receipt("compaction", usage(50, 40, 5), usage(150, 120, 15), model="gpt-6-astra")
    second = receipt("second", usage(120, 90, 12), usage(120, 90, 12))
    events = [
        first,
        *([_token_event(start + timedelta(seconds=1), 100, 10)] if counters else []),
        compact,
        _event(start + timedelta(seconds=1), "compacted", {"message": "Synthetic summary"}),
        compact,
        second,
        *([_token_event(start + timedelta(seconds=1), 220, 22)] if counters else []),
        first,
        _event(
            start + timedelta(seconds=1),
            "event_msg",
            {"type": "task_complete", "turn_id": "scan-turn"},
        ),
        receipt("other", usage(900, 0, 0), usage(900, 0, 0), turn="other-turn"),
        receipt("post", usage(800, 0, 0), usage(1700, 0, 0), second=11),
    ]
    models = {}
    measurement = reader._read_rollout_usage(
        reader.RolloutSession("parent", None, _rollout(tmp_path, "parent", events)),
        started_at=start,
        completed_at=start + timedelta(seconds=10),
        owner_turn_id="scan-turn",
        model_usage=models,
    )
    total, warnings = measurement.tokens, measurement.warnings
    assert total == _counts(270, 210, 27)
    assert warnings == set()
    assert models == {"gpt-5.6-sol": _counts(220, 170, 22), "gpt-6-astra": _counts(50, 40, 5)}


def test_delayed_response_receipt_resolves_missing_cumulative_usage(
    tmp_path: Path, workbench_api
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")

    def receipt(response, tokens, cumulative):
        def usage(value):
            return dict(
                input_tokens=value, cache_write_input_tokens=0, output_tokens=0, total_tokens=value
            )

        return _event(
            start,
            "token_usage_record",
            dict(
                response_id=response,
                thread_id="parent",
                model="gpt-5.6-sol",
                usage=usage(tokens),
                thread_token_usage=usage(cumulative),
            ),
        )

    rollout = _rollout(tmp_path, "parent", [receipt("first", 100, 100), receipt("third", 50, 180)])
    session = reader.RolloutSession("parent", None, rollout)
    measurement = reader._read_rollout_usage(session, started_at=start, completed_at=None)
    total, warnings = measurement.tokens, measurement.warnings
    assert total == _counts(150, 0, 0)
    assert warnings == {"token_receipts_incomplete"}
    with rollout.open("a") as source:
        source.write(json.dumps(receipt("second", 30, 130)) + "\n")
    measurement = reader._read_rollout_usage(session, started_at=start, completed_at=None)
    total, warnings = measurement.tokens, measurement.warnings
    assert total == _counts(180, 0, 0)
    assert warnings == set()


def test_delayed_receipt_leaves_conflicting_cache_counts_unclassified(tmp_path, scan_usage):
    at = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    receipt = _counted_receipt(at, "late", 100, 100)
    receipt["payload"]["turn_id"] = "first"
    events = [
        _event(at, "turn_context", {"turn_id": "first", "model": "native"}),
        _event(at, "turn_context", {"turn_id": "second", "model": "legacy"}),
        _token_event(at, 150, 0, cached_input_tokens=100),
        receipt,
    ]
    result = _measure_rollout(
        scan_usage, _rollout(tmp_path, "parent", events), at, at, thread_id="parent"
    )
    assert result.tokens == _counts(150, 0, 0)
    assert result.warnings == {"token_breakdown_unavailable"}


@pytest.mark.parametrize("prior", [0, 70, 100])
@pytest.mark.parametrize("restart", [None, "new-turn", "reconnect"])
def test_delayed_receipt_overlaps_only_later_counters_in_the_same_epoch(
    tmp_path, scan_usage, prior, restart
):
    at = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    events = [
        _event(at, "turn_context", {"turn_id": "a", "model": "native"}),
        *([_token_event(at, prior, 0, cached_input_tokens=30)] if prior else []),
        _event(at, "turn_context", {"turn_id": "b", "model": "legacy"}),
        _token_event(at, 150, 0, cached_input_tokens=45),
    ]
    if restart:
        events += [
            _event(at, "session_meta", {"id": "parent"})
            if restart == "reconnect"
            else _event(at, "turn_context", {"turn_id": "c", "model": "legacy"}),
            _token_event(at, 20, 0, cached_input_tokens=5),
        ]
    events.append(
        _receipt(
            at,
            "late",
            _tokens(100, cached_input_tokens=30, cache_write_input_tokens=0),
            turn_id="a",
            model="native",
        )
    )
    models = {}
    result = _measure_rollout(
        scan_usage,
        _rollout(tmp_path, "parent", events),
        at,
        at,
        thread_id="parent",
        model_usage=models,
    )
    assert result.tokens == (_counts(170, 50, 0) if restart else _counts(150, 45, 0))
    assert result.warnings == ({"token_counter_regressed"} if restart else set())
    assert models == {
        "native": _counts(100, 30, 0),
        "legacy": _counts(70, 20, 0) if restart else _counts(50, 15, 0),
    }


@pytest.mark.parametrize("counter", [50, 150])
@pytest.mark.parametrize("index", [1, 3, 4])
@pytest.mark.parametrize("partial", [False, True])
def test_counter_after_reconnect(tmp_path, workbench_api, counter, index, partial):
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    events = [
        _event(start, "turn_context", {"turn_id": "first"}),
        _event(start, "session_meta", {"id": "parent"}),
        _event(start, "turn_context", {"turn_id": "second", "model": "legacy"}),
        _token_event(start, counter, 0),
    ]
    receipts = [_counted_receipt(start, "a", 60 if partial else 100, 100)]
    if partial:
        # The earlier response can arrive last without lowering the thread total.
        receipts.append(_counted_receipt(start, "b", 40, 40))
    for receipt in receipts:
        receipt["payload"]["turn_id"] = "first"
    events[index:index] = receipts
    if partial:
        events.insert(1, _token_event(start, 40, 0))
    if index == 4:
        events.append(_token_event(start, counter + 10, 0))
    models = {}
    measurement = reader._read_rollout_usage(
        reader.RolloutSession("parent", None, _rollout(tmp_path, "parent", events)),
        started_at=start,
        completed_at=None,
        model_usage=models,
    )
    second = 60 if index == 4 else 50
    assert measurement.tokens == _counts(100 + second, 0, 0)
    assert models == {"gpt-5.6-sol": _counts(100, 0, 0), "legacy": _counts(second, 0, 0)}
    assert measurement.warnings == ({"token_counter_regressed"} if counter == 50 else set())


def test_exact_receipts_replace_overlapping_legacy_counter(tmp_path: Path, workbench_api) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")

    def receipt(response, tokens, cumulative):
        def usage(value):
            return dict(
                input_tokens=value, cache_write_input_tokens=0, output_tokens=0, total_tokens=value
            )

        return _event(
            start,
            "token_usage_record",
            dict(
                response_id=response,
                thread_id="parent",
                model="gpt-5.6-sol",
                usage=usage(tokens),
                thread_token_usage=usage(cumulative),
            ),
        )

    rollout = _rollout(
        tmp_path,
        "parent",
        [
            _token_event(start, 100, 0),
            receipt("new", 10, 110),
            receipt("old", 100, 100),
            _token_event(start, 10, 0),
        ],
    )
    models = {}
    measurement = reader._read_rollout_usage(
        reader.RolloutSession("parent", None, rollout),
        started_at=start,
        completed_at=None,
        model_usage=models,
    )
    total, warnings = measurement.tokens, measurement.warnings
    assert total == _counts(110, 0, 0)
    assert warnings == set()
    assert models == {"gpt-5.6-sol": _counts(110, 0, 0)}


@pytest.mark.parametrize("receipt", [None, "other-turn", "after-completion"])
def test_rejected_receipt_preserves_priced_legacy_usage(tmp_path: Path, workbench_api, receipt):
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-09-01T00:00:00+00:00")
    at = start + timedelta(seconds=1)
    events = [
        _event(at, "turn_context", {"turn_id": "owned-turn", "model": "gpt-5.6-sol"}),
        _token_event(at, 1000, 0),
    ]
    if receipt is not None:
        events.append(
            _receipt(
                at if receipt == "other-turn" else start + timedelta(seconds=11),
                "foreign-response",
                _tokens(9000),
                thread_id="owner",
                turn_id="other-turn" if receipt == "other-turn" else "owned-turn",
                model="synthetic-unpriced-model",
            )
        )
    models = {}
    measurement = reader._read_rollout_usage(
        reader.RolloutSession("owner", None, _rollout(tmp_path, "owner", events)),
        started_at=start,
        completed_at=start + timedelta(seconds=10),
        owner_turn_id="owned-turn",
        model_usage=models,
    )
    assert measurement.tokens == _counts(1000, 0, 0)
    assert measurement.warnings == set()
    assert models == {"gpt-5.6-sol": _counts(1000, 0, 0)}


@pytest.mark.parametrize(
    "case",
    [
        "history",
        "history-gap",
        "pre-window-reset",
        "counter-categories",
        "disjoint-reset-gap",
        "disjoint-reset-complete",
    ],
)
def test_completion_usage_matches_its_admitted_window_and_model_partition(tmp_path, case):
    fixture = _start_scan(tmp_path)
    start = fixture.started_at

    def receipt(
        second, response, input_tokens, output_tokens, cumulative_input, cumulative_output=0
    ):
        return _receipt(
            start + timedelta(seconds=second),
            response,
            _tokens(input_tokens, output_tokens),
            thread_id="scan-parent",
            thread_token_usage=_tokens(cumulative_input, cumulative_output),
        )

    if case in {"history", "history-gap"}:
        events = [
            receipt(-2, "history", 900, 0, 900),
            receipt(0, "owned", 20, 0, 920 if case == "history" else 940),
        ]
        expected = _counts(20, 0, 0)
        partial = case == "history-gap"
    elif case.startswith("disjoint-reset"):
        events = [
            _token_event(start - timedelta(seconds=1), 900, 0),
            receipt(0, "one", 100, 0, 1000),
            *([receipt(0.001, "two", 20, 0, 20)] if case.endswith("complete") else []),
            receipt(0.002, "three", 20, 0, 40),
        ]
        expected = _counts(140 if case.endswith("complete") else 120, 0, 0)
        partial = case.endswith("gap")
    elif case == "pre-window-reset":
        events = [
            _token_event(start - timedelta(seconds=3), 1000, 0),
            _token_event(start - timedelta(seconds=2), 100, 0),
            _token_event(start, 120, 0),
        ]
        expected = _counts(20, 0, 0)
        partial = False
    else:
        events = [receipt(0, "owned", 100, 50, 100, 50), _token_event(start, 200, 10)]
        expected = _counts(200, 0, 50)
        partial = True
    events.insert(
        0,
        _event(
            start - timedelta(seconds=5),
            "turn_context",
            {"turn_id": "scan-turn", "model": "gpt-5.6-sol"},
        ),
    )
    _state_graph(
        fixture.environment, {"scan-parent": _rollout(tmp_path, "scan-parent", events)}, []
    )
    # Exercise complete-scan's public usage validation, not just the private reader.
    usage = fixture.complete()["scan"]["usage"]
    assert all(usage[key] == value for key, value in expected.items()), usage
    assert usage["coverage"] == ("partial" if partial else "complete")
    assert usage.get("warnings", []) == (["token_receipts_incomplete"] if partial else [])
    for key in expected:
        assert sum(part[key] for part in usage["modelUsage"]) == usage[key]


@pytest.mark.parametrize("foreign_first", [False, True])
def test_foreign_response_cumulative_does_not_hide_an_earlier_owned_gap(
    tmp_path, workbench_api, foreign_first
):
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")

    def receipt(second, response, count, cumulative, turn="scan-turn"):
        return _receipt(
            start + timedelta(seconds=second),
            response,
            _tokens(count, cache_write_input_tokens=0),
            turn_id=turn,
            thread_token_usage=_tokens(cumulative),
        )

    history = receipt(-2, "history", 900, 900)
    foreign = receipt(
        1 if foreign_first else 2,
        "foreign",
        20 if foreign_first else 900,
        920 if foreign_first else 1840,
        "other-turn",
    )
    owned = receipt(2 if foreign_first else 1, "owned", 20, 940)
    events = [history, *([foreign, owned] if foreign_first else [owned, foreign])]
    models = {}
    measurement = reader._read_rollout_usage(
        reader.RolloutSession("parent", None, _rollout(tmp_path, "parent", events)),
        started_at=start,
        completed_at=None,
        owner_turn_id="scan-turn",
        model_usage=models,
    )
    assert measurement.tokens == _counts(20, 0, 0)
    assert measurement.warnings == {
        "turn_in_progress",
        *([] if foreign_first else ["token_receipts_incomplete"]),
    }
    assert models == {"gpt-5.6-sol": _counts(20, 0, 0)}


@pytest.mark.parametrize(
    "scenario", ["prefix-first", "prefix-last", "continuation-only", "legacy-only"]
)
def test_rollout_copies_retain_the_continuations_native_receipt_model(
    tmp_path: Path, workbench_api, scenario: str
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-09-01T00:00:00+00:00")
    prefix = [
        {
            "type": "session_meta",
            "payload": {"id": "worker", "timestamp": "2026-09-01T00:00:00Z", "source": "exec"},
        },
        _event(start, "turn_context", {"model": "gpt-5.6-sol", "turn_id": "turn"}),
        _token_event(start + timedelta(seconds=1), 200, 0),
    ]
    continuation = [
        *prefix,
        _receipt(
            start + timedelta(seconds=2),
            "response",
            _tokens(150, cache_write_input_tokens=0),
            thread_id="worker",
            turn_id="turn",
            model="gpt-6-astra",
        ),
    ]
    events = {
        "prefix-first": [prefix, continuation],
        "prefix-last": [continuation, prefix],
        "continuation-only": [continuation],
        "legacy-only": [prefix],
    }[scenario]
    copies = [
        reader.RolloutSession(
            "worker", None, _rollout(tmp_path, f"copy-{index}", value, recorded_thread_id="worker")
        )
        for index, value in enumerate(events)
    ]
    models = {}
    measurement = reader._read_rollout_copies_usage(
        copies, started_at=start, completed_at=None, owner_turn_id=None, model_usage=models
    )
    total, warnings = measurement.tokens, measurement.warnings
    assert total == _counts(200, 0, 0)
    if scenario == "legacy-only":
        assert warnings == set()
        assert models == {"gpt-5.6-sol": _counts(200, 0, 0)}
    else:
        assert warnings == {"token_receipts_incomplete"}
        assert models == {"gpt-6-astra": _counts(150, 0, 0), None: _counts(50, 0, 0)}


@pytest.mark.parametrize("complete_first", [False, True])
@pytest.mark.parametrize("tail", ["complete", "partial", "invalid"])
def test_rollout_copies_prefer_parsed_cache_and_model_corrections(
    tmp_path: Path, workbench_api, complete_first: bool, tail: str
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    prefix = _rollout(
        tmp_path,
        "worker",
        [
            _event(start, "turn_context", {"turn_id": "scan-turn", "model": "model-before"}),
            _token_event(start, 1_000_000, 0),
        ],
    )
    complete = tmp_path / "complete.jsonl"
    tokens = dict(
        input_tokens=1_000_000,
        cached_input_tokens=900_000,
        cache_write_input_tokens=0,
        output_tokens=0,
        total_tokens=1_000_000,
    )
    receipt = _event(
        start,
        "token_usage_record",
        dict(
            response_id="response-one",
            thread_id="worker",
            turn_id="scan-turn",
            model="model-receipt",
            usage=tokens,
            thread_token_usage=tokens,
        ),
    )
    complete.write_bytes(prefix.read_bytes() + json.dumps(receipt).encode() + b"\n")
    if tail == "partial":
        with complete.open("ab") as stream:
            stream.write(b'{"type":"event_msg"')
    elif tail == "invalid":
        with complete.open("ab") as stream:
            stream.write(b"invalid-record\n")
    paths = [prefix, complete] if not complete_first else [complete, prefix]
    models = {}
    measurement = reader._read_rollout_copies_usage(
        [reader.RolloutSession("worker", None, path) for path in paths],
        started_at=start,
        completed_at=None,
        owner_turn_id="scan-turn",
        model_usage=models,
    )
    counts, warnings = measurement.tokens, measurement.warnings
    expected = _counts(1_000_000, 900_000, 0)
    assert counts == expected
    assert models == {"model-receipt": expected}
    assert warnings == (
        set()
        if tail == "complete"
        else {"rollout_record_incomplete" if tail == "partial" else "rollout_record_invalid"}
    )


@pytest.mark.parametrize("missing_receipt", [False, True])
def test_completion_retains_child_receipt_gap_across_compaction(
    tmp_path: Path, missing_receipt: bool
) -> None:
    fixture = _start_scan(tmp_path)
    counted = fixture.started_at + timedelta(microseconds=1)

    def receipt(thread_id: str, response: str, tokens: int, cumulative: int):
        return _event(
            counted,
            "token_usage_record",
            {
                "response_id": response,
                "thread_id": thread_id,
                "turn_id": f"turn-{thread_id}",
                "model": "gpt-5.6-sol",
                "usage": {
                    "input_tokens": tokens,
                    "cache_write_input_tokens": 0,
                    "output_tokens": 0,
                    "total_tokens": tokens,
                },
                "thread_token_usage": {
                    "input_tokens": cumulative,
                    "output_tokens": 0,
                    "total_tokens": cumulative,
                },
            },
        )

    parent = _rollout(
        tmp_path,
        "scan-parent",
        [
            receipt("scan-parent", "parent", 10, 10),
            _event(counted, "event_msg", {"type": "task_complete", "turn_id": "turn-scan-parent"}),
        ],
    )
    first = receipt("scan-worker", "first", 50 if missing_receipt else 100, 100)
    second = receipt("scan-worker", "second", 100, 100)
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            first,
            _event(counted, "compacted", {"message": "Synthetic summary"}),
            first,
            second,
            second,
        ],
        parent_thread_id="scan-parent",
    )
    _state_graph(
        fixture.environment,
        {"scan-parent": parent, "scan-worker": worker},
        [("scan-parent", "scan-worker")],
    )
    usage = fixture.complete()["scan"]["usage"]
    expected = _counts(160 if missing_receipt else 210, 0, 0)
    assert usage["totalTokens"] == expected["totalTokens"]
    assert usage["modelUsage"] == [{"model": "gpt-5.6-sol", **expected}]
    assert usage["coverage"] == ("partial" if missing_receipt else "complete")
    assert usage.get("warnings", []) == (["token_receipts_incomplete"] if missing_receipt else [])


@pytest.mark.parametrize("prior_turn", [False, True])
@pytest.mark.parametrize("outside_after", [False, True])
def test_compaction_before_owned_receipts_does_not_taint_scan_coverage(
    tmp_path: Path, workbench_api, prior_turn: bool, outside_after: bool
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")

    def receipt(response: str, tokens: int, timestamp: datetime, turn: str):
        return _event(
            timestamp,
            "token_usage_record",
            {
                "response_id": response,
                "thread_id": "parent",
                "turn_id": turn,
                "model": "gpt-5.6-sol",
                "usage": {
                    "input_tokens": tokens,
                    "cache_write_input_tokens": 0,
                    "output_tokens": 0,
                    "total_tokens": tokens,
                },
                "thread_token_usage": {
                    "input_tokens": 100,
                    "output_tokens": 0,
                    "total_tokens": 100,
                },
            },
        )

    previous = start if prior_turn else start - timedelta(seconds=1)
    if outside_after:
        previous = start + timedelta(seconds=1 if prior_turn else 10)
    outside = receipt("prior", 50, previous, "other-turn" if prior_turn else "scan-turn")
    current = receipt("current", 100, start, "scan-turn")
    compacted = _event(previous, "compacted", {"message": "Synthetic previous summary"})
    rollout = _rollout(
        tmp_path,
        "parent",
        [
            *([current, compacted, outside] if outside_after else [outside, compacted, current]),
            _event(start, "event_msg", {"type": "task_complete", "turn_id": "scan-turn"}),
        ],
    )
    measurement = reader._read_rollout_usage(
        reader.RolloutSession("parent", None, rollout),
        started_at=start,
        completed_at=start + timedelta(seconds=5),
        owner_turn_id="scan-turn",
    )
    counts, warnings = measurement.tokens, measurement.warnings
    assert counts == _counts(100, 0, 0)
    assert warnings == set()


@pytest.mark.parametrize(
    "receipt,counter,expected",
    [
        ((150, 15), (100, 200), (150, 200)),
        ((150, 15), (100, 20), (150, 20)),
        ((100, 50), (110, 10), (110, 50)),
        ((100, 50), (200, 10), (200, 50)),
        ((100, 10), (100, 10), (100, 10)),
    ],
    ids=[
        "counter-output",
        "smaller-counter-output",
        "smaller-counter-input",
        "counter-input",
        "equal-control",
    ],
)
def test_completion_retains_receipt_and_counter_categories(tmp_path, receipt, counter, expected):
    fixture = _start_scan(tmp_path)
    counted = fixture.started_at + timedelta(microseconds=1)
    response = _event(
        counted,
        "token_usage_record",
        {
            "response_id": "category-response",
            "thread_id": "scan-parent",
            "model": "gpt-5.6-sol",
            "usage": {
                "input_tokens": receipt[0],
                "output_tokens": receipt[1],
                "total_tokens": sum(receipt),
            },
            "thread_token_usage": {
                "input_tokens": counter[0],
                "output_tokens": counter[1],
                "total_tokens": sum(counter),
            },
        },
    )
    parent = _rollout(tmp_path, "scan-parent", [response, _token_event(counted, *counter)])
    _state_graph(fixture.environment, {"scan-parent": parent}, [])
    usage = fixture.complete()["scan"]["usage"]
    assert (usage["inputTokens"], usage["outputTokens"], usage["totalTokens"]) == (
        *expected,
        sum(expected),
    )
    for category in ("inputTokens", "outputTokens", "totalTokens"):
        assert sum(row[category] for row in usage["modelUsage"]) == usage[category]
    assert usage["coverage"] == ("complete" if receipt == counter else "partial")


@pytest.mark.parametrize("counter_input,expected_cached", [(100, 20), (250, 90)])
def test_completion_keeps_cached_subsets_valid_when_categories_diverge(
    tmp_path, counter_input, expected_cached
):
    fixture = _start_scan(tmp_path)
    counted = fixture.started_at + timedelta(microseconds=1)
    response = _event(
        counted,
        "token_usage_record",
        {
            "response_id": "cache-response",
            "thread_id": "scan-parent",
            "model": "gpt-5.6-sol",
            "usage": {
                "input_tokens": 150,
                "cached_input_tokens": 20,
                "output_tokens": 15,
                "total_tokens": 165,
            },
        },
    )
    parent = _rollout(
        tmp_path,
        "scan-parent",
        [response, _token_event(counted, counter_input, 200, cached_input_tokens=90)],
    )
    _state_graph(fixture.environment, {"scan-parent": parent}, [])
    usage = fixture.complete()["scan"]["usage"]
    assert (usage["inputTokens"], usage["cachedInputTokens"], usage["outputTokens"]) == (
        max(150, counter_input),
        expected_cached,
        200,
    )
    for row in usage["modelUsage"]:
        assert row["cachedInputTokens"] + row["cacheWriteInputTokens"] <= row["inputTokens"]
    for key in ("inputTokens", "cachedInputTokens", "outputTokens", "totalTokens"):
        assert sum(row[key] for row in usage["modelUsage"]) == usage[key]


@pytest.mark.parametrize("receipt_owner", ["other-turn", "outside-window"])
def test_owned_legacy_model_survives_unrelated_first_receipt(
    tmp_path: Path, workbench_api, receipt_owner: str
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    end = start + timedelta(seconds=5)
    events = [
        _event(start, "turn_context", {"turn_id": "scan-turn", "model": "gpt-5.6-sol"}),
        _token_event(start, 1000, 10),
        _event(
            end + timedelta(seconds=1) if receipt_owner == "outside-window" else start,
            "token_usage_record",
            {
                "thread_id": "parent",
                "turn_id": "other-turn" if receipt_owner == "other-turn" else "scan-turn",
                "response_id": "unrelated-response",
                "model": "gpt-6-astra",
                "usage": {
                    "input_tokens": 50,
                    "cached_input_tokens": 0,
                    "cache_write_input_tokens": 0,
                    "output_tokens": 0,
                    "reasoning_output_tokens": 0,
                    "total_tokens": 50,
                },
            },
        ),
    ]
    models = {}
    measurement = reader._read_rollout_usage(
        reader.RolloutSession("parent", None, _rollout(tmp_path, "parent", events)),
        started_at=start,
        completed_at=end,
        owner_turn_id="scan-turn",
        model_usage=models,
    )
    counts, warnings = measurement.tokens, measurement.warnings
    assert counts == _counts(1000, 0, 10)
    assert warnings == set()
    assert models == {"gpt-5.6-sol": _counts(1000, 0, 10)}


@pytest.mark.parametrize("thread_id", ["legacy-worker", "12345678-1234-4234-8234-123456789abc"])
def test_legacy_worker_usage_excludes_replayed_parent_turns(
    tmp_path: Path, workbench_api, thread_id: str
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    created = start + timedelta(seconds=10, microseconds=500_000)
    rollout = _rollout(
        tmp_path,
        thread_id,
        [_token_event(created + timedelta(seconds=1), 130, 13)],
        parent_thread_id="parent",
        task_started_at=created,
        copied_events=[
            _event(
                created,
                "event_msg",
                {
                    "type": "task_started",
                    "turn_id": "parent-turn",
                    "started_at": int(start.timestamp()),
                },
            ),
            _token_event(created, 100, 10),
        ],
    )
    measurement = reader._read_rollout_usage(
        reader.RolloutSession(thread_id, "parent", rollout), started_at=start, completed_at=None
    )
    total, warnings = measurement.tokens, measurement.warnings
    assert total == _counts(30, 0, 3)
    assert warnings == set()


@pytest.mark.parametrize(
    "missing", ["session timestamp", "task started_at", "boolean task started_at"]
)
def test_legacy_worker_usage_requires_turn_ownership_timestamps(
    tmp_path: Path, workbench_api, missing: str
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    start = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    rollout = _rollout(
        tmp_path, "legacy-worker", [_token_event(start, 100, 10)], parent_thread_id="parent"
    )
    records = [json.loads(line) for line in rollout.read_text().splitlines()]
    if missing == "session timestamp":
        records[0]["payload"].pop("timestamp")
    elif missing == "task started_at":
        records[1]["payload"].pop("started_at")
    else:
        records[1]["payload"]["started_at"] = True
    rollout.write_text("".join(json.dumps(record) + "\n" for record in records))
    measurement = reader._read_rollout_usage(
        reader.RolloutSession("legacy-worker", "parent", rollout),
        started_at=start,
        completed_at=None,
    )
    total, warnings = measurement.tokens, measurement.warnings
    assert total == _counts(0, 0, 0)
    assert warnings == {"thread_ownership_unavailable"}


@pytest.mark.parametrize("parent_measured", [False, True])
@pytest.mark.parametrize("worker_measured", [False, True])
def test_completion_uses_latest_account_snapshot_across_owned_sessions(
    tmp_path: Path, parent_measured: bool, worker_measured: bool
) -> None:
    fixture = _start_scan(tmp_path)
    first = fixture.started_at + timedelta(microseconds=1)
    latest = first + timedelta(microseconds=1)

    parent = _rollout(
        tmp_path,
        "scan-parent",
        [
            *([_token_event(first, 10, 3)] if parent_measured else []),
            _allowance_event(first, 6),
            _allowance_event(first, 2, "another-limit"),
            _allowance_event(first + timedelta(days=1), 99),
        ],
    )
    worker = _rollout(
        tmp_path,
        "worker",
        [
            *([_token_event(first, 20, 5)] if worker_measured else []),
            _allowance_event(latest, 69),
            _allowance_event(first, 6),
        ],
        parent_thread_id="scan-parent",
    )
    unrelated = _rollout(tmp_path, "unrelated", [_allowance_event(latest, 100)])
    _state_graph(
        fixture.environment,
        {
            "scan-parent": parent,
            "worker": worker,
            "unrelated": unrelated,
        },
        [("scan-parent", "worker")],
    )

    completed = fixture.complete()
    usage = completed["scan"]["usage"]
    measured = int(parent_measured) + int(worker_measured)
    assert usage["coverage"] == (
        "complete" if measured == 2 else "partial" if measured else "unavailable"
    )
    assert usage["threadCount"] == measured
    if measured:
        assert usage["totalTokens"] == 13 * parent_measured + 25 * worker_measured
        assert usage["byRole"]["parent"]["threadCount"] == int(parent_measured)
        assert usage["byRole"]["workers"]["threadCount"] == int(worker_measured)
        assert datetime.fromisoformat(usage["tokensUpdatedAt"]) == first
        if measured == 1:
            assert usage["missingThreadCount"] == 1
    else:
        assert not set(_counts(0, 0, 0)).intersection(usage)
        assert "byRole" not in usage
        assert "tokensUpdatedAt" not in usage
    if measured < 2:
        assert usage["warnings"] == ["token_record_missing", "token_usage_unavailable"]
    limits = {item["limitId"]: item for item in usage["accountRateLimits"]}
    assert limits["codex"] == {
        "limitId": "codex",
        "observedAt": latest.isoformat(),
        "primary": {"usedPercent": 69, "windowMinutes": 10080, "resetsAt": 1800000000},
        "secondary": None,
    }
    assert limits["another-limit"]["primary"]["usedPercent"] == 2
    assert fixture.command("get-scan")["scan"]["usage"] == usage


@pytest.mark.parametrize("terminal_status", ["complete", "failed"])
def test_large_usage_persists_with_terminal_scan_state(
    tmp_path: Path, terminal_status: str
) -> None:
    fixture = _start_scan(tmp_path)
    usage = {
        "coverage": "complete",
        "source": "codex_rollout",
        "threadCount": 1,
        **_counts(120, 30, 15),
        "accountRateLimits": [
            {
                "limitId": f"fixture-limit-{index}",
                "observedAt": fixture.started_at.isoformat(),
                "primary": {"usedPercent": 6, "windowMinutes": 10080, "resetsAt": 1800000000},
                "secondary": None,
            }
            for index in range(60)
        ],
    }
    cost_json = json.dumps({"usage": usage}, separators=(",", ":"))
    assert len(cost_json.encode("utf-8")) > 8192

    if terminal_status == "complete":
        terminal = fixture.complete("--cost-json", cost_json)["scan"]
    else:
        terminal = fail_scan(
            fixture.state_dir,
            fixture.scan_id,
            "Fixture failure.",
            "--cost-json",
            cost_json,
            environment=fixture.environment,
        )["scan"]

    assert terminal["progress"]["status"] == terminal_status
    assert terminal["usage"] == usage
    stored = fixture.command("get-scan")["scan"]
    assert stored["progress"]["status"] == terminal_status
    assert stored["usage"] == usage


def test_host_final_usage_saves_allowances_before_token_receipts(tmp_path: Path) -> None:
    fixture = _start_scan(tmp_path)
    arguments = ("--thread-id", "scan-parent", "--turn-id", "turn-scan-parent")
    initial = fixture.complete(*arguments)["scan"]["usage"]
    parent = fixture.write_parent_rollout([_allowance_event(fixture.started_at, 6)])

    pending = fixture.command("finalize-scan-usage", *arguments)["scan"]["usage"]
    assert pending["coverage"] == "unavailable"
    assert pending["completion"] == initial["completion"]
    assert not set(_counts(0, 0, 0)).intersection(pending)
    assert pending["accountRateLimits"][0]["primary"]["usedPercent"] == 6
    assert fixture.command("get-scan")["scan"]["usage"] == pending

    with parent.open("a", encoding="utf-8") as output:
        receipt = _response_event(fixture.started_at, "scan-parent", "final-response", 10, 2)
        output.write(f"{json.dumps(receipt)}\n")
    finalized = fixture.command("finalize-scan-usage", *arguments)["scan"]["usage"]
    assert finalized["totalTokens"] == 12
    assert finalized["completion"]["finalized"] is True
    assert finalized["accountRateLimits"] == pending["accountRateLimits"]


@pytest.mark.parametrize("limits", [{"limitId": "codex"}, [{"limitId": "codex"}]])
def test_completion_validates_account_snapshots_without_token_usage(
    tmp_path: Path, limits: object
) -> None:
    fixture = _start_scan(tmp_path)
    usage = {
        "coverage": "unavailable",
        "source": "codex_rollout",
        "threadCount": 0,
        "accountRateLimits": limits,
    }
    rejected = run_workbench(
        fixture.state_dir,
        "complete-scan",
        "--scan-id",
        fixture.scan_id,
        "--cost-json",
        json.dumps({"usage": usage}),
        check=False,
    )
    assert rejected["returncode"] != 0
    assert "invalid measured token usage" in rejected["stderr"]


@pytest.mark.parametrize("terminal", [None, "task_complete", "turn_aborted"])
def test_completion_marks_worker_without_token_receipt_partial(
    tmp_path: Path, terminal: str | None
) -> None:
    fixture = _start_scan(tmp_path)
    counted = fixture.started_at + timedelta(microseconds=1)
    parent = _rollout(tmp_path, "scan-parent", [_token_event(counted, 12, 3)])
    worker = _rollout(
        tmp_path,
        "worker",
        [_event(counted, "event_msg", {"type": terminal})] if terminal else [],
        parent_thread_id="scan-parent",
        task_started_at=counted,
        include_task_complete=False,
    )
    _state_graph(
        fixture.environment, {"scan-parent": parent, "worker": worker}, [("scan-parent", "worker")]
    )

    usage = fixture.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    expected_warnings = {"token_record_missing", "token_usage_unavailable"}
    if terminal is None:
        expected_warnings.add("turn_in_progress")
    elif terminal == "turn_aborted":
        expected_warnings.add("turn_interrupted")
    assert set(usage["warnings"]) == expected_warnings
    assert usage["totalTokens"] == 15
    assert usage["threadCount"] == 1
    assert usage["missingThreadCount"] == 1
    assert usage["byRole"]["workers"] == {**_counts(0, 0, 0), "threadCount": 0}
    assert usage["accountRateLimits"] == []


@pytest.mark.parametrize("gap", ["aborted", "in_progress", "completed_without_receipt"])
def test_completion_preserves_receipts_when_later_worker_usage_is_missing(
    tmp_path: Path, gap: str
) -> None:
    fixture = _start_scan(tmp_path)
    counted = fixture.started_at + timedelta(microseconds=1)
    parent = _rollout(tmp_path, "scan-parent", [_token_event(counted, 12, 3)])
    events = [_response_event(counted, "worker", "measured-response", 20, 5)]
    if gap == "aborted":
        events.append(_event(counted, "event_msg", {"type": "turn_aborted"}))
        expected_warning = "turn_interrupted"
    elif gap == "completed_without_receipt":
        events.extend(
            [
                _event(counted, "event_msg", {"type": "task_complete"}),
                _event(counted, "event_msg", {"type": "task_started", "turn_id": "later-turn"}),
                _event(counted, "event_msg", {"type": "task_complete", "turn_id": "later-turn"}),
            ]
        )
        expected_warning = "token_record_missing"
    else:
        expected_warning = "turn_in_progress"
    worker = _rollout(
        tmp_path,
        "worker",
        events,
        parent_thread_id="scan-parent",
        include_task_complete=False,
    )
    _state_graph(
        fixture.environment, {"scan-parent": parent, "worker": worker}, [("scan-parent", "worker")]
    )

    usage = fixture.complete()["scan"]["usage"]
    assert usage["coverage"] == "partial"
    assert usage["warnings"] == [expected_warning]
    assert usage["totalTokens"] == 40
    assert usage["byRole"]["workers"]["totalTokens"] == 25


def test_completion_marks_closed_turn_without_receipt_partial(tmp_path: Path) -> None:
    fixture = _start_scan(tmp_path)
    counted = fixture.started_at + timedelta(microseconds=1)
    fixture.write_parent_rollout(
        [
            _event(counted, "event_msg", {"type": "task_started", "turn_id": "empty"}),
            _event(counted, "event_msg", {"type": "task_complete", "turn_id": "empty"}),
            _event(counted, "event_msg", {"type": "task_started", "turn_id": "measured"}),
            _response_event(counted, "scan-parent", "response", 10, 2, turn_id="measured"),
            _event(counted, "event_msg", {"type": "task_complete", "turn_id": "measured"}),
        ]
    )
    assert (
        fixture.complete()["scan"]["usage"].items()
        >= {
            "coverage": "partial",
            "source": "codex_rollout",
            **_counts(10, 0, 2),
            "threadCount": 1,
            "warnings": ["token_record_missing"],
        }.items()
    )


@pytest.mark.parametrize(
    ("counters", "stale"),
    [
        pytest.param([(30, None), (60, 10)], False, id="reset"),
        pytest.param([(130, None), (160, 90)], False, id="still-cumulative"),
        pytest.param([(100, None), (30, 10), (160, 90)], True, id="replayed-then-stale"),
    ],
)
def test_completion_counts_legacy_counters_after_compaction(
    tmp_path: Path, counters: list[tuple[int, int | None]], stale: bool
) -> None:
    fixture = _start_scan(tmp_path)
    at = fixture.started_at + timedelta(microseconds=1)
    events = [
        _event(at, "event_msg", {"type": "task_started", "turn_id": "turn-scan-parent"}),
        _token_event(at, 100, 10, cached_input_tokens=80),
        _event(at, "compacted", {"message": "Synthetic summary"}),
        _event(at, "event_msg", {"type": "token_count", "info": None}),
    ]
    for count, cached in counters:
        event = _token_event(at, count, count // 10, cached_input_tokens=cached or 0)
        if cached is None:
            del event["payload"]["info"]["total_token_usage"]["cached_input_tokens"]
        events.append(event)
    events.append(_event(at, "event_msg", {"type": "task_complete", "turn_id": "turn-scan-parent"}))
    fixture.write_parent_rollout(events)

    usage = fixture.complete()["scan"]["usage"]

    assert (usage["inputTokens"], usage["outputTokens"], usage["cachedInputTokens"]) == (
        160,
        16,
        90,
    )
    expected_warnings = ["compaction_usage_unavailable"]
    if stale:
        expected_warnings.append("token_counter_regressed")
    assert usage["warnings"] == expected_warnings


@pytest.mark.parametrize("second_model", ["first-model", "second-model"])
def test_late_cache_correction_requires_a_known_prior_model(
    tmp_path: Path, second_model: str
) -> None:
    fixture = _start_scan(tmp_path)
    at = fixture.started_at + timedelta(microseconds=1)
    events = []
    for turn, model, count, cached in (
        ("first", "first-model", 100, 0),
        ("second", second_model, 200, 0),
        ("correction", second_model, 200, 20),
    ):
        events.extend(
            [
                _event(at, "event_msg", {"type": "task_started", "turn_id": turn}),
                _event(at, "turn_context", {"turn_id": turn, "model": model}),
                _token_event(at, count, 10, cached_input_tokens=cached),
                _event(at, "event_msg", {"type": "task_complete", "turn_id": turn}),
            ]
        )
    fixture.write_parent_rollout(events)
    usage = fixture.command("read-scan-usage", "--thread-id", "scan-parent")
    assert usage["coverage"] == "complete"
    assert usage["cachedInputTokens"] == 20
    if second_model == "first-model":
        assert usage["modelUsage"] == [{"model": "first-model", **_counts(200, 20, 10)}]
    else:
        assert "modelUsage" not in usage


def test_recorded_home_alias_keeps_individual_rollout_links_excluded(
    tmp_path: Path, workbench_api
) -> None:
    reader = sys.modules["workbench_scan_usage"]
    home = tmp_path / "home"
    sessions = home / "sessions"
    sessions.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(home, target_is_directory=True)
    canonical = _rollout(tmp_path, "worker", [])
    path = sessions / "worker.jsonl"
    canonical.rename(path)
    linked = _rollout(tmp_path, "linked-worker", [])
    (sessions / "linked-worker.jsonl").symlink_to(linked)
    (sessions / "linked-directory").symlink_to(linked.parent, target_is_directory=True)

    discovered = reader._discover_recorded_worker_sessions(alias, {"worker", "linked-worker"})
    assert [(session.thread_id, session.path) for session in discovered] == [("worker", path)]
    assert reader._discover_recorded_worker_sessions(tmp_path / "missing-home", {"worker"}) == []


def test_same_turn_reconnect_keeps_usage_after_last_exact_receipt(scan_usage, tmp_path):
    at = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
    events = [
        _event(at, "turn_context", {"turn_id": "first"}),
        _token_event(at, 100, 0),
        _response_event(at, "scan-parent", "first", 110, 0, turn_id="first"),
        _event(at, "session_meta", {"id": "scan-parent"}),
        _token_event(at, 30, 0),
        _token_event(at, 60, 0),
    ]
    usage = _measure_rollout(scan_usage, _rollout(tmp_path, "scan-parent", events), at, at)
    assert usage.tokens == _counts(170, 0, 0)
    assert usage.warnings == {"token_receipts_incomplete"}
