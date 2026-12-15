"""Replay usage saved before the workbench tracked each worker's token timestamps."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime

import pytest
from test_workbench_scan_usage import (
    _append,
    _response_event,
    _rollout,
    _task,
    _token_event,
    _tokens,
)
from test_workbench_scan_usage import deep as deep


def _save_runtime_usage(deep, usage):
    # Older versions dated the count by the SDK receipt and saved no per-worker clocks.
    usage["tokensUpdatedAt"] = deep.at(2).isoformat()
    with closing(sqlite3.connect(deep.state_dir / "workbench.sqlite3")) as db, db:
        db.execute(
            "UPDATE scans SET cost_json = ? WHERE id = ?",
            (json.dumps({"usage": usage}), deep.scan_id),
        )


@pytest.mark.parametrize("change", ["none", "inferred-zero", "time", "reads", "reported-zero"])
def test_legacy_fully_cached_receipt_requires_original_counts_and_time(deep, change):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.receipt("worker", _tokens(150, cached_input_tokens=150, writes=None), delay=2)
    usage = deep.fail()["scan"]["usage"]
    # Before fully cached inputs implied zero writes, an omitted count stayed unknown.
    if change != "inferred-zero":
        usage["byRole"]["workers"]["cacheWriteInputTokensReported"] = False
    _save_runtime_usage(deep, usage)

    deep.receipt(
        "worker",
        _tokens(
            150,
            cached_input_tokens=149 if change == "reads" else 150,
            writes=0 if change == "reported-zero" else None,
        ),
        delay=1 if change == "time" else 2,
    )
    deep.receipt("worker", _tokens(150, cached_input_tokens=140, writes=3), attempt=2, delay=3)
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 250
        corrected = change in ("none", "inferred-zero")
        assert retry["cachedInputTokens"] == (140 if corrected else 150)
        assert retry["cacheWriteInputTokens"] == (3 if corrected else 0)


@pytest.mark.parametrize("save_first", [False, True])
@pytest.mark.parametrize("inferred_zero", [False, True])
@pytest.mark.parametrize("delay, expected", [(1, 12), (3, 3)])
def test_legacy_matching_receipt_preserves_native_worker_time(
    deep, save_first, inferred_zero, delay, expected
):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.receipt("worker-a", _tokens(150, cached_input_tokens=150, writes=None), delay=1)
    deep.write_rollout("worker-b", [_token_event(deep.at(2), 150, writes=12)], parent="scan-parent")
    deep.receipt("worker-b", _tokens(150, writes=12), attempt=2, delay=2)
    usage = deep.fail()["scan"]["usage"]
    assert usage["cacheWriteInputTokens"] == 12
    if not inferred_zero:
        usage["byRole"]["workers"]["cacheWriteInputTokensReported"] = False
    _save_runtime_usage(deep, usage)
    if save_first:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12

    _rollout(
        deep.target.parent,
        "worker-b",
        [_token_event(deep.at(delay), 150, writes=3)],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 400
        assert retry["cacheWriteInputTokens"] == expected

    # Coverage can describe the replay, so check the split saved with the winning count.
    stored = deep.stored_cost()
    roles = stored.get("tokenRoles") or stored["usage"]["byRole"]
    assert roles["workers"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("save_first", [False, True])
def test_legacy_single_worker_receipt_precedes_its_first_rollout(deep, save_first):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.receipt("worker", _tokens(150, writes=12), delay=2)
    _save_runtime_usage(deep, deep.fail()["scan"]["usage"])
    if save_first:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12

    deep.write_rollout("worker", [_token_event(deep.at(1), 150, writes=3)], parent="scan-parent")
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 250
        assert retry["cacheWriteInputTokens"] == 3


@pytest.mark.parametrize("save_first", [False, True])
@pytest.mark.parametrize("writes", [None, 0])
def test_legacy_matching_receipt_does_not_date_a_first_rollout(deep, save_first, writes):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.receipt("worker-a", _tokens(150, writes=None), delay=1)
    deep.receipt("worker-b", _tokens(150, writes=writes), attempt=2, delay=2)
    _save_runtime_usage(deep, deep.fail()["scan"]["usage"])
    if save_first:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 0

    path = deep.write_rollout(
        "worker-b", [_token_event(deep.started_at, 150, writes=writes)], parent="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 0
    _append(path, _token_event(deep.at(1), 150, cached_input_tokens=140, writes=writes))
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 400
        assert retry["cachedInputTokens"] == 140
        assert datetime.fromisoformat(retry["tokensUpdatedAt"]) == deep.at(1)


@pytest.mark.parametrize("save_first", [False, True])
@pytest.mark.parametrize("save_replay", [False, True])
@pytest.mark.parametrize(
    "case",
    [
        "sdk",
        "worker-b",
        "parent",
        "sibling",
        "sibling-repeat",
        "earlier-sibling",
        "same-time",
        "same-time-writes",
        "replaced-a",
        "fresh-a",
        "new-parent",
    ],
)
def test_legacy_complete_coverage_dates_only_the_latest_rollout(
    deep, save_first, save_replay, case
):
    parent_at = deep.at(2) if case == "parent" else deep.started_at
    parent_tokens = 0 if case == "new-parent" else 100
    deep.write_parent_rollout([_token_event(parent_at, parent_tokens, writes=None)])
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    # A's explicit zero wins its tie. B's partial receipt cannot win its own.
    a_reads = 140 if case == "fresh-a" else 0
    deep.receipt(
        "worker-a",
        _tokens(150, cached_input_tokens=a_reads, writes=0),
        delay=2 if case == "sdk" else 1,
    )
    b_was_latest = case in ("worker-b", "earlier-sibling", "replaced-a", "fresh-a", "new-parent")
    worker_at = deep.at(2) if b_was_latest else deep.started_at
    deep.write_rollout(
        "worker-b", [_token_event(worker_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-b", _tokens(150, writes=None), attempt=2, delay=2)
    same_time = case in ("same-time", "same-time-writes")
    earlier = case == "earlier-sibling"
    repeat = earlier or case == "sibling-repeat" or same_time
    has_sibling = case == "sibling" or repeat
    if has_sibling:
        # A repeated count from before the save cannot date B's correction.
        sibling_at = deep.at(1 if earlier else 2)
        sibling = deep.write_rollout(
            "worker-c", [_token_event(sibling_at, 150, writes=None)], parent="scan-parent"
        )
        deep.receipt(
            "worker-c",
            _tokens(150, writes=None),
            attempt=3,
            delay=2 if repeat and not earlier else 1,
        )
    usage = deep.fail()["scan"]["usage"]
    assert usage["coverage"] == "complete"
    assert usage["source"] == "codex_runtime"
    _save_runtime_usage(deep, usage)
    if save_first:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == a_reads

    if repeat:
        _append(sibling, _token_event(deep.at(3), 150, writes=None))

    # Neither of these reports existed at the saved time.
    if case in ("replaced-a", "fresh-a"):
        _rollout(
            deep.target.parent,
            "worker-a",
            [_token_event(deep.at(3 if case == "fresh-a" else 2), 150, writes=0)],
            parent_thread_id="scan-parent",
        )
    if case == "new-parent":
        deep.write_rollout("continuation", [_token_event(deep.at(2), 0, writes=None)])
        with closing(sqlite3.connect(deep.state_dir / "workbench.sqlite3")) as db, db:
            db.execute(
                "UPDATE scans SET continuation_thread_id = ? WHERE id = ?",
                ("continuation", deep.scan_id),
            )
    replay = [_token_event(deep.started_at, 150, writes=None)]
    if case == "same-time-writes":
        replay.insert(0, _token_event(deep.started_at, 100, writes=5))
    path = _rollout(
        deep.target.parent,
        "worker-b",
        replay,
        parent_thread_id="scan-parent",
    )
    if save_replay:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 0
    first = deep.started_at if same_time else deep.at(1)
    for at in (first, deep.at(4 if case == "fresh-a" else 3)):
        _append(path, _token_event(at, 150, cached_input_tokens=140, writes=None))
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == parent_tokens + (450 if has_sibling else 300)
        assert retry["cachedInputTokens"] == (140 if same_time or at > worker_at else 0)
        if case == "same-time-writes":
            assert retry["cacheWriteInputTokens"] == 5


@pytest.mark.parametrize("later_reads", [0, 50])
@pytest.mark.parametrize("b_output", [0, 50])
def test_legacy_retry_preserves_the_input_and_output_split(deep, b_output, later_reads):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-a", _tokens(150, writes=0), delay=1)
    # Both sources count 250 inputs and 50 outputs, but on opposite workers.
    paths = {}
    for attempt, (worker, output, at, delay) in enumerate(
        [("worker-b", b_output, deep.started_at, 2), ("worker-c", 50 - b_output, deep.at(2), 1)],
        start=2,
    ):
        paths[worker] = deep.write_rollout(
            worker, [_token_event(at, 150 - output, output, writes=None)], parent="scan-parent"
        )
        deep.receipt(
            worker, _tokens(100 + output, 50 - output, writes=None), attempt=attempt, delay=delay
        )
    _save_runtime_usage(deep, deep.fail()["scan"]["usage"])
    if later_reads:
        # A correction after the save doesn't change the original split.
        _append(
            paths["worker-c"],
            _token_event(
                deep.at(3),
                100 + b_output,
                50 - b_output,
                cached_input_tokens=later_reads,
                writes=None,
            ),
        )
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert (retry["inputTokens"], retry["outputTokens"]) == (500, 50)
        assert retry["cachedInputTokens"] == later_reads
        counts = deep.stored_cost()["rolloutCounts"]
        assert counts["thread:worker-b"]["outputTokens"] == b_output
        assert counts["thread:worker-c"]["outputTokens"] == 50 - b_output


@pytest.mark.parametrize("extra", [None, 0, 20])
@pytest.mark.parametrize("b_reads", [0, 140])
@pytest.mark.parametrize(
    "case", ["original", "repeat", "shared-time", "cumulative-zero", "partial-response"]
)
def test_legacy_retry_keeps_the_native_split_when_worker_totals_match(deep, b_reads, extra, case):
    parent_at = deep.at(2) if case == "shared-time" else deep.started_at
    deep.write_parent_rollout([_token_event(parent_at, 100, writes=None)])
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-a", _tokens(150, writes=0), delay=1)
    # The two receipts add up to the right number of reads on the wrong workers.
    cumulative = case in ("cumulative-zero", "partial-response")
    repeat = case == "repeat" or cumulative
    writes = 0 if cumulative else None
    paths = {}
    for attempt, (worker, at, reads, delay) in enumerate(
        [("worker-b", deep.started_at, b_reads, 2), ("worker-c", deep.at(2), 140 - b_reads, 1)],
        start=2,
    ):
        events = []
        if worker == "worker-c" and cumulative:
            first = deep.at(1)
            cached = max(0, reads - 50)  # Only 50 more inputs arrive in the next turn.
            events.append(_token_event(first, 100, cached_input_tokens=cached, writes=None))
            if case == "partial-response":
                response = _response_event(
                    first, worker, "first", 100, 0, cached_input_tokens=cached
                )
                del response["payload"]["usage"]["cache_write_input_tokens"]
                events.append(response)
            events.append(_task(first, "task_complete", "turn-worker-c"))
            events.append(_task(at, "task_started", "next"))
        events.append(
            _token_event(
                at, 150, cached_input_tokens=reads, writes=writes if worker == "worker-c" else None
            )
        )
        paths[worker] = deep.write_rollout(worker, events, parent="scan-parent")
        deep.receipt(
            worker,
            _tokens(150, cached_input_tokens=140 - reads, writes=None),
            attempt=attempt,
            delay=delay,
        )

    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 140
    _save_runtime_usage(deep, usage)
    if repeat:
        _append(
            paths["worker-c"],
            _token_event(deep.at(3), 150, cached_input_tokens=140 - b_reads, writes=writes),
        )
    if extra is not None:
        deep.write_rollout(
            "worker-d", [_token_event(deep.at(3), extra, writes=None)], parent="scan-parent"
        )
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 550 + (extra or 0)
        assert retry["cachedInputTokens"] == 140
        counts = deep.stored_cost()["rolloutCounts"]
        assert counts["thread:worker-b"]["cachedInputTokens"] == b_reads
        assert counts["thread:worker-c"]["cachedInputTokens"] == 140 - b_reads
        if cumulative:
            # A snapshot cannot fill a missing write count from a response.
            partial = counts["thread:worker-c"].get("cacheWriteInputTokensReported") is False
            assert partial == (case == "partial-response")
        if repeat:
            assert deep.stored_cost()["rolloutTimes"]["thread:worker-c"] == deep.at(3).isoformat()


def _write_split_workers(deep, *, c_writes=None):
    # B and C account for 140 reads together, on opposite workers in the two sources.
    for attempt, (thread, at, reads, delay) in enumerate(
        [("worker-b", deep.started_at, 140, 2), ("worker-c", deep.at(2), 0, 1)], start=2
    ):
        # When C also reports writes, its native count still wins the tie.
        writes = c_writes if thread == "worker-c" else None
        deep.write_rollout(
            thread,
            [_token_event(at, 150, cached_input_tokens=reads, writes=writes)],
            parent="scan-parent",
        )
        deep.receipt(
            thread,
            _tokens(150, cached_input_tokens=140 - reads, writes=writes),
            attempt=attempt,
            delay=delay,
        )


@pytest.mark.parametrize("snapshot, reads", [(120, 0), (150, 25), (200, 25)])
@pytest.mark.parametrize("parts", [(50,), (20, 30)])
@pytest.mark.parametrize("response_at", [1, 2, 3])
def test_legacy_retry_keeps_the_resumed_snapshot_time(deep, snapshot, reads, parts, response_at):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-a", _tokens(150, writes=0), delay=1)
    _write_split_workers(deep)
    # Only C's resumed snapshot explains the saved time. Its 50 new inputs
    # bring C to 150 with no cached reads, leaving all 140 reads on B.
    path = _rollout(
        deep.target.parent,
        "worker-c",
        [
            _token_event(deep.at(1), snapshot, cached_input_tokens=reads, writes=None),
            _response_event(deep.at(1), "worker-c", "first", 100, 0),
            _task(deep.at(1), "task_started", "turn-worker-c"),
            _token_event(deep.at(2), snapshot + 50, cached_input_tokens=reads, writes=None),
        ],
        parent_thread_id="scan-parent",
    )
    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 140
    _save_runtime_usage(deep, usage)
    for i, count in enumerate(parts):
        _append(path, _response_event(deep.at(response_at), "worker-c", f"part-{i}", count, 0))
    _append(path, _token_event(deep.at(4), snapshot + 50, cached_input_tokens=reads, writes=None))
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 550
        assert retry["cachedInputTokens"] == 140
        counts = deep.stored_cost()["rolloutCounts"]
        assert counts["thread:worker-b"]["cachedInputTokens"] == 140
        assert counts["thread:worker-c"]["cachedInputTokens"] == 0


@pytest.mark.parametrize("save_first", [False, True])
@pytest.mark.parametrize(
    "worker, prior_reads, later_reads",
    [
        ("worker-d", 0, 0),
        ("worker-d", 0, 20),
        ("worker-d", 10, 20),
        ("worker-a", 140, 140),
        ("worker-a", 140, 120),
    ],
)
@pytest.mark.parametrize("c_writes", [None, 0])
def test_legacy_retry_preserves_other_workers_reads(
    deep, save_first, worker, prior_reads, later_reads, c_writes
):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    # A's SDK receipt reports writes and its native report does not.
    update_a = worker == "worker-a"
    a_reads = prior_reads if update_a else 0
    path = deep.write_rollout(
        "worker-a",
        [_token_event(deep.at(2) if update_a else deep.started_at, 150, writes=None)],
        parent="scan-parent",
    )
    deep.receipt("worker-a", _tokens(150, cached_input_tokens=a_reads, writes=0), delay=1)
    _write_split_workers(deep, c_writes=c_writes)
    if not update_a:
        # D reported before the save, with no report at the saved time.
        events = [_token_event(deep.at(1), 150, cached_input_tokens=prior_reads, writes=None)]
        if prior_reads:
            events.insert(0, _token_event(deep.started_at, 100, writes=None))
        path = deep.write_rollout("worker-d", events, parent="scan-parent")
        deep.receipt(
            "worker-d",
            _tokens(150, cached_input_tokens=prior_reads, writes=None),
            attempt=4,
            delay=1,
        )
    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 140 + prior_reads
    _save_runtime_usage(deep, usage)
    if save_first:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140 + prior_reads
    _append(
        path,
        _token_event(
            deep.at(3), 150, cached_input_tokens=later_reads, writes=0 if update_a else None
        ),
    )
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == (550 if update_a else 700)
        assert retry["cachedInputTokens"] == 140 + later_reads
        counts = deep.stored_cost()["rolloutCounts"]
        assert counts["thread:worker-b"]["cachedInputTokens"] == 140
        assert counts["thread:worker-c"]["cachedInputTokens"] == 0
        assert counts[f"thread:{worker}"]["cachedInputTokens"] == later_reads


@pytest.mark.parametrize(
    "report", ["stale", "repeat", "correction", "matching-sibling", "offsetting-correction"]
)
@pytest.mark.parametrize("save_replay", [False, True])
@pytest.mark.parametrize("delay", [1, 3])
def test_legacy_retry_dates_each_worker_after_a_replay(deep, save_replay, delay, report):
    sibling = report in ("matching-sibling", "offsetting-correction")
    # A prior split between C and D must not let a later correction on C
    # cancel a stale decrease on B.
    d_reads = 20 if report == "offsetting-correction" else 0
    parent_at = deep.at(2) if d_reads else deep.started_at
    deep.write_parent_rollout([_token_event(parent_at, 100, writes=None)])
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-a", _tokens(150, writes=0), delay=1)
    paths = {}
    for attempt, (worker, reads) in enumerate([("worker-b", 140), ("worker-c", 0)], start=2):
        paths[worker] = deep.write_rollout(
            worker,
            [_token_event(deep.at(2), 150, cached_input_tokens=reads, writes=None)],
            parent="scan-parent",
        )
        sdk_reads = d_reads if worker == "worker-c" else reads
        deep.receipt(
            worker,
            _tokens(150, cached_input_tokens=sdk_reads, writes=None),
            attempt=attempt,
            delay=2,
        )
    if sibling:
        deep.write_rollout(
            "worker-d",
            [_token_event(deep.at(2), 150, cached_input_tokens=d_reads, writes=None)],
            parent="scan-parent",
        )
        deep.receipt("worker-d", _tokens(150, writes=None), attempt=4, delay=2)
    _save_runtime_usage(deep, deep.fail()["scan"]["usage"])

    # A repeat on C cannot validate B's stale decrease. A correction on C
    # changes only its own count.
    paths["worker-b"] = _rollout(
        deep.target.parent,
        "worker-b",
        [_token_event(deep.started_at, 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    corrected_reads = 140 if report == "correction" or sibling else 0
    if report != "stale":
        _append(
            paths["worker-c"],
            _token_event(deep.at(3), 150, cached_input_tokens=corrected_reads, writes=None),
        )
    else:
        _rollout(
            deep.target.parent,
            "worker-c",
            [_token_event(deep.started_at, 150, cached_input_tokens=140, writes=None)],
            parent_thread_id="scan-parent",
        )
    expected = 140 + d_reads + corrected_reads
    if save_replay:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == expected
    _append(
        paths["worker-b"], _token_event(deep.at(delay), 150, cached_input_tokens=140, writes=None)
    )
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == (700 if sibling else 550)
        assert retry["cachedInputTokens"] == expected
        counts = deep.stored_cost()["rolloutCounts"]
        assert counts["thread:worker-b"]["cachedInputTokens"] == 140
        assert counts["thread:worker-c"]["cachedInputTokens"] == corrected_reads


@pytest.mark.parametrize("decrease", [False, True])
def test_legacy_retry_uses_the_accepted_count_before_a_response(deep, decrease):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-a", _tokens(150, writes=0), delay=1)
    deep.write_rollout(
        "worker-b", [_token_event(deep.at(2), 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-b", _tokens(150, writes=None), attempt=2, delay=2)
    # A decrease in a cumulative snapshot leaves the previous 140 reads intact.
    path = deep.write_rollout(
        "worker-c",
        [
            _token_event(deep.at(1), 150, cached_input_tokens=140, writes=0),
            _token_event(deep.at(2), 150, cached_input_tokens=0 if decrease else 140, writes=0),
        ],
        parent="scan-parent",
    )
    deep.receipt("worker-c", _tokens(150, cached_input_tokens=140, writes=0), attempt=3, delay=1)
    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 140
    _save_runtime_usage(deep, usage)

    _rollout(
        deep.target.parent,
        "worker-b",
        [_token_event(deep.started_at, 150, cached_input_tokens=140, writes=None)],
        parent_thread_id="scan-parent",
    )
    _append(path, _response_event(deep.at(3), "worker-c", "only", 150, 0))
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 550
        assert retry["cachedInputTokens"] == 0


@pytest.mark.parametrize("save_first", [False, True])
def test_legacy_partial_writes_keep_the_later_native_read_time(deep, save_first):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.receipt("worker-a", _tokens(150, cached_input_tokens=150, writes=None), delay=1)
    deep.write_rollout(
        "worker-b", [_token_event(deep.at(2), 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-b", _tokens(150, writes=None), attempt=2, delay=2)
    _save_runtime_usage(deep, deep.fail()["scan"]["usage"])
    if save_first:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0

    _rollout(
        deep.target.parent,
        "worker-b",
        [_token_event(deep.started_at, 100, writes=12), _token_event(deep.at(1), 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 400
        assert retry["cacheWriteInputTokens"] == 12
        assert retry["cacheWriteInputTokensReported"] is False
        assert datetime.fromisoformat(retry["tokensUpdatedAt"]) == deep.at(2)

    # This correction follows the writes but predates the confirmed read.
    _rollout(
        deep.target.parent,
        "worker-b",
        [_token_event(deep.at(1), 150, writes=6)],
        parent_thread_id="scan-parent",
    )
    corrected = deep.fail()["scan"]["usage"]
    assert corrected["cacheWriteInputTokens"] == 6
    assert datetime.fromisoformat(corrected["tokensUpdatedAt"]) == deep.at(2)


def test_legacy_reporting_flag_changes_which_attempt_contributed(deep):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.receipt("worker", _tokens(150, writes=None), attempt=2, delay=2)
    usage = deep.fail()["scan"]["usage"]
    # Both attempts omitted writes. The old collector chose the later one.
    first = deep.receipt("worker", _tokens(150, cached_input_tokens=150, writes=None), delay=1)
    usage["coverageScope"].append(f"worker-attempt:{first.stem}")
    _save_runtime_usage(deep, usage)

    deep.receipt("worker", _tokens(150, cached_input_tokens=140, writes=3), attempt=3, delay=3)
    retry = deep.fail()["scan"]["usage"]
    assert retry["cachedInputTokens"] == 140
    assert retry["cacheWriteInputTokens"] == 3


@pytest.mark.parametrize(
    "missing, delayed",
    [(None, False), (None, True), ("thread:other", False), ("worker-attempt:other", False)],
)
def test_legacy_worker_retry_after_receipt_directory_recovers(deep, missing, delayed):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    first = deep.receipt("worker", _tokens(150, writes=None), delay=2)
    usage = deep.fail()["scan"]["usage"]
    deep.write_rollout("worker", [_token_event(deep.at(1), 150, writes=None)], parent="scan-parent")
    # A second save on the old version kept the SDK count but recorded a directory gap.
    usage["coverageScope"].append("worker-receipts")
    if missing:
        usage["coverageScope"].append(missing)
    _save_runtime_usage(deep, usage)

    deep.receipt("worker", _tokens(150, writes=12), attempt=2, delay=3)
    if delayed:
        first.unlink()
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0
        deep.receipt("worker", _tokens(150, writes=None), delay=2)
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 250
        assert retry["cacheWriteInputTokens"] == (0 if missing else 12)
        assert retry["cacheWriteInputTokensReported"] is False
        assert "worker-receipts" not in retry["coverageScope"]
        if missing:
            assert missing in retry["coverageScope"]


@pytest.mark.parametrize("tied", [False, True])
def test_legacy_worker_receipts_use_the_original_winner(deep, tied):
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    partial = {**_tokens(150), "cache_write_input_tokens_reported": False}
    deep.receipt("worker", {**partial, "cache_write_input_tokens": 12}, delay=2 if tied else 1)
    deep.receipt("worker", partial, attempt=2, delay=2)
    usage = deep.fail()["scan"]["usage"]
    # The old collector kept the first attempt on ties, otherwise the latest.
    # It never filled in a missing write count from an earlier attempt.
    usage["cacheWriteInputTokens"] = usage["byRole"]["workers"]["cacheWriteInputTokens"] = (
        12 if tied else 0
    )
    _save_runtime_usage(deep, usage)
    deep.receipt("worker", {**partial, "cached_input_tokens": 140}, attempt=3, delay=3)
    assert deep.read_usage()["cachedInputTokens"] == 140
    for _ in range(2):
        retried = deep.fail()["scan"]["usage"]
        assert retried["cachedInputTokens"] == 140
        assert retried["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("repeat", [False, True])
@pytest.mark.parametrize("delay, confirmed", [(1, False), (2, False), (2, True)])
def test_legacy_retry_does_not_add_a_write_supplement_to_the_saved_count(
    deep, delay, repeat, confirmed
):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-a", _tokens(150, writes=0), delay=1)
    deep.write_rollout(
        "worker-b",
        [_token_event(deep.started_at, 150, cached_input_tokens=140, writes=None)],
        parent="scan-parent",
    )
    deep.receipt("worker-b", _tokens(150, writes=None), attempt=2, delay=2)
    deep.write_rollout("worker-c", [_token_event(deep.at(2), 150, writes=5)], parent="scan-parent")
    deep.receipt("worker-c", _tokens(150, cached_input_tokens=140, writes=None), attempt=3, delay=1)
    path = deep.write_rollout(
        "worker-d", [_token_event(deep.at(delay), 150, writes=None)], parent="scan-parent"
    )
    partial = {**_tokens(150, writes=5), "cache_write_input_tokens_reported": False}
    deep.receipt("worker-d", partial, attempt=4, delay=1)
    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 140
    assert usage["cacheWriteInputTokens"] == 10
    # The old collector counted C's writes but did not add D's partial receipt.
    usage["cacheWriteInputTokens"] = usage["byRole"]["workers"]["cacheWriteInputTokens"] = 5
    _save_runtime_usage(deep, usage)
    if confirmed:
        response = _response_event(deep.at(2), "worker-d", "late", 150, 0)
        response["payload"]["usage"]["cache_write_input_tokens"] = 5
        _append(path, response)
    if repeat:
        _append(path, _token_event(deep.at(3), 150, writes=None))
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == 700
        assert retry["cachedInputTokens"] == 140
        assert retry["cacheWriteInputTokens"] == 10
        assert retry["cacheWriteInputTokensReported"] is False


def _write_split_with_worker_d(deep, events, receipt):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-a", _tokens(150, writes=0), delay=1)
    _write_split_workers(deep)
    path = deep.write_rollout("worker-d", events, parent="scan-parent")
    deep.receipt("worker-d", receipt, attempt=4, delay=1)
    return path


def test_snapshot_write_combinations_are_independent_of_attempt_order(workbench_api):
    from workbench.usage_clocks import _matches_snapshot_writes

    deltas = [1 << i for i in range(14)]
    for ordered in (deltas, deltas[::-1], [*deltas[7:], *deltas[:7]]):
        assert _matches_snapshot_writes(ordered, 8193)
        assert _matches_snapshot_writes(ordered, 8195)
    assert not _matches_snapshot_writes([3, 5, 7], 6)
    assert _matches_snapshot_writes([3, 3, 7], 6)


@pytest.mark.parametrize("last_writes", [None, 1024])
def test_legacy_retry_rejects_an_impossible_read_total_with_many_writes(deep, last_writes):
    # Each extra worker can double the number of write subtotals. None can
    # supply the 100 reads missing if B's SDK zero replaces its rollout.
    for i in range(11):
        worker = f"extra-{i}"
        writes = 1 << i
        receipt = {**_tokens(2048, writes=writes), "cache_write_input_tokens_reported": False}
        deep.receipt(worker, receipt, attempt=5 + i, delay=1)
        snapshot = _token_event(deep.at(2), 2048, writes=last_writes if i == 10 else None)
        response = _response_event(deep.at(2), worker, "saved", 2048, 0)
        response["payload"]["usage"]["cache_write_input_tokens"] = writes
        deep.write_rollout(worker, [snapshot, response], parent="scan-parent")

    _check_late_response(deep, "worker-d", 0, 40, extra_tokens=11 * 2048, extra_writes=2047)


@pytest.mark.parametrize("sdk_worker", ["worker-c", "worker-d"])
@pytest.mark.parametrize("prefix, c_reads", [(None, 0), (0, 40), (20, 40)])
def test_legacy_retry_distinguishes_saved_writes_from_a_late_response(
    deep, sdk_worker, prefix, c_reads
):
    _check_late_response(deep, sdk_worker, prefix, c_reads)


def _check_late_response(deep, sdk_worker, prefix, c_reads, *, extra_tokens=0, extra_writes=0):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    paths = {}
    for attempt, (worker, reads, sdk_reads, at) in enumerate(
        [
            ("worker-a", 0, 0, 0),
            ("worker-b", 140 - c_reads, 0, 0),
            ("worker-c", c_reads, 140, 2),
            ("worker-d", 0, 0, 2),
        ],
        start=1,
    ):
        events = []
        if worker == "worker-c" and prefix is not None:
            # This earlier report cannot explain the saved total with B's SDK count.
            events.append(_token_event(deep.at(1), 150, cached_input_tokens=prefix, writes=None))
        events.append(_token_event(deep.at(at), 150, cached_input_tokens=reads, writes=None))
        paths[worker] = deep.write_rollout(worker, events, parent="scan-parent")
        receipt = _tokens(150, cached_input_tokens=sdk_reads, writes=0 if attempt == 1 else None)
        if worker == sdk_worker:
            receipt.update(cache_write_input_tokens=5, cache_write_input_tokens_reported=False)
        deep.receipt(worker, receipt, attempt=attempt, delay=2 if worker == "worker-b" else 1)
    # The SDK subtotal agrees with the save but can assign the writes to another worker.
    first = _response_event(deep.at(2), "worker-d", "first", 150, 0)
    first["payload"]["usage"]["cache_write_input_tokens"] = 5
    _append(paths["worker-d"], first)
    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 140
    # The old collector didn't add partial SDK writes to native counts.
    usage["cacheWriteInputTokens"] = usage["byRole"]["workers"]["cacheWriteInputTokens"] = (
        5 + extra_writes
    )
    _save_runtime_usage(deep, usage)
    late = _response_event(deep.at(2), "worker-c", "late", 150, 0, cached_input_tokens=c_reads)
    late["payload"]["usage"]["cache_write_input_tokens"] = 7
    _append(paths["worker-c"], late)
    _append(paths["worker-d"], _token_event(deep.at(4), 150, writes=None))
    _check_split_on_retry(deep, total=700 + extra_tokens, last=4, c_reads=c_reads)
    assert deep.stored_cost()["usage"]["cacheWriteInputTokens"] == 12 + extra_writes


def _save_split_with_worker_d(deep, events):
    path = _write_split_with_worker_d(deep, events, _tokens(150, writes=None))
    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 140
    _save_runtime_usage(deep, usage)
    return path


def _check_split_on_retry(deep, *, total, last, c_reads=0):
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        assert retry["totalTokens"] == total
        assert retry["cachedInputTokens"] == 140
        counts = deep.stored_cost()["rolloutCounts"]
        assert counts["thread:worker-b"]["cachedInputTokens"] == 140 - c_reads
        assert counts["thread:worker-c"]["cachedInputTokens"] == c_reads
        assert deep.stored_cost()["rolloutTimes"]["thread:worker-d"] == deep.at(last).isoformat()


@pytest.mark.parametrize("resumed", [False, True])
@pytest.mark.parametrize(
    "times, saved",
    [
        ((1,), True),
        ((2,), True),
        ((1, 1), True),
        ((2, 2), True),
        ((1,), False),
        ((2,), False),
        ((3,), False),
        ((1, 1), False),
        ((2, 2), False),
        ((1, 3), False),
        ((3, 1), False),
    ],
)
def test_legacy_retry_keeps_writes_confirmed_by_responses(deep, times, resumed, saved):
    events = []
    snapshot, reads = 150, 0
    if resumed:
        events = [
            _token_event(deep.at(1), 150, cached_input_tokens=25, writes=None),
            _response_event(deep.at(1), "worker-d", "first", 100, 0),
            _task(deep.at(1), "task_started", "turn-worker-d"),
        ]
        snapshot, reads = 200, 25
    events.append(_token_event(deep.at(2), snapshot, cached_input_tokens=reads, writes=None))
    added = 50 if resumed else 150
    parts = (added,) if len(times) == 1 else (20, added - 20)
    responses = [
        _response_event(deep.at(at), "worker-d", f"part-{i}", count, 0)
        for i, (at, count) in enumerate(zip(times, parts, strict=True))
    ]
    responses[0]["payload"]["usage"]["cache_write_input_tokens"] = 5
    # A response can arrive after the save even if its timestamp is earlier.
    if saved:
        events.extend(responses)
    partial = {**_tokens(150, writes=5), "cache_write_input_tokens_reported": False}
    receipt = partial if saved else _tokens(150, writes=None)
    path = _write_split_with_worker_d(deep, events, receipt)
    usage = deep.fail()["scan"]["usage"]
    assert usage["cacheWriteInputTokens"] == (5 if saved else 0)
    _save_runtime_usage(deep, usage)
    if not saved:
        _append(path, *responses)
    _append(path, _token_event(deep.at(4), snapshot, cached_input_tokens=reads, writes=None))
    _check_split_on_retry(deep, total=700, last=4)
    assert deep.stored_cost()["usage"]["cacheWriteInputTokens"] == 5


@pytest.mark.parametrize(
    "report", ["prefix", "repeat", "early-response", "late-response", "resume"]
)
def test_legacy_retry_keeps_an_unchanged_snapshot_when_reports_arrive_out_of_order(deep, report):
    events = [_token_event(deep.at(1), 150, writes=None)]
    if report in ("prefix", "repeat"):
        events.insert(0, _token_event(deep.started_at, 100, writes=None))
    path = _save_split_with_worker_d(deep, events)

    if report in ("prefix", "repeat"):
        if report == "repeat":
            events.insert(1, _token_event(deep.at(3), 100, writes=None))
        events.append(_token_event(deep.at(4), 150, writes=None))
        _rollout(deep.target.parent, "worker-d", events, parent_thread_id="scan-parent")
    else:
        first = deep.at(3 if report == "late-response" else 2)
        _append(path, _response_event(first, "worker-d", "first", 100, 0))
        if report == "resume":
            _append(path, _task(deep.at(3), "task_started", "turn-worker-d"))
        _append(path, _response_event(deep.at(4), "worker-d", "second", 50, 0, turn_usage=(150, 0)))
        if report == "resume":
            _append(path, _task(deep.at(4), "task_complete", "turn-worker-d"))
    _check_split_on_retry(deep, total=700, last=4)


@pytest.mark.parametrize("repeat_at", [2, 3])
@pytest.mark.parametrize("inputs, reads", [(150, 0), (200, 25)])
@pytest.mark.parametrize("parts", [(50,), (20, 30)])
def test_legacy_retry_uses_the_resumed_response_after_a_snapshot(
    deep, repeat_at, inputs, reads, parts
):
    path = _save_split_with_worker_d(deep, [_token_event(deep.at(1), 150, writes=None)])
    # A delta of 50 inputs also brings D to 150, but the responses
    # confirm the original snapshot with no cached reads.
    _append(
        path,
        _response_event(deep.at(2), "worker-d", "first", 100, 0),
        _task(deep.at(2), "task_started", "turn-worker-d"),
        _token_event(deep.at(repeat_at), inputs, cached_input_tokens=reads, writes=None),
    )
    total = 100
    completed_at = 4
    for at, count in enumerate(parts, start=completed_at - len(parts) + 1):
        total += count
        _append(
            path,
            _response_event(deep.at(at), "worker-d", f"part-{at}", count, 0, turn_usage=(total, 0)),
        )
    _append(path, _task(deep.at(completed_at), "task_complete", "turn-worker-d"))
    _check_split_on_retry(deep, total=700, last=completed_at)


@pytest.mark.parametrize("at, delta", [(2, 0), (2, 25), (3, 0), (3, 25)])
def test_legacy_retry_carries_a_resumed_snapshot_into_the_next_segment(deep, at, delta):
    path = _save_split_with_worker_d(deep, [_token_event(deep.at(1), 150, writes=None)])
    _append(
        path,
        _response_event(deep.at(2), "worker-d", "first", 100, 0),
        _task(deep.at(at), "task_started", "turn-worker-d"),
        _token_event(deep.at(at), 150 + delta, writes=None),
        _task(deep.at(4), "task_started", "turn-worker-d"),
        _response_event(deep.at(4), "worker-d", "second", 50 - delta, 0),
        _task(deep.at(4), "task_complete", "turn-worker-d"),
    )
    _check_split_on_retry(deep, total=700, last=4)


def _save_resumed_snapshot(deep, snapshot, *, reads=0):
    # The first segment used its 100-input receipt. After a restart, only
    # the 50 new inputs from the cumulative snapshot count.
    return _save_split_with_worker_d(
        deep,
        [
            _token_event(deep.at(1), snapshot, cached_input_tokens=reads, writes=None),
            _response_event(deep.at(1), "worker-d", "first", 100, 0),
            _task(deep.at(2), "task_started", "turn-worker-d"),
            _token_event(deep.at(2), snapshot + 50, cached_input_tokens=reads, writes=None),
        ],
    )


@pytest.mark.parametrize("snapshot", [100, 200])
@pytest.mark.parametrize("extra", [0, 25, 50, 75])
def test_legacy_retry_uses_the_resumed_snapshot_delta_after_a_response(deep, snapshot, extra):
    path = _save_resumed_snapshot(deep, snapshot)
    # Later inputs can bring the running count back to the discarded snapshot.
    _append(path, _token_event(deep.at(4), snapshot + 50 + extra, writes=None))
    _check_split_on_retry(deep, total=700 + extra, last=4)


@pytest.mark.parametrize("parts", [(50,), (20, 30), (50, 25)])
@pytest.mark.parametrize("snapshot, reads", [(200, 0), (150, 25)])
def test_legacy_retry_confirms_a_resumed_snapshot_with_late_responses(deep, parts, snapshot, reads):
    # If both totals are 150, only the resumed snapshot has zero cached reads.
    path = _save_resumed_snapshot(deep, snapshot, reads=reads)
    for at, count in enumerate(parts, start=3):
        _append(path, _response_event(deep.at(at), "worker-d", f"part-{at}", count, 0))
    _check_split_on_retry(deep, total=650 + sum(parts), last=2 + len(parts))


def test_legacy_retry_ignores_a_later_receipt_when_reconstructing_a_resumed_snapshot(deep):
    path = _save_resumed_snapshot(deep, 200)
    deep.receipt("worker-d", _tokens(175, writes=None), attempt=5, delay=3)
    _append(path, _token_event(deep.at(4), 275, writes=None))
    _check_split_on_retry(deep, total=725, last=4)


@pytest.mark.parametrize("with_turn_id", [True, False])
def test_legacy_retry_accepts_a_smaller_response_that_covers_the_worker_receipt(deep, with_turn_id):
    # The collector used D's 150-input response despite the larger snapshot.
    response = _response_event(deep.at(2), "worker-d", "only", 150, 0)
    if not with_turn_id:
        del response["payload"]["turn_id"]
    path = _save_split_with_worker_d(deep, [_token_event(deep.at(1), 200, writes=None), response])
    _append(path, _token_event(deep.at(4), 200, writes=None))
    _check_split_on_retry(deep, total=700, last=4)


@pytest.mark.parametrize("turn", ["turn-worker-d", "next"])
@pytest.mark.parametrize("report", ["snapshot", "response"])
@pytest.mark.parametrize("extra", [25, 50])
def test_legacy_retry_keeps_a_smaller_response_when_the_worker_resumes(deep, turn, report, extra):
    path = _save_split_with_worker_d(
        deep,
        [
            _token_event(deep.at(1), 200, writes=None),
            _response_event(deep.at(2), "worker-d", "first", 150, 0),
        ],
    )
    _append(path, _task(deep.at(3), "task_started", turn))
    if report == "snapshot":
        _append(path, _token_event(deep.at(4), 200 + extra, writes=None))
    else:
        _append(path, _response_event(deep.at(4), "worker-d", "second", extra, 0, turn_id=turn))
    _append(path, _task(deep.at(4), "task_complete", turn))
    _check_split_on_retry(deep, total=700 + extra, last=4)


@pytest.mark.parametrize(
    "responses,new_turn",
    [
        ([(1, 100), (4, 50)], True),
        ([(3, 100), (4, 50)], True),
        ([(1, 100), (4, 50)], False),
        ([(1, 100), (3, 25), (4, 25)], False),
    ],
)
def test_legacy_retry_confirms_a_snapshot_in_the_same_turn_before_more_work(
    deep, responses, new_turn
):
    path = _save_split_with_worker_d(
        deep,
        [
            _token_event(deep.started_at, 100, writes=None),
            _token_event(deep.at(2), 150, writes=None),
        ],
    )
    inputs = 0
    for index, (at, count) in enumerate(responses):
        inputs += count
        _append(
            path,
            _response_event(
                deep.at(at), "worker-d", f"part-{index}", count, 0, turn_usage=(inputs, 0)
            ),
        )
    if new_turn:
        _append(
            path,
            _task(deep.at(4), "task_complete", "turn-worker-d"),
            _task(deep.at(5), "task_started", "next"),
            _response_event(deep.at(5), "worker-d", "more", 50, 0, turn_id="next"),
        )
    else:
        _append(path, _response_event(deep.at(5), "worker-d", "more", 50, 0, turn_usage=(200, 0)))
    _check_split_on_retry(deep, total=750, last=5)


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "shorter",
        "correction",
        "correction-with-writes",
        "repeated-correction-with-writes",
        "mixed-corrections",
        "mixed-corrections-reversed",
        "refined-before-save",
        "refined-at-save",
        "duplicate",
        "conflicting-responses",
        "later-turn",
        "resume-only",
        "resume-snapshot",
        "on-time",
        "before-last",
        "ambiguous",
        "after-last",
    ],
)
def test_legacy_retry_rejects_a_stale_replay_after_another_worker_updates(deep, case):
    mixed = case in ("mixed-corrections", "mixed-corrections-reversed")
    refined = case in ("refined-before-save", "refined-at-save")
    with_writes = mixed or refined or case.endswith("correction-with-writes")
    correction = with_writes or case in ("correction", "duplicate")
    deep.write_parent_rollout(
        [_token_event(deep.at(2) if correction else deep.started_at, 100, writes=None)]
    )
    deep.write_rollout(
        "worker-a", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker-a", _tokens(150, writes=0), delay=1)
    paths = {}
    # The native and SDK counts agree on B, but split C and D's reads differently.
    c_reads, d_reads = (0, 20) if correction else (140, 0)
    c_worker, d_worker = "worker-c", "worker-d"
    if case == "mixed-corrections-reversed":
        # Make the worker with the late correction sort last.
        c_worker, d_worker = d_worker, c_worker
    workers = [(c_worker, c_reads, d_reads), (d_worker, d_reads, c_reads)]
    for attempt, (worker, reads, sdk_reads) in enumerate([("worker-b", 140, 140), *workers], 2):
        at = 1 if worker == c_worker and correction else 2
        events = []
        if worker == d_worker and (mixed or refined):
            # D refines its SDK zero before we save. Its 20 reads belong in the subtotal.
            events.append(_token_event(deep.at(1 if mixed else 0), 150, writes=None))
            if case == "refined-before-save":
                at = 1
        events.append(_token_event(deep.at(at), 150, cached_input_tokens=reads, writes=None))
        paths[worker] = deep.write_rollout(worker, events, parent="scan-parent")
        deep.receipt(
            worker,
            _tokens(150, cached_input_tokens=sdk_reads, writes=None),
            attempt=attempt,
            delay=2,
        )
    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 140 + c_reads + d_reads
    _save_runtime_usage(deep, usage)
    _rollout(
        deep.target.parent,
        "worker-b",
        [_token_event(deep.started_at, 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    if with_writes:
        correction_event = _response_event(
            deep.at(2), c_worker, "correction", 150, 0, cached_input_tokens=140
        )
        correction_event["payload"]["usage"]["cache_write_input_tokens"] = 5
        snapshot = _token_event(deep.at(2), 150, cached_input_tokens=140, writes=None)
        if case == "repeated-correction-with-writes":
            _append(paths[c_worker], snapshot)
        _append(paths[c_worker], snapshot, correction_event)
    if mixed:
        # Only C's read correction came after the save. Both responses arrived late.
        late = _response_event(deep.at(2), d_worker, "late", 150, 0, cached_input_tokens=20)
        late["payload"]["usage"]["cache_write_input_tokens"] = 3
        _append(paths[d_worker], late)
    _append(paths[c_worker], _token_event(deep.at(3), 150, cached_input_tokens=140, writes=None))
    check_receipt_order = case in ("on-time", "before-last", "ambiguous", "after-last")
    if case == "duplicate":
        _append(paths["worker-c"], _token_event(deep.at(1), 150, writes=None))
    elif case in ("later-turn", "resume-only", "resume-snapshot"):
        events = [
            _token_event(deep.at(1), 150, cached_input_tokens=140, writes=None),
            _response_event(deep.at(2), "worker-d", "first", 100, 0, cached_input_tokens=90),
            _task(deep.at(3), "task_complete", "turn-worker-d"),
        ]
        if case == "later-turn":
            # Only the next turn brings D up to 150. It cannot confirm the saved snapshot.
            events.append(_task(deep.at(4), "task_started", "next"))
            events.append(
                _response_event(
                    deep.at(4), "worker-d", "second", 50, 0, cached_input_tokens=50, turn_id="next"
                )
            )
            d_reads = 140
        else:
            # A snapshot delta of 50 reads would confirm D's original 140,
            # but the resumed response reports no additional reads.
            events.append(_task(deep.at(4), "task_started", "turn-worker-d"))
            if case == "resume-snapshot":
                events.append(_token_event(deep.at(4), 200, cached_input_tokens=190, writes=None))
            events.append(_response_event(deep.at(5), "worker-d", "second", 50, 0))
            d_reads = 90
        _rollout(deep.target.parent, "worker-d", events, parent_thread_id="scan-parent")
    elif check_receipt_order:
        original = _response_event(
            deep.started_at, "worker-d", "original", 25, 0, cached_input_tokens=25
        )
        if case == "ambiguous":
            del original["payload"]["turn_id"]
        last = _response_event(deep.at(5), "worker-d", "last", 50, 0, turn_id="next")
        events = [
            _token_event(deep.started_at, 25, cached_input_tokens=25, writes=None),
            *([original] if case == "on-time" else []),
            _task(deep.started_at, "task_complete", "turn-worker-d"),
            _task(deep.at(1), "task_started", "next"),
            _token_event(deep.at(1), 150, cached_input_tokens=140, writes=None),
            _response_event(
                deep.at(2), "worker-d", "first", 75, 0, cached_input_tokens=65, turn_id="next"
            ),
            _response_event(
                deep.at(3), "worker-d", "second", 25, 0, cached_input_tokens=25, turn_id="next"
            ),
            *([original] if case in ("before-last", "ambiguous") else []),
            last,
            *([original] if case == "after-last" else []),
            _task(deep.at(5), "task_complete", "next"),
        ]
        _rollout(
            deep.target.parent,
            "worker-d",
            events,
            parent_thread_id="scan-parent",
            include_task_complete=False,
        )
    elif case == "conflicting-responses":
        # The responses disprove D's snapshot. It cannot validate B's stale zero.
        events = [
            _token_event(deep.at(1), 150, cached_input_tokens=140, writes=None),
            _response_event(deep.at(2), "worker-d", "first", 100, 0),
            _response_event(deep.at(4), "worker-d", "second", 50, 0, turn_usage=(150, 0)),
        ]
        _rollout(deep.target.parent, "worker-d", events, parent_thread_id="scan-parent")
    elif not correction:
        # A shorter prefix cannot have produced the complete save.
        events = [_token_event(deep.at(1), 100, writes=None)] if case == "shorter" else []
        events.append(_token_event(deep.at(3), 150, writes=None))
        _rollout(deep.target.parent, "worker-d", events, parent_thread_id="scan-parent")
    for _ in range(2):
        retry = deep.fail()["scan"]["usage"]
        counts = deep.stored_cost()["rolloutCounts"]
        assert counts["thread:worker-b"]["cachedInputTokens"] == 140
        if check_receipt_order:
            # D's receipt order must not change the rest of the scan.
            worker_d = counts["thread:worker-d"]
            assert retry["totalTokens"] - worker_d["totalTokens"] == 550
            assert retry["cachedInputTokens"] - worker_d["cachedInputTokens"] == 280
        else:
            assert retry["totalTokens"] == 700
            assert retry["cachedInputTokens"] == 280 + d_reads
            if with_writes:
                assert counts[f"thread:{d_worker}"]["cachedInputTokens"] == 20
                assert retry["cacheWriteInputTokens"] == (8 if mixed else 5)
