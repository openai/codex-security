"""Reconcile worker responses across gaps in cumulative thread reports."""

import pytest
from test_workbench_scan_usage import (
    START,
    _allowance_event,
    _response_event,
    _task,
    _token_event,
    _tokens,
)
from test_workbench_scan_usage import scan_usage as scan_usage
from test_workbench_scan_usage_snapshots import _read_worker_snapshots, _worker_cache_receipts


def _replay(scan_usage, tmp_path, first, receipts, position, copied, details):
    parent = _token_event(START, 80, 8, **copied)
    receipts[position:position] = [_token_event(START, 80, 8, **details), parent]
    events = [
        first,
        _token_event(START, 140, 14, **copied),
        _token_event(START, 60, 6),
        *receipts,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 90, 9, **details),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 99
    assert usage.tokens["cachedInputTokens"] == details["cached_input_tokens"]
    assert usage.tokens["cacheWriteInputTokens"] == details["writes"]
    return usage.tokens


@pytest.mark.parametrize("receipt_only", [False, True])
@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("reads, writes, reasoning", [(10, 0, 0), (0, 10, 0), (0, 0, 1)])
def test_worker_counts_after_a_gap(
    scan_usage, tmp_path, reads, writes, reasoning, position, receipt_only
):
    last = (10, reads, writes, None if receipt_only else writes)
    first, second, third = _worker_cache_receipts([(60, 0, 0, 0), (10, 0, 0, 0), last])
    del second["payload"]["thread_token_usage"]
    if receipt_only and reads:
        del third["payload"]["thread_token_usage"]["cached_input_tokens"]
    key = "usage" if receipt_only else "thread_token_usage"
    third["payload"][key]["reasoning_output_tokens"] = reasoning
    details = dict(cached_input_tokens=reads, writes=writes, reasoning=reasoning)
    counts = _replay(
        scan_usage, tmp_path, first, [second, third], position, {"reasoning": 0}, details
    )
    assert counts["reasoningOutputTokens"] == (reasoning if receipt_only else 0)


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize(
    "earlier, later",
    [
        ((0, 6, 0), (0, 4, 0)),
        ((0, 10, 0), (0, 0, 0)),
        ((6, 0, 0), (4, 0, 0)),
        ((0, 0, 1), (0, 0, 1)),
        ((3, 7, 1), (8, 2, 0)),
    ],
)
def test_worker_counts_split_across_a_gap(scan_usage, tmp_path, position, earlier, later):
    reads, writes, reasoning = (a + b for a, b in zip(earlier, later))
    first, second, third = _worker_cache_receipts(
        [(60, 0, 0, 0), (10, *earlier[:2], None), (10, *later[:2], None)]
    )
    del second["payload"]["thread_token_usage"]
    if reads:
        del third["payload"]["thread_token_usage"]["cached_input_tokens"]
    second["payload"]["usage"]["reasoning_output_tokens"] = earlier[2]
    third["payload"]["usage"]["reasoning_output_tokens"] = later[2]
    # The copied parent includes only the last response's counts.
    copied = dict(cached_input_tokens=later[0], writes=later[1], reasoning=later[2])
    details = dict(cached_input_tokens=reads, writes=writes, reasoning=reasoning)
    counts = _replay(scan_usage, tmp_path, first, [second, third], position, copied, details)
    assert counts["reasoningOutputTokens"] == reasoning


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("writes", [0, 6, 60])
@pytest.mark.parametrize("reset, replay", [(False, True), (True, False), (True, True)])
def test_worker_writes_before_a_gap_in_the_next_turn(
    scan_usage, tmp_path, position, writes, reset, replay
):
    first, second, third = _worker_cache_receipts(
        [(60, 0, writes, writes), (10, 0, 0, None), (10, 0, 0, None)]
    )
    first["payload"]["turn_id"] = "first"
    first["payload"]["turn_token_usage"] = _tokens(60, 6, writes=writes)
    del second["payload"]["thread_token_usage"]
    second["payload"]["turn_token_usage"] = _tokens(10, 1)
    third["payload"]["turn_token_usage"] = _tokens(20, 2)
    inputs, outputs, current = (20, 2, 0) if reset else (80, 8, writes)
    third["payload"]["thread_token_usage"] = _tokens(inputs, outputs, writes=None)
    parent = _token_event(START, 80, 8)
    receipts = [second, third]
    receipts.insert(position, _token_event(START, inputs, outputs, writes=current))
    if replay:
        receipts.insert(position + 1, parent)
    following = _token_event(START, inputs + 10, outputs + 1, writes=current)
    tokens = _next_turn(scan_usage, tmp_path, first, receipts, 80, writes, following)
    assert tokens["totalTokens"] == 99
    assert tokens["cacheWriteInputTokens"] == writes


def _next_turn(
    scan_usage,
    tmp_path,
    first,
    receipts,
    parent_inputs,
    writes,
    following,
    *,
    copied_tail=(),
    parent_reads=0,
    parent_reasoning=None,
):
    parent = _token_event(
        START,
        parent_inputs,
        parent_inputs // 10,
        cached_input_tokens=parent_reads,
        reasoning=parent_reasoning,
    )
    events = [
        _task(START, "task_started", "first"),
        first,
        _token_event(
            START,
            parent_inputs + 60,
            parent_inputs // 10 + 6,
            writes=writes,
            cached_input_tokens=parent_reads,
            reasoning=parent_reasoning,
        ),
        _token_event(START, 60, 6, writes=writes),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "turn-scan-worker"),
        *receipts,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=following,
        copied_tail=copied_tail,
    )
    assert not usage.warnings
    return usage.tokens


@pytest.mark.parametrize("writes", [0, 4, 6, 10])
@pytest.mark.parametrize("replay", [False, True])
def test_reset_after_missing_thread_report(scan_usage, tmp_path, writes, replay):
    # The reset snapshot arrives between the two responses it covers.
    first, second, third, fourth = _worker_cache_receipts(
        [
            (60, 0, 0, 0),
            (10, 0, writes if replay else None, None),
            (10, 0, 0 if replay else writes, None),
            (10, 0, 0, None),
        ]
    )
    first["payload"]["turn_id"] = "first"
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(20, 2, writes=None)
    for index, receipt in enumerate((second, third, fourth), 1):
        receipt["payload"]["turn_token_usage"] = _tokens(index * 10, index, writes=None)
    reported = writes if replay else 10
    receipts = [second, _token_event(START, 20, 2, writes=reported), third]
    if replay:
        # The copied parent matches the reset total but reports zero writes.
        receipts.append(_token_event(START, 20, 2))
    else:
        # The next response and snapshot cannot date the earlier writes again.
        del fourth["payload"]["thread_token_usage"]
        receipts.extend([fourth, _token_event(START, 30, 3, writes=None)])
    inputs = 30 if replay else 40
    following = _token_event(START, inputs, inputs // 10, writes=reported)
    tokens = _next_turn(scan_usage, tmp_path, first, receipts, 20 if replay else 80, 0, following)
    assert tokens["totalTokens"] == (99 if replay else 110)
    assert tokens["cacheWriteInputTokens"] == writes


@pytest.mark.parametrize("report, expected", [((80, 8), 99), ((79, 9), 110), (None, 110)])
@pytest.mark.parametrize("copies", [1, 2])
@pytest.mark.parametrize("late_first", [True, False])
def test_late_response_needs_confirmation_to_advance_a_thread(
    scan_usage, tmp_path, report, expected, copies, late_first
):
    first, late, current = _worker_cache_receipts([(60, 0, 0, 0), (10, 0, 0, 0), (10, 0, 0, 0)])
    first["payload"]["turn_id"] = late["payload"]["turn_id"] = "first"
    del late["payload"]["turn_token_usage"]
    current["payload"]["turn_token_usage"] = _tokens(10, 1)
    if report is None:
        del current["payload"]["thread_token_usage"]
    else:
        current["payload"]["thread_token_usage"] = _tokens(*report)
    following = _token_event(START, 90, 9)
    responses = [late] * copies
    responses.insert(len(responses) if late_first else 0, current)
    tokens = _next_turn(scan_usage, tmp_path, first, responses, 20, 0, following)
    assert tokens["totalTokens"] == expected


@pytest.mark.parametrize("late_position", [0, 1, 2])
@pytest.mark.parametrize(
    "report, confirmed, expected",
    [((80, 8), 0, 110), ((80, 8), 6, 110), ((79, 9), 0, 121), (None, 0, 121)],
)
@pytest.mark.parametrize("extra_writes", [0, 4])
def test_late_response_after_a_missing_thread_report(
    scan_usage, tmp_path, late_position, report, confirmed, expected, extra_writes
):
    first, late, current, extra = _gap_receipts(10, extra_writes)
    if report is None:
        del current["payload"]["thread_token_usage"]
    else:
        current["payload"]["thread_token_usage"] = _tokens(*report, writes=confirmed)
    responses = [current, extra]
    responses.insert(late_position, late)
    following = _token_event(START, 100, 10, writes=confirmed + extra_writes)
    tokens = _next_turn(scan_usage, tmp_path, first, responses, 20, 0, following)
    assert tokens["totalTokens"] == expected
    assert tokens["cacheWriteInputTokens"] == extra_writes


@pytest.mark.parametrize("late_position", [0, 1, 2, 3])
@pytest.mark.parametrize(
    "repeat, parent_reads, reasoning",
    [(False, 0, None), (True, 0, None), (True, 90, None), (True, 0, 1), (True, 90, 1)],
)
@pytest.mark.parametrize("writes", [0, 4, 10])
def test_parent_replay_cannot_lower_writes_after_a_missing_report(
    scan_usage, tmp_path, late_position, repeat, writes, parent_reads, reasoning
):
    first, late, current, extra = _gap_receipts(10, writes)
    parent_reasoning = None
    if reasoning is not None:
        parent_reasoning = 0
        for name in ("usage", "turn_token_usage"):
            extra["payload"][name]["reasoning_output_tokens"] = reasoning
    responses = [current, extra, _token_event(START, 90, 9, writes=writes, reasoning=reasoning)]
    responses.insert(late_position, late)
    if repeat:
        responses.append(
            _token_event(START, 90, 9, cached_input_tokens=parent_reads, reasoning=parent_reasoning)
        )
    following = _token_event(START, 100, 10, writes=writes, reasoning=reasoning)
    tokens = _next_turn(
        scan_usage,
        tmp_path,
        first,
        responses,
        90,
        0,
        following,
        parent_reads=parent_reads,
        parent_reasoning=parent_reasoning,
    )
    assert tokens["totalTokens"] == 110
    assert tokens["cachedInputTokens"] == 0
    assert tokens["cacheWriteInputTokens"] == writes
    assert tokens["reasoningOutputTokens"] == (reasoning or 0)


def _gap_receipts(size, writes):
    first, late, current, extra = _worker_cache_receipts(
        [(60, 0, 0, 0), (10, 0, None, None), (10, 0, None, None), (size, 0, writes, None)]
    )
    first["payload"]["turn_id"] = late["payload"]["turn_id"] = "first"
    del late["payload"]["turn_token_usage"], extra["payload"]["thread_token_usage"]
    current["payload"]["thread_token_usage"] = _tokens(80, 8)
    current["payload"]["turn_token_usage"] = _tokens(10, 1, writes=None)
    extra["payload"]["turn_token_usage"] = _tokens(size + 10, size // 10 + 1, writes=writes)
    return first, late, current, extra


@pytest.mark.parametrize("late_position", [0, 1, 2])
@pytest.mark.parametrize("reads, reasoning", [(0, 1), (6, 0), (6, 1)])
def test_missing_response_details_preserve_confirmed_thread_counts(
    scan_usage, tmp_path, late_position, reads, reasoning
):
    first, late, current, extra = _gap_receipts(10, 0)
    for response in (current, extra):
        for field in ("usage", "turn_token_usage"):
            del response["payload"][field]["cached_input_tokens"]
    current["payload"]["thread_token_usage"] = _tokens(
        80, 8, cached_input_tokens=reads, reasoning=reasoning
    )
    responses = [current, extra]
    responses.insert(late_position, late)
    following = _token_event(START, 100, 10, cached_input_tokens=reads, reasoning=reasoning)
    tokens = _next_turn(scan_usage, tmp_path, first, responses, 20, 0, following)
    assert tokens["totalTokens"] == 110
    assert tokens["cachedInputTokens"] == 0
    assert tokens["reasoningOutputTokens"] == 0


def _last_gap_receipt(writes, reads):
    last = _response_event(START, "scan-worker", "last", 10, 1, cached_input_tokens=reads)
    del last["payload"]["thread_token_usage"]
    last["payload"]["turn_token_usage"] = _tokens(40, 4, cached_input_tokens=None, writes=writes)
    return last


def test_missing_thread_reads_preserve_the_workers_own_snapshot(scan_usage, tmp_path):
    first, late, current, extra = _gap_receipts(20, 0)
    for response in (current, extra):
        for name in ("usage", "turn_token_usage"):
            del response["payload"][name]["cached_input_tokens"]
    current["payload"]["thread_token_usage"] = _tokens(80, 8, cached_input_tokens=None)
    extra["payload"]["thread_token_usage"] = _tokens(100, 10, cached_input_tokens=None)

    # The delayed receipt leaves ten inputs unclassified at 80/8.
    # The worker's six reads fit there, so the next turn adds none.
    responses = [
        current,
        _token_event(START, 80, 8, cached_input_tokens=6),
        extra,
        late,
        _last_gap_receipt(0, 0),
        _token_event(START, 110, 11, cached_input_tokens=None),
    ]
    following = _token_event(START, 120, 12, cached_input_tokens=6)
    tokens = _next_turn(scan_usage, tmp_path, first, responses, 20, 0, following)
    assert tokens["totalTokens"] == 132
    assert tokens["cachedInputTokens"] == 0


@pytest.mark.parametrize("late_position", [0, 1, 2, 3])
@pytest.mark.parametrize("reads", [0, 6, 10])
@pytest.mark.parametrize("writes, thread_reads", [(0, 0), (0, None), (10, None), (20, None)])
@pytest.mark.parametrize(
    "later_report, final_receipt",
    [(None, None), (None, "zero"), ("missing", "zero"), ("zero", "missing")],
)
def test_later_missing_reads_cannot_validate_a_parent_replay(
    scan_usage, tmp_path, late_position, reads, writes, thread_reads, later_report, final_receipt
):
    first, late, current, extra = _gap_receipts(20, writes)
    current["payload"]["thread_token_usage"] = _tokens(80, 8, cached_input_tokens=thread_reads)
    for name in ("usage", "turn_token_usage"):
        del extra["payload"][name]["cached_input_tokens"]
    responses = [current, _token_event(START, 80, 8, cached_input_tokens=reads), extra]
    inputs = 100
    if later_report:
        extra["payload"]["thread_token_usage"] = _tokens(
            100, 10, cached_input_tokens=0 if later_report == "zero" else None, writes=writes
        )
    if final_receipt:
        responses.append(_last_gap_receipt(writes, None if final_receipt == "missing" else 0))
        inputs += 10
    responses.insert(late_position, late)
    responses.append(
        _token_event(START, inputs, inputs // 10, cached_input_tokens=None, writes=writes)
    )
    following = _token_event(
        START, inputs + 10, inputs // 10 + 1, cached_input_tokens=reads, writes=writes
    )
    tokens = _next_turn(
        scan_usage, tmp_path, first, responses, 80, 0, following, parent_reads=reads
    )
    assert tokens["totalTokens"] == (132 if final_receipt else 121)
    assert tokens["cachedInputTokens"] == reads
    assert tokens["cacheWriteInputTokens"] == writes


@pytest.mark.parametrize("late_position", [0, 1, 2, 3])
@pytest.mark.parametrize("reads", [0, 6])
def test_missing_response_reads_do_not_erase_an_earlier_snapshot(
    scan_usage, tmp_path, late_position, reads
):
    first, late, current, extra = _gap_receipts(20, 0)
    for name in ("usage", "turn_token_usage"):
        del extra["payload"][name]["cached_input_tokens"]
    responses = [current, extra, _token_event(START, 90, 9, cached_input_tokens=reads)]
    responses.insert(late_position, late)
    snapshot = _token_event(START, 100, 10)
    del snapshot["payload"]["info"]["total_token_usage"]["cached_input_tokens"]
    responses.append(snapshot)
    following = _token_event(START, 110, 11, cached_input_tokens=reads)
    tokens = _next_turn(scan_usage, tmp_path, first, responses, 20, 0, following)
    assert tokens["totalTokens"] == 121
    assert tokens["cachedInputTokens"] == 0


@pytest.mark.parametrize("late_position", [0, 1, 2, 3])
@pytest.mark.parametrize("writes", [0, 6, 10])
def test_late_response_matches_a_snapshot_before_the_next_receipt(
    scan_usage, tmp_path, late_position, writes
):
    first, late, current, extra = _gap_receipts(10, None)
    responses = [current, extra, _token_event(START, 90, 9, writes=writes)]
    responses.insert(late_position, late)
    last = list(_worker_cache_receipts([(10, 0, 0, None)] * 5))[-1]
    del last["payload"]["thread_token_usage"]
    last["payload"]["turn_token_usage"] = _tokens(30, 3, writes=None)
    responses.append(last)
    following = _token_event(START, 110, 11, writes=writes)
    tokens = _next_turn(scan_usage, tmp_path, first, responses, 20, 0, following)
    assert tokens["totalTokens"] == 121
    assert tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("late_first", [True, False])
@pytest.mark.parametrize("prior, delayed", [(0, 10), (6, 0), (6, 4)])
@pytest.mark.parametrize("repeat", [False, True])
def test_parent_replay_cannot_erase_a_confirmed_late_write(
    scan_usage, tmp_path, late_first, prior, delayed, repeat
):
    writes = prior + delayed
    first, late, current = _worker_cache_receipts(
        [(60, 0, prior, prior), (10, 0, delayed, writes), (10, 0, 0, None)]
    )
    first["payload"]["turn_id"] = late["payload"]["turn_id"] = "first"
    del late["payload"]["turn_token_usage"]
    current["payload"]["turn_token_usage"] = _tokens(10, 1)
    responses = [late, current] if late_first else [current, late]
    if repeat:
        responses.append(_token_event(START, 80, 8, writes=writes))
    responses.append(_token_event(START, 80, 8))
    following = _token_event(START, 90, 9, writes=writes)
    tokens = _next_turn(scan_usage, tmp_path, first, responses, 80, prior, following)
    assert tokens["totalTokens"] == 99
    assert tokens["cacheWriteInputTokens"] == writes


@pytest.mark.parametrize("late_first", [True, False])
def test_late_response_keeps_the_workers_corrected_cache_count(scan_usage, tmp_path, late_first):
    first, current, late, last = _worker_cache_receipts(
        [(60, 0, 0, 0), (10, 0, None, None), (10, 0, 0, None), (10, 0, 0, None)]
    )
    first["payload"]["turn_id"] = late["payload"]["turn_id"] = "first"
    del late["payload"]["turn_token_usage"], late["payload"]["thread_token_usage"]
    current["payload"]["turn_token_usage"] = _tokens(10, 1, writes=None)
    last["payload"]["turn_token_usage"] = _tokens(20, 2, writes=None)
    corrected = _token_event(START, 70, 7, writes=6)
    middle = [late, corrected] if late_first else [corrected, late]
    following = _token_event(START, 100, 10, cached_input_tokens=10, writes=6)
    tokens = _next_turn(scan_usage, tmp_path, first, [current, *middle, last], 20, 0, following)
    assert tokens["totalTokens"] == 110
    assert tokens["cachedInputTokens"] == 10
    assert tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("late", [None, "before", "after"])
@pytest.mark.parametrize(
    "writes, confirmed, reads, replay",
    [
        (writes, confirmed, reads, replay)
        for writes, confirmed in [(None, None), (None, 0), (0, None), (6, None), (10, None)]
        for reads, replay in [
            (0, "once"),
            (10, "once"),
            (10, "twice"),
            (10, "allowance"),
            (10, "repeat"),
            (10, "sparse"),
        ]
        if replay != "repeat" or writes != 0
    ]
    + [(None, None, 10, "correction"), (0, None, 10, "reasoning")],
)
def test_parent_replay_after_a_reset(scan_usage, tmp_path, late, writes, confirmed, reads, replay):
    first, second, third, delayed = _worker_cache_receipts(
        [(60, 0, 0, 0), (10, 0, writes, None), (10, 0, 0, None), (10, 0, 0, None)]
    )
    first["payload"]["turn_id"] = "first"
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(20, 2, writes=confirmed)
    second["payload"]["turn_token_usage"] = _tokens(10, 1, writes=None)
    third["payload"]["turn_token_usage"] = _tokens(20, 2, writes=None)

    reported = 10 if writes is None else writes
    reasoning = 1 if replay == "reasoning" else None
    receipts = [second, _token_event(START, 20, 2, writes=reported, reasoning=reasoning), third]
    copied_tail = [_allowance_event(START, 6)] if replay in ("allowance", "reasoning") else []
    if replay == "reasoning":
        # The copied parent omits reasoning. Only the worker reports an explicit zero.
        receipts.append(_token_event(START, 20, 2, reasoning=0))
    if replay in ("repeat", "sparse", "correction"):
        if replay == "correction":
            reported = 7
        receipts.append(_token_event(START, 20, 2, writes=None if replay == "sparse" else reported))
    receipts.append(_token_event(START, 20, 2))
    if replay == "twice":
        receipts.append(_token_event(START, 20, 2))
    if late:
        # This response is billable, but belongs to the previous turn.
        delayed["payload"]["turn_id"] = "first"
        del delayed["payload"]["thread_token_usage"]
        del delayed["payload"]["turn_token_usage"]
        receipts.insert(0 if late == "before" else len(receipts), delayed)

    # A worker correction takes precedence over a matching parent report.
    following = _token_event(
        START,
        30,
        3,
        cached_input_tokens=reads,
        writes=reported if confirmed is None else confirmed,
        reasoning=reasoning,
    )
    tokens = _next_turn(
        scan_usage, tmp_path, first, receipts, 20, 0, following, copied_tail=copied_tail
    )
    assert tokens["totalTokens"] == (110 if late else 99)
    assert tokens["cachedInputTokens"] == reads
    assert tokens["cacheWriteInputTokens"] == (writes or 0)
    assert tokens["reasoningOutputTokens"] == (reasoning or 0)
