"""Reconcile worker responses across gaps in cumulative thread reports."""

import pytest
from test_workbench_scan_usage import START, _token_event
from test_workbench_scan_usage import scan_usage as scan_usage
from test_workbench_scan_usage_snapshots import _read_worker_snapshots, _worker_cache_receipts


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
    parent = _token_event(START, 80, 8, reasoning=0)
    details = dict(cached_input_tokens=reads, writes=writes, reasoning=reasoning)
    receipts = [second, third]
    receipts[position:position] = [_token_event(START, 80, 8, **details), parent]
    events = [
        first,
        _token_event(START, 140, 14, reasoning=0),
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
    assert usage.tokens["cachedInputTokens"] == reads
    assert usage.tokens["cacheWriteInputTokens"] == writes
    assert usage.tokens["reasoningOutputTokens"] == (reasoning if receipt_only else 0)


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
    parent = _token_event(START, 80, 8, **copied)
    receipts = [second, third]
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
    assert usage.tokens["cachedInputTokens"] == reads
    assert usage.tokens["cacheWriteInputTokens"] == writes
    assert usage.tokens["reasoningOutputTokens"] == reasoning
