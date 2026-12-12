"""Reconcile token snapshots with response receipts across counter resets and resumes."""

from datetime import timedelta

import pytest
from test_workbench_scan_usage import (
    START,
    _measure_rollout,
    _response_event,
    _rollout,
    _task,
    _token_event,
    _tokens,
)
from test_workbench_scan_usage import (
    measure as measure,
)
from test_workbench_scan_usage import (
    scan_usage as scan_usage,
)
from workbench_test_support import usage_counts as _counts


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
@pytest.mark.parametrize(("reads", "writes"), [(None, 40), (41, None)])
def test_two_snapshots_can_lead_the_receipts_after_reset(
    measure, snapshot_first, final_receipt, reads, writes
):
    first, second, third, fourth = _equal_sized_receipts_after_reset()
    # The reset counter can explain 40 writes without r1's reads. With
    # 41 explicit reads, even the smaller write count of 20 cannot fit.
    snapshot = _token_event(START, 90, 9, cached_input_tokens=None, writes=60)
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 60, 6, cached_input_tokens=reads, writes=writes),
        *([snapshot, third] if snapshot_first else [third, snapshot]),
        *([fourth] if final_receipt else []),
        _task(START, "task_complete", "first"),
    )
    if final_receipt:
        assert usage.tokens == _counts(120, 25, 12, cache_write_input_tokens=60)
        assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 41 else set())
    else:
        assert usage.tokens == _counts(90, 25, 9, cache_write_input_tokens=40)
        assert usage.warnings == {"token_breakdown_unavailable"}


def test_reset_counter_can_reach_a_disputed_snapshot_in_two_steps(measure):
    first, second, _, _ = _equal_sized_receipts_after_reset()
    third = _response_event(START, "scan-parent", "r3", 10, 1, turn_id="first")
    fourth = _response_event(START, "scan-parent", "r4", 20, 2, turn_id="first")
    for receipt, inputs, total, writes in [(third, 10, 40, 30), (fourth, 20, 60, 40)]:
        receipt["payload"].update(
            usage=_tokens(inputs, inputs // 10, writes=10),
            turn_token_usage=_tokens(
                total + 30, total // 10 + 3, cached_input_tokens=25, writes=writes
            ),
            thread_token_usage=_tokens(total, total // 10, writes=writes),
        )
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 60, 6, cached_input_tokens=None, writes=40),
        third,
        fourth,
        _task(START, "task_complete", "first"),
    )
    assert not usage.warnings
    assert usage.tokens == _counts(90, 25, 9, cache_write_input_tokens=40)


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
@pytest.mark.parametrize("reset", [None, "snapshot", "thread"])
def test_final_continuation_validates_omitted_writes(measure, snapshot_first, reads, reset):
    receipt = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="first")
    receipt["payload"].update(
        usage=_tokens(30, 3, writes=3),
        turn_token_usage=_tokens(50, 5, writes=3),
        thread_token_usage=_tokens(30, 3, writes=3),
    )
    snapshot = _token_event(START, 50, 5, cached_input_tokens=reads, writes=None)
    following = []
    if reset == "snapshot":
        following.append(_token_event(START, 10, 1))
    elif reset == "thread":
        third = _response_event(
            START, "scan-parent", "r3", 10, 1, turn_id="first", turn_usage=(60, 6)
        )
        third["payload"]["thread_token_usage"] = _tokens(10, 1)
        following.append(third)
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first"),
        _task(START, "task_started", "first"),
        *([snapshot, receipt] if snapshot_first else [receipt, snapshot]),
        *following,
        _task(START, "task_complete", "first"),
    )
    assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 48 else set())
    inputs = 60 if reset == "thread" else 50
    assert usage.tokens == _counts(inputs, 0, inputs // 10, cache_write_input_tokens=3)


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
@pytest.mark.parametrize("later_match", [False, True])
def test_continuation_cache_conflict_survives_a_newer_snapshot(
    measure, snapshot_first, reads, later_match
):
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
    fourth = _response_event(
        START, "scan-parent", "r4", 20, 2, turn_id="first", turn_usage=(110, 11)
    )
    fourth["payload"]["thread_token_usage"] = _tokens(90, 9, writes=None)
    legacy_turn = [
        _task(START, "task_started", "second"),
        _token_event(START, 120, 12, writes=3),
        _task(START, "task_complete", "second"),
    ]
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 50, 5, cached_input_tokens=reads, writes=None),
        *([snapshot, third] if snapshot_first else [third, snapshot]),
        *([fourth] if later_match else []),
        _task(START, "task_complete", "first"),
        *(legacy_turn if later_match else []),
    )
    # Three known writes leave room for at most 47 reads in the earlier snapshot.
    assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 48 else set())
    inputs = 120 if later_match else 90
    assert usage.tokens == {
        **_counts(inputs, 0, inputs // 10, cache_write_input_tokens=3),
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


@pytest.mark.parametrize("order", ["before", "after", "missing"])
def test_thread_counter_drop_across_completed_turns(measure, order):
    second = _response_event(START, "scan-parent", "r2", 30, 3, turn_id="second")
    snapshot = _token_event(START, 30, 3)
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 60, 6, turn_id="first"),
        _token_event(START, 60, 6),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        *([snapshot] if order == "before" else []),
        second,
        *([snapshot] if order == "after" else []),
        _task(START, "task_complete", "second"),
        _task(START, "task_started", "legacy"),
        _token_event(START, 40, 4),
        _task(START, "task_complete", "legacy"),
    )
    assert usage.tokens == _counts(100, 0, 10)
    assert not usage.warnings


@pytest.mark.parametrize("receipts_before_snapshot", [0, 1, 2])
def test_leading_snapshot_can_include_two_receipts_after_a_thread_reset(
    measure, receipts_before_snapshot
):
    receipts = [
        _response_event(START, "scan-parent", "r2", 30, 3, turn_id="second"),
        _response_event(START, "scan-parent", "r3", 20, 2, turn_id="second", turn_usage=(50, 5)),
    ]
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "r1", 60, 6, turn_id="first"),
        _token_event(START, 60, 6),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 90, 9),
        *receipts[:receipts_before_snapshot],
        _token_event(START, 110, 11),
        *receipts[receipts_before_snapshot:],
        _task(START, "task_complete", "second"),
        _task(START, "task_started", "legacy"),
        _token_event(START, 120, 12),
        _task(START, "task_complete", "legacy"),
    )
    assert usage.tokens == _counts(120, 0, 12)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("snapshot_input", [50, 80, 1100])
def test_worker_resumes_twice_before_the_next_snapshot(
    scan_usage, tmp_path, snapshot_first, snapshot_input
):
    second = _response_event(START, "scan-worker", "r2", 30, 3, turn_usage=(50, 5))
    second["payload"]["thread_token_usage"] = _tokens(30, 3)
    third = _response_event(START, "scan-worker", "r3", 50, 5, turn_usage=(100, 10))
    third["payload"]["thread_token_usage"] = _tokens(50, 5)
    snapshot = _token_event(START, snapshot_input, snapshot_input // 10)
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            _response_event(START, "scan-worker", "r1", 20, 2),
            _token_event(START, 1020, 102),
            _task(START, "task_started", "turn-scan-worker"),
            second,
            _task(START, "task_started", "turn-scan-worker"),
            *([snapshot, third] if snapshot_first else [third, snapshot]),
            _task(START, "task_complete", "turn-scan-worker"),
            _task(START, "task_started", "legacy"),
            _token_event(START, snapshot_input + 10, snapshot_input // 10 + 1),
            _task(START, "task_complete", "legacy"),
        ],
        parent_thread_id="scan-parent",
        copied_events=[_token_event(START, 1000, 100)],
    )
    usage = _measure_rollout(
        scan_usage, worker, START, START, thread_id="scan-worker", parent_id="scan-parent"
    )
    assert usage.tokens == _counts(110, 0, 11)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("reads", [30, 31])
def test_disputed_snapshot_carries_its_writes_into_the_next_reset_total(
    measure, snapshot_first, reads
):
    first, second, _, _ = _equal_sized_receipts_after_reset()
    third = _response_event(START, "scan-parent", "r3", 10, 1, turn_id="first")
    fourth = _response_event(START, "scan-parent", "r4", 20, 2, turn_id="first")
    fifth = _response_event(START, "scan-parent", "r5", 10, 1, turn_id="first")
    for receipt, inputs, total, writes, subtotal in [
        (third, 10, 40, 10, 30),
        (fourth, 20, 60, None, None),
        (fifth, 10, 70, 0, None),
    ]:
        receipt["payload"].update(
            usage=_tokens(inputs, inputs // 10, writes=writes),
            turn_token_usage=_tokens(
                total + 30, total // 10 + 3, cached_input_tokens=25, writes=subtotal
            ),
            thread_token_usage=_tokens(total, total // 10, writes=subtotal),
        )
    snapshot = _token_event(START, 70, 7, cached_input_tokens=reads, writes=None)
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 60, 6, cached_input_tokens=None, writes=40),
        third,
        *([snapshot, fourth, fifth] if snapshot_first else [fourth, fifth, snapshot]),
        _task(START, "task_complete", "first"),
    )
    assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 31 else set())
    assert usage.tokens["cacheWriteInputTokens"] == 30
    assert usage.tokens["cacheWriteInputTokensReported"] is False


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("reads", [47, 48])
def test_pending_snapshot_uses_writes_from_the_matching_thread_total(
    measure, snapshot_first, reads
):
    first = _response_event(START, "scan-parent", "r1", 20, 2, turn_id="first")
    for key in ("usage", "turn_token_usage", "thread_token_usage"):
        first["payload"][key] = _tokens(20, 2, writes=3)
    receipts = []
    for index, writes in enumerate((None, None, 3, 3), start=2):
        total = 10 * (index + 1)
        inputs = 30 if index == 2 else 10
        receipt = _response_event(
            START, "scan-parent", f"r{index}", inputs, inputs // 10, turn_id="first"
        )
        receipt["payload"].update(
            usage=_tokens(inputs, inputs // 10, writes=None if index == 2 else 0),
            turn_token_usage=_tokens(total + 20, total // 10 + 2, writes=None),
            thread_token_usage=_tokens(total, total // 10, writes=writes),
        )
        receipts.append(receipt)
    second, third, fourth, fifth = receipts
    snapshot = _token_event(START, 60, 6, cached_input_tokens=None, writes=3)
    usage = measure(
        _task(START, "task_started", "first"),
        first,
        _task(START, "task_started", "first"),
        second,
        _token_event(START, 50, 5, cached_input_tokens=reads, writes=None),
        third,
        *([snapshot, fourth] if snapshot_first else [fourth, snapshot]),
        fifth,
        _task(START, "task_complete", "first"),
    )
    assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 48 else set())
    assert usage.tokens["totalTokens"] == 88


@pytest.mark.parametrize("leading", [False, True])
def test_later_snapshot_confirms_reset_after_a_continuation_match(measure, leading):
    receipts = [
        _response_event(
            START,
            "scan-parent",
            f"b{index}",
            amount,
            amount // 10,
            turn_id="second",
            turn_usage=(total, total // 10),
        )
        for index, (amount, total) in enumerate([(30, 30), (20, 50), (60, 110), (10, 120)])
    ]
    confirmation = _token_event(START, 120, 12)
    usage = measure(
        _task(START, "task_started", "first"),
        _response_event(START, "scan-parent", "a", 60, 6, turn_id="first"),
        _token_event(START, 60, 6),
        _task(START, "task_complete", "first"),
        _task(START, "task_started", "second"),
        _token_event(START, 110, 11),
        *receipts[:3],
        *([confirmation, receipts[3]] if leading else [receipts[3], confirmation]),
        _task(START, "task_complete", "second"),
        _task(START, "task_started", "legacy"),
        _token_event(START, 130, 13),
        _task(START, "task_complete", "legacy"),
    )
    assert usage.tokens == _counts(190, 0, 19)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("next_turn", [False, True])
def test_resumed_worker_can_confirm_cache_counts_with_the_following_receipt(
    scan_usage, tmp_path, snapshot_first, next_turn
):
    second = _response_event(START, "scan-worker", "r2", 30, 3, cached_input_tokens=25)
    second["payload"]["turn_token_usage"] = _tokens(50, 5, cached_input_tokens=25)
    third = _response_event(START, "scan-worker", "r3", 50, 5)
    third["payload"].update(
        usage=_tokens(50, 5, writes=40),
        thread_token_usage=_tokens(50, 5, writes=40),
        turn_token_usage=_tokens(100, 10, cached_input_tokens=25, writes=40),
    )
    fourth = _response_event(START, "scan-worker", "r4", 30, 3)
    fourth["payload"].update(
        usage=_tokens(30, 3, writes=20),
        thread_token_usage=_tokens(80, 8, writes=60),
        turn_token_usage=_tokens(130, 13, cached_input_tokens=25, writes=60),
    )
    # This can only cover r3 + r4. The reads from r2 and 60 writes cannot fit.
    snapshot = _token_event(START, 80, 8, cached_input_tokens=None, writes=60)
    following = []
    if next_turn:
        fifth = _response_event(START, "scan-worker", "r5", 30, 3)
        fifth["payload"].update(
            usage=_tokens(30, 3, writes=0),
            thread_token_usage=_tokens(110, 11, writes=60),
            turn_token_usage=_tokens(160, 16, cached_input_tokens=25, writes=60),
        )
        following = [_token_event(START, 110, 11, writes=60), fifth]
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            _response_event(START, "scan-worker", "r1", 20, 2),
            _token_event(START, 1020, 102),
            _task(START, "task_started", "turn-scan-worker"),
            second,
            _task(START, "task_started", "turn-scan-worker"),
            *([snapshot, third] if snapshot_first else [third, snapshot]),
            fourth,
            *following,
            _task(START, "task_complete", "turn-scan-worker"),
            *(
                [_task(START, "task_started", "legacy"), _token_event(START, 120, 12, writes=60)]
                if next_turn
                else []
            ),
        ],
        parent_thread_id="scan-parent",
        copied_events=[_token_event(START, 1000, 100)],
    )
    usage = _measure_rollout(
        scan_usage, worker, START, START, thread_id="scan-worker", parent_id="scan-parent"
    )
    inputs = 170 if next_turn else 130
    assert usage.tokens == _counts(inputs, 25, inputs // 10, cache_write_input_tokens=60)
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("writes", [None, 0])
def test_worker_keeps_the_prefix_when_reset_writes_cannot_fit(
    scan_usage, tmp_path, snapshot_first, writes
):
    first = _response_event(START, "scan-worker", "first", 20, 2)
    second = _response_event(START, "scan-worker", "second", 30, 3)
    second["payload"].update(
        usage=_tokens(30, 3, writes=30),
        thread_token_usage=_tokens(50, 5, writes=30),
        turn_token_usage=_tokens(50, 5, writes=30),
    )
    # With the prefix, the snapshot covers the first receipt. Adding the
    # second receipt's 30 writes to 25 reads would exceed its 50 inputs.
    snapshot = _token_event(START, 50, 5, cached_input_tokens=25, writes=writes)
    worker = _rollout(
        tmp_path,
        "scan-worker",
        [
            *([snapshot, first] if snapshot_first else [first, snapshot]),
            second,
            _task(START, "task_complete", "turn-scan-worker"),
            _task(START, "task_started", "legacy"),
            _token_event(START, 90, 9, cached_input_tokens=25, writes=30),
        ],
        parent_thread_id="scan-parent",
        copied_events=[_token_event(START, 30, 3, cached_input_tokens=25)],
    )
    usage = _measure_rollout(
        scan_usage, worker, START, START, thread_id="scan-worker", parent_id="scan-parent"
    )
    assert usage.tokens == _counts(60, 0, 6, cache_write_input_tokens=30)
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("next_turn", ["legacy", "turn-scan-worker"])
def test_worker_reset_can_explain_an_early_snapshot_that_excludes_the_parent(
    scan_usage, tmp_path, position, next_turn
):
    usage = _worker_cache_reset(scan_usage, tmp_path, position, next_turn)
    assert usage.tokens == _counts(60, 15, 6, cache_write_input_tokens=30)
    assert not usage.warnings


@pytest.mark.parametrize("reads", [20, 21])
@pytest.mark.parametrize("position", [0, 1, 2])
def test_worker_snapshot_checks_missing_reads_against_the_thread_total(
    scan_usage, tmp_path, reads, position
):
    usage = _worker_cache_reset(scan_usage, tmp_path, position, thread_reads=reads)
    assert usage.warnings == ({"token_breakdown_unavailable"} if reads == 21 else set())
    # Thread totals constrain the snapshot, but only the first receipt reports reads.
    assert usage.tokens["totalTokens"] == 55
    assert usage.tokens["cachedInputTokens"] == 15
    assert usage.tokens["cacheWriteInputTokensReported"] is False


@pytest.mark.parametrize("position", [0, 1, 2])
def test_worker_reset_advances_before_a_later_receipt(scan_usage, tmp_path, position):
    first, second = _sparse_worker_responses(20)
    third = _response_event(START, "scan-worker", "third", 10, 1)
    third["payload"].update(
        thread_token_usage=_tokens(60, 6, cached_input_tokens=20, writes=None),
        turn_token_usage=_tokens(60, 6, cached_input_tokens=None, writes=None),
    )
    events = [first, second, third]
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=None, writes=25))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, cached_input_tokens=30),
        events,
        turn="legacy",
        following=_token_event(START, 70, 7, cached_input_tokens=20, writes=25),
    )
    assert usage.tokens["totalTokens"] == 77
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2])
def test_worker_snapshot_can_still_include_the_parent(scan_usage, tmp_path, position):
    events = _sparse_worker_responses(21)
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=None, writes=30))
    # The worker alone would need 51 inputs. The parent and first receipt
    # have only 15 reads, so their 30 writes still fit.
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, writes=30),
        events,
    )
    assert usage.tokens["totalTokens"] == 55
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("parent_inputs", [30, 40])
def test_worker_reset_drops_the_parents_unclassified_input(
    scan_usage, tmp_path, position, parent_inputs
):
    events = _worker_responses()
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=None, writes=30))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(
            START, parent_inputs, parent_inputs // 10, cached_input_tokens=20, writes=None
        ),
        events,
        turn="turn-scan-worker",
        following=_token_event(START, 60, 6, cached_input_tokens=15, writes=40),
    )
    assert usage.tokens == _counts(60, 15, 6, cache_write_input_tokens=40)
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2])
def test_missing_reads_on_an_earlier_receipt_still_need_the_thread_total(
    scan_usage, tmp_path, position
):
    first, second = _sparse_worker_responses(21)
    first["payload"].update(
        usage=_tokens(20, 2, cached_input_tokens=None, writes=None),
        thread_token_usage=_tokens(20, 2, cached_input_tokens=20, writes=None),
        turn_token_usage=_tokens(20, 2, cached_input_tokens=None, writes=None),
    )
    second["payload"]["usage"] = _tokens(30, 3, cached_input_tokens=1, writes=None)
    events = [first, second]
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=None, writes=30))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, cached_input_tokens=25),
        events,
    )
    assert usage.warnings == {"token_breakdown_unavailable"}
    assert usage.tokens["cachedInputTokens"] == 1


@pytest.mark.parametrize("position", [0, 1, 2])
def test_worker_checks_omitted_writes_before_retaining_the_parent(scan_usage, tmp_path, position):
    first, second = _worker_responses()
    first["payload"].update(
        usage=_tokens(20, 2, writes=None),
        thread_token_usage=_tokens(20, 2, writes=12),
        turn_token_usage=_tokens(20, 2, writes=None),
    )
    second["payload"].update(
        usage=_tokens(30, 3, writes=None),
        thread_token_usage=_tokens(50, 5, writes=15),
        turn_token_usage=_tokens(50, 5, writes=None),
    )
    events = [first, second]
    # The parent's ten writes plus the first twelve cannot fit alongside
    # thirty reads. The worker's fifteen writes can.
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=30, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, writes=10),
        events,
        turn="legacy",
        following=_token_event(START, 60, 6, cached_input_tokens=30, writes=15),
    )
    assert usage.tokens["totalTokens"] == 66
    assert usage.tokens["cacheWriteInputTokens"] == 0
    assert not usage.warnings


@pytest.mark.parametrize("copies", [1, 2])
def test_late_worker_snapshot_keeps_newer_receipts(scan_usage, tmp_path, copies):
    events = _sparse_worker_responses(21)
    events.extend([_token_event(START, 50, 5, cached_input_tokens=None, writes=30)] * copies)
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3),
        events,
        turn="legacy",
        following=_token_event(START, 90, 9, cached_input_tokens=21, writes=35),
    )
    assert usage.tokens["totalTokens"] == 66
    assert usage.tokens["cacheWriteInputTokens"] == 5
    assert not usage.warnings


def _worker_responses():
    first = _response_event(START, "scan-worker", "first", 20, 2, cached_input_tokens=15)
    second = _response_event(START, "scan-worker", "second", 30, 3)
    total = _tokens(50, 5, cached_input_tokens=15, writes=30)
    second["payload"].update(
        usage=_tokens(30, 3, writes=30),
        thread_token_usage=total,
        turn_token_usage=total,
    )
    return [first, second]


def _sparse_worker_responses(thread_reads):
    first, second = _worker_responses()
    second["payload"].update(
        usage=_tokens(30, 3, cached_input_tokens=None, writes=None),
        thread_token_usage=_tokens(50, 5, cached_input_tokens=thread_reads, writes=None),
        turn_token_usage=_tokens(50, 5, cached_input_tokens=None, writes=None),
    )
    return [first, second]


def _worker_cache_reset(scan_usage, tmp_path, position, next_turn=None, thread_reads=None):
    events = _worker_responses() if thread_reads is None else _sparse_worker_responses(thread_reads)
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=None, writes=30))
    return _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, cached_input_tokens=15),
        events,
        turn=next_turn,
        following=_token_event(START, 60, 6, cached_input_tokens=15, writes=30),
    )


def _read_worker_snapshots(scan_usage, tmp_path, parent, events, *, turn=None, following=None):
    events.append(_task(START, "task_complete", "turn-scan-worker"))
    if turn is not None:
        events.extend(
            [_task(START, "task_started", turn), following, _task(START, "task_complete", turn)]
        )
    worker = _rollout(
        tmp_path,
        "scan-worker",
        events,
        parent_thread_id="scan-parent",
        copied_events=[parent],
    )
    return _measure_rollout(
        scan_usage, worker, START, START, thread_id="scan-worker", parent_id="scan-parent"
    )


@pytest.mark.parametrize("position", [0, 1, 2])
def test_later_thread_total_can_fill_an_earlier_receipts_writes(scan_usage, tmp_path, position):
    first, second = _worker_responses()
    first["payload"].update(
        usage=_tokens(20, 2, writes=None),
        thread_token_usage=_tokens(20, 2, writes=None),
        turn_token_usage=_tokens(20, 2, writes=None),
    )
    second["payload"].update(
        usage=_tokens(30, 3, writes=3),
        thread_token_usage=_tokens(50, 5, writes=15),
        turn_token_usage=_tokens(50, 5, writes=None),
    )
    # Twelve writes belong to the first response. They cannot fit alongside
    # the parent's ten writes and the snapshot's thirty reads.
    events = [first, second]
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=30, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, writes=10),
        events,
        turn="legacy",
        following=_token_event(START, 60, 6, cached_input_tokens=30, writes=15),
    )
    assert usage.tokens["totalTokens"] == 66
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert not usage.warnings


def test_late_cache_correction_reaches_the_next_snapshot_once(scan_usage, tmp_path):
    events = []
    for index, size in enumerate((20, 30, 30)):
        total = 20 + 30 * index
        response = _response_event(
            START, "scan-worker", str(index), size, size // 10, cached_input_tokens=size
        )
        cumulative = _tokens(total, total // 10, cached_input_tokens=total)
        response["payload"].update(thread_token_usage=cumulative, turn_token_usage=cumulative)
        events.append(response)
        if index:
            events.append(
                _token_event(START, total, total // 10, cached_input_tokens=None, writes=20)
            )
    events.append(_token_event(START, 110, 11, cached_input_tokens=80, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, writes=None),
        events,
    )
    assert usage.tokens == _counts(80, 80, 8)
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2, 3])
@pytest.mark.parametrize("intervening", [False, True])
@pytest.mark.parametrize("first_report", [1, 2, 3])
def test_thread_and_snapshot_can_supply_the_same_missing_reads(
    scan_usage, tmp_path, position, first_report, intervening
):
    events = []
    sizes = [20, 30, 10]
    if first_report == 3:
        sizes.append(10)
    total = 0
    for index, size in enumerate(sizes):
        total += size
        writes = total - 20
        response = _response_event(START, "scan-worker", str(index), size, size // 10)
        response["payload"].update(
            usage=_tokens(
                size,
                size // 10,
                # The second receipt has no room for any delayed reads.
                cached_input_tokens=None if index == 0 or (first_report == 3 and index == 1) else 0,
                writes=size if index else 0,
            ),
            thread_token_usage=_tokens(
                total,
                total // 10,
                cached_input_tokens=20 if index >= first_report else None,
                writes=writes,
            ),
            turn_token_usage=_tokens(total, total // 10, cached_input_tokens=None, writes=writes),
        )
        events.append(response)
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=25, writes=None))
    if intervening and position <= 2:
        events.insert(3, _token_event(START, 80, 8, cached_input_tokens=None, writes=40))
    events.append(
        _token_event(
            START,
            total + 30,
            total // 10 + 3,
            cached_input_tokens=25 if intervening else None,
            writes=total - 10,
        )
    )
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, cached_input_tokens=5, writes=10),
        events,
    )
    assert usage.tokens == _counts(total, 0, total // 10, cache_write_input_tokens=total - 20)
    assert not usage.warnings


@pytest.mark.parametrize("thread_reset", [False, True])
def test_restart_carries_writes_without_treating_them_as_a_report(
    scan_usage, tmp_path, thread_reset
):
    events = []
    parent_inputs = 10 if thread_reset else 30
    prefix = 10 if thread_reset else 0
    if thread_reset:
        events.extend(
            [
                _response_event(START, "scan-worker", "before", 10, 1),
                _token_event(START, 20, 2, writes=None),
            ]
        )
    restart = _task(START, "task_started", "turn-scan-worker")
    for index, (size, reads, total, cached, writes) in enumerate(
        [
            (20, 8, 20, 8, None),
            (30, 27, 50, 35, 3),
            (30 - prefix, 25 - prefix, 80 - prefix, 60 - prefix, 0),
        ]
    ):
        if index == (0 if thread_reset else 1):
            events.append(restart)
        response = _response_event(START, "scan-worker", str(index), size, size // 10)
        response["payload"].update(
            usage=_tokens(size, size // 10, cached_input_tokens=reads, writes=writes),
            thread_token_usage=_tokens(
                total, total // 10, cached_input_tokens=cached, writes=15 if index else None
            ),
            turn_token_usage=_tokens(
                total + prefix, (total + prefix) // 10, cached_input_tokens=cached, writes=None
            ),
        )
        events.append(response)
        if index == 1:
            events.append(
                _token_event(
                    START,
                    80 - prefix,
                    (80 - prefix) // 10,
                    cached_input_tokens=60 - prefix,
                    writes=None,
                )
            )
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, parent_inputs, parent_inputs // 10, writes=10),
        events,
        turn="legacy",
        following=_token_event(
            START, 90 - prefix, (90 - prefix) // 10, cached_input_tokens=60 - prefix, writes=15
        ),
    )
    assert usage.tokens["totalTokens"] == 99
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2, 3])
def test_a_delayed_write_count_rechecks_the_original_snapshot(scan_usage, tmp_path, position):
    events = []
    for index, (size, total) in enumerate(((20, 20), (10, 30), (20, 50))):
        response = _response_event(START, "scan-worker", str(index), size, size // 10)
        response["payload"].update(
            usage=_tokens(size, size // 10, writes=(None, 0, 3)[index]),
            thread_token_usage=_tokens(total, total // 10, writes=15 if index == 2 else None),
            turn_token_usage=_tokens(total, total // 10, writes=None),
        )
        events.append(response)
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=30, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 30, 3, writes=10),
        events,
        turn="legacy",
        following=_token_event(START, 60, 6, cached_input_tokens=30, writes=15),
    )
    assert usage.tokens["totalTokens"] == 66
    assert not usage.warnings


def _worker_cache_receipts(rows, *, prior_inputs=0, prior_reads=0):
    inputs = reads = 0
    for index, (size, cached, writes, thread_writes) in enumerate(rows):
        inputs += size
        reads += cached
        turn_inputs = prior_inputs + inputs
        response = _response_event(START, "scan-worker", str(index), size, size // 10)
        response["payload"].update(
            usage=_tokens(size, size // 10, cached_input_tokens=cached, writes=writes),
            thread_token_usage=_tokens(
                inputs, inputs // 10, cached_input_tokens=reads, writes=thread_writes
            ),
            turn_token_usage=_tokens(
                turn_inputs, turn_inputs // 10, cached_input_tokens=prior_reads + reads, writes=None
            ),
        )
        yield response


def test_restart_keeps_the_new_threads_explicit_snapshot(scan_usage, tmp_path):
    first, second = _worker_cache_receipts(
        [(20, 8, None, None), (30, 27, 3, 15)], prior_inputs=30, prior_reads=25
    )
    events = [
        _response_event(START, "scan-worker", "before", 30, 3, cached_input_tokens=25),
        _token_event(START, 40, 4, cached_input_tokens=25, writes=10),
        _task(START, "task_started", "turn-scan-worker"),
        first,
        _token_event(START, 60, 6, cached_input_tokens=33, writes=22),
        second,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 10, 1, writes=10),
        events,
        turn="legacy",
        following=_token_event(START, 100, 10, cached_input_tokens=60, writes=25),
    )
    # Only the second response reports writes. The legacy turn adds none.
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert usage.tokens["totalTokens"] == 99
    assert not usage.warnings


def test_late_writes_can_confirm_a_worker_before_the_latest_receipt(scan_usage, tmp_path):
    first, second, third = _worker_cache_receipts(
        [(20, 8, None, None), (30, 22, 3, None), (10, 0, 0, 15)]
    )
    # The thread only confirms the 50-input snapshot on its next response.
    events = [first, _token_event(START, 50, 5, cached_input_tokens=30, writes=None), second, third]
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, _token_event(START, 30, 3, writes=10), events
    )
    assert usage.tokens["totalTokens"] == 66
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert not usage.warnings


def test_restart_can_report_writes_missing_from_the_first_response(scan_usage, tmp_path):
    events = [
        _response_event(START, "scan-worker", "before", 10, 1),
        _token_event(START, 20, 2, writes=10),
        _task(START, "task_started", "turn-scan-worker"),
        *_worker_cache_receipts([(20, 8, None, 12), (30, 27, 3, 15)], prior_inputs=10),
        _token_event(START, 70, 7, cached_input_tokens=35, writes=None),
    ]
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, _token_event(START, 10, 1, writes=10), events
    )
    assert usage.tokens["totalTokens"] == 66
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert not usage.warnings


def test_both_counters_share_one_write_correction(scan_usage, tmp_path):
    first, second, third = _worker_cache_receipts(
        [(20, 11, None, None), (10, 0, 10, None), (10, 10, 0, 18)]
    )
    events = [
        first,
        _token_event(START, 30, 3, cached_input_tokens=11, writes=None),
        second,
        _token_event(START, 40, 4, cached_input_tokens=21, writes=None),
        third,
    ]
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, _token_event(START, 10, 1, writes=10), events
    )
    assert usage.tokens["totalTokens"] == 44
    assert usage.tokens["cacheWriteInputTokens"] == 10
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2])
def test_a_late_total_must_still_fit_a_confirmed_worker_snapshot(scan_usage, tmp_path, position):
    events = list(_worker_cache_receipts([(20, 8, None, None), (30, 22, 3, None), (10, 0, 0, 21)]))
    # The parent's 30 writes cannot fit. Neither can the worker's 21,
    # even though the last response gives the thread enough room.
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=30, writes=None))
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, _token_event(START, 30, 3, writes=30), events
    )
    assert "token_breakdown_unavailable" in usage.warnings


@pytest.mark.parametrize("snapshot_first", [False, True])
def test_later_worker_snapshot_can_already_include_the_missing_writes(
    scan_usage, tmp_path, snapshot_first
):
    first, second, third, fourth = _worker_cache_receipts(
        [(20, 8, None, None), (30, 22, 3, None), (10, 10, 0, None), (10, 0, 0, 15)]
    )
    # The first snapshot excludes the parent. The next one already has
    # the twelve missing writes that the thread confirms on response four.
    explicit = _token_event(START, 60, 6, cached_input_tokens=40, writes=15)
    events = [
        first,
        second,
        _token_event(START, 50, 5, cached_input_tokens=30, writes=None),
        *([explicit, third] if snapshot_first else [third, explicit]),
        fourth,
        _token_event(START, 70, 7, cached_input_tokens=40, writes=None),
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4, writes=10),
        events,
        turn="legacy",
        following=_token_event(START, 80, 8, cached_input_tokens=40, writes=15),
    )
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert usage.tokens["totalTokens"] == 88
    assert not usage.warnings


def test_a_leading_worker_snapshot_does_not_inherit_parent_writes(scan_usage, tmp_path):
    events = list(
        _worker_cache_receipts(
            [
                (20, 8, None, None),
                (30, 22, 3, None),
                (10, 0, 0, None),
                (10, 0, 0, None),
                (10, 0, 0, None),
                (10, 0, 0, 15),
            ]
        )
    )
    # Fifty inputs can only describe the first two worker responses.
    # Including the parent would take at least sixty.
    events.insert(1, _token_event(START, 50, 5, cached_input_tokens=30, writes=None))
    events.insert(4, _token_event(START, 60, 6, cached_input_tokens=30, writes=15))
    events.append(_token_event(START, 90, 9, cached_input_tokens=30, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4, writes=10),
        events,
        turn="legacy",
        following=_token_event(START, 100, 10, cached_input_tokens=30, writes=15),
    )
    assert usage.tokens["totalTokens"] == 110
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert not usage.warnings


@pytest.mark.parametrize("position", [2, 3, 4])
def test_worker_total_can_fall_between_two_parent_totals(scan_usage, tmp_path, position):
    events = list(_worker_cache_receipts([(size, 0, 0, 0) for size in (20, 30, 20, 20)]))
    # The parent plus one response would have 60 inputs, and two would
    # have 90. Only the worker can explain the intermediate 70.
    events.insert(position, _token_event(START, 70, 7))
    events.append(_token_event(START, 90, 9))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4),
        events,
        turn="legacy",
        following=_token_event(START, 100, 10),
    )
    assert usage.tokens["totalTokens"] == 110
    assert not usage.warnings


@pytest.mark.parametrize("repeat_first", [True, False])
def test_sparse_repeat_keeps_the_workers_own_write_count(scan_usage, tmp_path, repeat_first):
    first, second = _worker_cache_receipts([(20, 8, None, None), (30, 22, 3, None)])
    events = [first, _token_event(START, 50, 5, cached_input_tokens=30, writes=15), second]
    events.insert(
        2 if repeat_first else 3, _token_event(START, 50, 5, cached_input_tokens=30, writes=None)
    )
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4, writes=10),
        events,
        turn="legacy",
        following=_token_event(START, 70, 7, cached_input_tokens=30, writes=15),
    )
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert usage.tokens["totalTokens"] == 77
    assert not usage.warnings


@pytest.mark.parametrize("snapshot_first", [True, False])
@pytest.mark.parametrize("position", [0, 1, 2])
def test_sparse_extension_keeps_confirmed_worker_reads(
    scan_usage, tmp_path, snapshot_first, position
):
    events = []
    for index, (size, total) in enumerate(((20, 20), (30, 50), (10, 60))):
        response = _response_event(START, "scan-worker", str(index), size, size // 10)
        cumulative = _tokens(total, total // 10, cached_input_tokens=None)
        response["payload"].update(
            usage=_tokens(size, size // 10, cached_input_tokens=0 if index else None),
            thread_token_usage=cumulative,
            turn_token_usage=cumulative,
        )
        events.append(response)
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=20))
    events.insert(3 if snapshot_first else 4, _token_event(START, 60, 6, cached_input_tokens=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4, cached_input_tokens=40),
        events,
        turn="legacy",
        following=_token_event(START, 70, 7, cached_input_tokens=20),
    )
    # The worker snapshot already covered all 20 reads before the legacy turn.
    assert usage.tokens["cachedInputTokens"] == 0
    assert usage.tokens["totalTokens"] == 77
    assert not usage.warnings


@pytest.mark.parametrize("position", [1, 2, 3])
def test_equal_totals_can_have_different_input_and_output_counts(scan_usage, tmp_path, position):
    events = []
    for index, (inputs, outputs, total_in, total_out) in enumerate(
        [(20, 2, 20, 2), (39, 5, 59, 7), (40, 4, 99, 11)]
    ):
        response = _response_event(START, "scan-worker", str(index), inputs, outputs)
        cumulative = _tokens(total_in, total_out)
        response["payload"].update(thread_token_usage=cumulative, turn_token_usage=cumulative)
        events.append(response)
    # The parent plus the first response has the same 66 tokens, split 60/6.
    events.insert(position, _token_event(START, 59, 7))
    events.append(_token_event(START, 99, 11))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4),
        events,
        turn="legacy",
        following=_token_event(START, 109, 12),
    )
    assert usage.tokens["totalTokens"] == 121
    assert not usage.warnings


@pytest.mark.parametrize("position", [3, 4])
def test_worker_keeps_its_cache_count_when_a_later_snapshot_rules_out_the_parent(
    scan_usage, tmp_path, position
):
    events = list(_worker_cache_receipts([(20, 0, None, None), (40, 0, 3, None), (10, 0, 0, None)]))
    events.insert(2, _token_event(START, 60, 6, writes=15))
    events.insert(position, _token_event(START, 70, 7, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4),
        events,
        turn="legacy",
        following=_token_event(START, 80, 8, writes=15),
    )
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert usage.tokens["totalTokens"] == 88
    assert not usage.warnings


@pytest.mark.parametrize("position", [3, 4])
def test_worker_can_report_missing_writes_after_the_parent_is_excluded(
    scan_usage, tmp_path, position
):
    events = list(
        _worker_cache_receipts(
            [(20, 20, 0, 0), (30, 30, 0, 0), (20, 5, None, None), (10, 5, 0, 15)]
        )
    )
    events.insert(1, _token_event(START, 50, 5, cached_input_tokens=50))
    events.insert(position, _token_event(START, 70, 7, cached_input_tokens=55, writes=15))
    events.append(_token_event(START, 80, 8, cached_input_tokens=60, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4, cached_input_tokens=40),
        events,
    )
    assert usage.tokens["totalTokens"] == 88
    assert not usage.warnings


@pytest.mark.parametrize("writes", [10, 15])
def test_repeated_worker_snapshots_must_fit_the_same_input_total(scan_usage, tmp_path, writes):
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 10, 1, cached_input_tokens=10),
        [
            _token_event(START, 50, 5, cached_input_tokens=40, writes=None),
            _token_event(START, 50, 5, cached_input_tokens=None, writes=writes),
        ],
    )
    if writes == 15:
        assert "token_breakdown_unavailable" in usage.warnings
    else:
        assert usage.tokens["cacheWriteInputTokens"] == 10
        assert not usage.warnings


@pytest.mark.parametrize("first, second", [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3)])
def test_first_worker_snapshot_can_precede_its_receipt(scan_usage, tmp_path, first, second):
    events = list(_worker_cache_receipts([(60, 0, 0, 0), (40, 0, 0, 0)]))
    events.insert(first, _token_event(START, 60, 6))
    events.insert(second, _token_event(START, 100, 10))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4),
        events,
        turn="legacy",
        following=_token_event(START, 110, 11),
    )
    assert usage.tokens["totalTokens"] == 121
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2])
def test_copied_parent_can_repeat_without_any_worker_tokens(scan_usage, tmp_path, position):
    parent = _token_event(START, 20, 2, cached_input_tokens=20, writes=None)
    events = list(_worker_cache_receipts([(20, 0, 20, 20), (10, 0, 0, 20)]))
    events.insert(position, parent)
    events.append(_token_event(START, 50, 5, cached_input_tokens=20, writes=20))
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert usage.tokens["totalTokens"] == 33
    assert usage.tokens["cacheWriteInputTokens"] == 20
    assert not usage.warnings


@pytest.mark.parametrize("position", [2, 3, 4])
@pytest.mark.parametrize("extra", [0, 5])
def test_late_writes_at_the_start_of_another_gap_count_once(scan_usage, tmp_path, position, extra):
    events = list(
        _worker_cache_receipts(
            [(20, 0, None, None), (30, 30, 0, None), (10, 5, None, None), (10, 10, 0, 15 + extra)]
        )
    )
    events.insert(position, _token_event(START, 50, 5, cached_input_tokens=30, writes=15))
    events.append(_token_event(START, 70, 7, cached_input_tokens=45, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4),
        events,
        turn="legacy",
        following=_token_event(START, 80, 8, cached_input_tokens=45, writes=15 + extra),
    )
    assert usage.tokens["totalTokens"] == 88
    assert usage.tokens["cacheWriteInputTokens"] == 0
    assert not usage.warnings


@pytest.mark.parametrize("position", [4, 5])
def test_rejecting_the_parent_keeps_the_earlier_write_correction(scan_usage, tmp_path, position):
    events = list(
        _worker_cache_receipts(
            [(20, 0, None, None), (40, 0, 3, None), (10, 0, 0, None), (10, 0, 0, 15)]
        )
    )
    events.insert(2, _token_event(START, 60, 6, writes=15))
    events.insert(position, _token_event(START, 70, 7, writes=None))
    events.append(_token_event(START, 80, 8, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4),
        events,
        turn="legacy",
        following=_token_event(START, 90, 9, writes=15),
    )
    assert usage.tokens["totalTokens"] == 99
    assert usage.tokens["cacheWriteInputTokens"] == 3
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2, 3])
def test_worker_write_snapshot_can_arrive_before_both_gaps(scan_usage, tmp_path, position):
    events = list(
        _worker_cache_receipts([(60, 40, None, None), (10, 5, None, None), (10, 10, 0, 15)])
    )
    events.insert(position, _token_event(START, 60, 6, cached_input_tokens=40, writes=15))
    events.append(_token_event(START, 80, 8, cached_input_tokens=55, writes=None))
    usage = _read_worker_snapshots(scan_usage, tmp_path, _token_event(START, 40, 4), events)
    assert usage.tokens["totalTokens"] == 88
    assert usage.tokens["cachedInputTokens"] == 55
    assert not usage.warnings


@pytest.mark.parametrize("position", [1, 2, 3])
def test_second_worker_snapshot_cannot_borrow_parent_writes(scan_usage, tmp_path, position):
    events = list(_worker_cache_receipts([(60, 55, None, None), (10, 10, 0, None)]))
    events.insert(0, _token_event(START, 60, 6, cached_input_tokens=None, writes=None))
    events.insert(position, _token_event(START, 70, 7, cached_input_tokens=None, writes=None))
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, _token_event(START, 40, 4, writes=10), events
    )
    assert usage.tokens["totalTokens"] == 77
    assert usage.tokens["cachedInputTokens"] == 65
    assert not usage.warnings


@pytest.mark.parametrize("reports_after", [None, 0, 1])
def test_worker_keeps_middle_snapshot_when_an_earlier_one_matches(
    scan_usage, tmp_path, reports_after
):
    events = []
    for index, (size, total, reads) in enumerate([(60, 60, 0), (10, 70, None), (10, 80, 0)]):
        event = _response_event(START, "scan-worker", str(index), size, size // 10)
        cumulative = _tokens(total, total // 10, cached_input_tokens=None)
        event["payload"].update(
            usage=_tokens(size, size // 10, cached_input_tokens=reads),
            thread_token_usage=cumulative,
            turn_token_usage=cumulative,
        )
        events.append(event)
    start = reports_after or 0
    events[start:start] = [
        _token_event(START, 70, 7, cached_input_tokens=10),
        _token_event(START, 80, 8, cached_input_tokens=None),
    ]
    if reports_after is not None:
        events.insert(0, _token_event(START, 60, 6))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4, cached_input_tokens=40),
        events,
        turn="legacy",
        following=_token_event(START, 90, 9, cached_input_tokens=10),
    )
    assert usage.tokens["totalTokens"] == 99
    assert usage.tokens["cachedInputTokens"] == 0
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2, 3])
@pytest.mark.parametrize("reported_at", [None, 1, 2])
@pytest.mark.parametrize("same_parent", [False, True])
def test_only_reported_thread_reads_can_confirm_a_late_count(
    scan_usage, tmp_path, position, reported_at, same_parent
):
    events = []
    for index, (size, total, writes, all_writes) in enumerate(
        [(60, 60, 40, 40), (10, 70, 5, 45), (10, 80, 10, 55)]
    ):
        event = _response_event(START, "scan-worker", str(index), size, size // 10)
        event["payload"].update(
            usage=_tokens(
                size, size // 10, cached_input_tokens=0 if index == 2 else None, writes=writes
            ),
            thread_token_usage=_tokens(
                total,
                total // 10,
                cached_input_tokens=15 if index == reported_at else None,
                writes=all_writes,
            ),
            turn_token_usage=_tokens(
                total, total // 10, cached_input_tokens=None, writes=all_writes
            ),
        )
        events.append(event)
    events.insert(position, _token_event(START, 60, 6, cached_input_tokens=15, writes=40))
    events.append(_token_event(START, 80, 8, cached_input_tokens=None, writes=55))
    parent = (
        _token_event(START, 60, 6, cached_input_tokens=15, writes=40)
        if same_parent
        else _token_event(START, 40, 4)
    )
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="legacy",
        following=_token_event(START, 90, 9, cached_input_tokens=15, writes=55),
    )
    assert usage.tokens["totalTokens"] == 99
    assert usage.tokens["cachedInputTokens"] == 0
    assert not usage.warnings


@pytest.mark.parametrize("repeat", [False, True])
def test_worker_keeps_reported_writes_after_ruling_out_the_parent(scan_usage, tmp_path, repeat):
    first, second = _worker_cache_receipts([(60, 0, 0, 0), (10, 0, None, None)])
    events = [
        _token_event(START, 60, 6),
        first,
        _token_event(START, 70, 7, writes=10),
    ]
    if repeat:
        events.append(_token_event(START, 70, 7, writes=None))
    events.append(second)
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4),
        events,
        turn="legacy",
        following=_token_event(START, 80, 8, writes=10),
    )
    assert usage.tokens["totalTokens"] == 88
    assert usage.tokens["cacheWriteInputTokens"] == 0
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("next_report", [False, True])
@pytest.mark.parametrize("repeat", [False, True])
def test_late_worker_snapshot_fills_an_earlier_gap_once(
    scan_usage, tmp_path, position, next_report, repeat
):
    rows = [(60, 0, None, None), (10, 0, 0, None)]
    if next_report:
        rows.append((10, 0, 0, None))
    events = list(_worker_cache_receipts(rows))
    events.insert(position, _token_event(START, 60, 6, writes=10))
    events.insert(0, _token_event(START, 60, 6, writes=None))
    if repeat:
        events.append(_token_event(START, 60, 6, writes=10))
    if next_report:
        events.append(_token_event(START, 70, 7, writes=10))
    total = 80 if next_report else 70
    events.append(_token_event(START, total, total // 10, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 40, 4),
        events,
        turn="legacy",
        following=_token_event(START, total + 10, total // 10 + 1, writes=10),
    )
    assert usage.tokens["totalTokens"] == (99 if next_report else 88)
    assert usage.tokens["cacheWriteInputTokens"] == 0
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1])
@pytest.mark.parametrize("parent_reads", [None, 0])
@pytest.mark.parametrize("final_reads", [None, 60])
def test_repeated_parent_snapshot_must_fit_the_workers_cache_counts(
    scan_usage, tmp_path, position, parent_reads, final_reads
):
    parent = _token_event(START, 60, 6, cached_input_tokens=parent_reads, writes=40)
    events = list(_worker_cache_receipts([(60, 50, None, None), (10, 10, 0, None)]))
    events.insert(position, parent)
    events.append(_token_event(START, 70, 7, cached_input_tokens=final_reads, writes=None))
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert usage.tokens["totalTokens"] == 77
    assert usage.tokens["cachedInputTokens"] == 60
    assert not usage.warnings


@pytest.mark.parametrize("position", [0, 1, 2])
def test_delayed_reads_rule_out_writes_from_a_repeated_parent(scan_usage, tmp_path, position):
    parent = _token_event(START, 60, 6, cached_input_tokens=None, writes=40)
    first, second = _worker_cache_receipts([(60, 50, None, None), (50, 10, 20, None)])
    for field in ("usage", "thread_token_usage", "turn_token_usage"):
        first["payload"][field].pop("cached_input_tokens")
    second["payload"]["turn_token_usage"].pop("cached_input_tokens")
    events = [first, second, _token_event(START, 110, 11, cached_input_tokens=60, writes=None)]
    events.insert(position, parent)
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert usage.tokens["totalTokens"] == 121
    assert usage.tokens["cacheWriteInputTokens"] == 20
    assert not usage.warnings


@pytest.mark.parametrize("position", [2, 3])
@pytest.mark.parametrize("writes", [5, 15])
@pytest.mark.parametrize("early_reads", [None, 55])
def test_late_worker_writes_must_fit_the_receipt_that_omitted_them(
    scan_usage, tmp_path, position, writes, early_reads
):
    events = list(
        _worker_cache_receipts([(60, 55, None, None), (10, 0, 0, None), (10, 0, 0, writes)])
    )
    if early_reads is None:
        events[0]["payload"]["usage"].pop("cached_input_tokens")
        for event in events[:2]:
            event["payload"]["thread_token_usage"].pop("cached_input_tokens")
        for event in events:
            event["payload"]["turn_token_usage"].pop("cached_input_tokens")
    events.insert(position, _token_event(START, 70, 7, cached_input_tokens=55, writes=writes))
    events.insert(1, _token_event(START, 60, 6, cached_input_tokens=early_reads, writes=None))
    usage = _read_worker_snapshots(scan_usage, tmp_path, _token_event(START, 40, 4), events)
    assert usage.warnings == ({"token_breakdown_unavailable"} if writes > 5 else set())


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("parent_reads,worker_reads", [(55, 0), (0, 55)])
@pytest.mark.parametrize("delayed", [False, True])
@pytest.mark.parametrize("report_position", [0, 1, 2])
def test_late_worker_writes_use_worker_capacity_after_repeated_parent(
    scan_usage, tmp_path, position, parent_reads, worker_reads, delayed, report_position
):
    parent = _token_event(START, 60, 6, cached_input_tokens=parent_reads, writes=None)
    events = list(_worker_cache_receipts([(60, worker_reads, None, None), (10, 0, 0, None)]))
    if delayed:
        for field in ("usage", "thread_token_usage", "turn_token_usage"):
            events[0]["payload"][field].pop("cached_input_tokens")
        events[1]["payload"]["turn_token_usage"].pop("cached_input_tokens")
    final = _token_event(START, 70, 7, cached_input_tokens=worker_reads, writes=15)
    events.insert(report_position, final)
    events.insert(position, parent)
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    if worker_reads:
        assert usage.warnings == {"token_breakdown_unavailable"}
    else:
        assert not usage.warnings
        assert usage.tokens["totalTokens"] == 77


@pytest.mark.parametrize("position", [0, 1, 2, 3])
def test_repeated_parent_writes_cannot_borrow_input_from_later_responses(
    scan_usage, tmp_path, position
):
    parent = _token_event(START, 70, 7, cached_input_tokens=55, writes=15)
    events = list(
        _worker_cache_receipts([(60, 55, None, None), (10, 0, 0, None), (10, 0, 0, None)])
    )
    events.insert(position, parent)
    events.append(_token_event(START, 80, 8, cached_input_tokens=55, writes=None))
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 88


@pytest.mark.parametrize("position", [None, 1, 2, 3])
def test_reconciled_parent_snapshot_does_not_hide_a_worker_reset(scan_usage, tmp_path, position):
    parent = _token_event(START, 60, 6, cached_input_tokens=60, writes=0)
    events = [
        _token_event(START, 70, 7, cached_input_tokens=60, writes=10),
        *_worker_cache_receipts([(10, 0, 10, 10), (50, 0, 50, 60)]),
        _token_event(START, 60, 6, cached_input_tokens=0, writes=60),
    ]
    if position is not None:
        events.insert(position, _token_event(START, 120, 12, cached_input_tokens=60, writes=60))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 70, 7, cached_input_tokens=0, writes=60),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 77
    assert usage.tokens["cacheWriteInputTokens"] == 60


@pytest.mark.parametrize("position", [2, 3, 4])
def test_leading_worker_snapshot_and_thread_total_fill_writes_only_once(
    scan_usage, tmp_path, position
):
    parent = _token_event(START, 60, 6, cached_input_tokens=50, writes=10)
    first, second, third = _worker_cache_receipts(
        [(60, 50, None, None), (10, 10, 0, 10), (10, 10, 0, 10)]
    )
    events = [
        first,
        parent,
        _token_event(START, 70, 7, cached_input_tokens=60, writes=None),
        second,
        third,
    ]
    events.insert(position, _token_event(START, 80, 8, cached_input_tokens=70, writes=None))
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 88


def test_parent_match_keeps_an_earlier_pending_worker_snapshot(scan_usage, tmp_path):
    parent = _token_event(START, 60, 6)
    first, second, third = _worker_cache_receipts([(60, 0, 0, 0), (10, 0, 0, 0), (50, 0, 0, 0)])
    events = [
        first,
        _token_event(START, 70, 7),
        _token_event(START, 120, 12),
        parent,
        second,
        third,
    ]
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, parent, events, turn="legacy", following=_token_event(START, 130, 13)
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 143


@pytest.mark.parametrize("position", [3, 4])
def test_current_response_can_account_for_all_thread_writes(scan_usage, tmp_path, position):
    parent = _token_event(START, 60, 6, cached_input_tokens=50, writes=10)
    first, second, third = _worker_cache_receipts(
        [(60, 50, None, None), (10, 0, 10, 10), (10, 10, 0, None)]
    )
    events = [
        first,
        parent,
        _token_event(START, 70, 7, cached_input_tokens=50, writes=None),
        second,
        third,
    ]
    events.insert(position, _token_event(START, 80, 8, cached_input_tokens=60, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="legacy",
        following=_token_event(START, 90, 9, cached_input_tokens=60, writes=10),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 99
    assert usage.tokens["cacheWriteInputTokens"] == 10


def test_partial_thread_report_preserves_known_worker_writes(scan_usage, tmp_path):
    parent = _token_event(START, 60, 6, cached_input_tokens=50, writes=10)
    first, second = _worker_cache_receipts([(60, 50, None, None), (10, 10, 0, 10)])
    second["payload"]["thread_token_usage"]["cache_write_input_tokens_reported"] = False
    events = [
        first,
        parent,
        _token_event(START, 70, 7, cached_input_tokens=60, writes=None),
        second,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="legacy",
        following=_token_event(START, 80, 8, cached_input_tokens=60, writes=10),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 88
    assert usage.tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("writes", [10, 11])
@pytest.mark.parametrize("delayed", [False, True])
def test_thread_backfill_must_fit_the_response_that_omitted_writes(
    scan_usage, tmp_path, writes, delayed
):
    parent = _token_event(START, 60, 6, cached_input_tokens=50, writes=10)
    first, second, third = _worker_cache_receipts(
        [(60, 50, None, None), (10, 0, 0, None if delayed else writes), (10, 10, 0, writes)]
    )
    events = [
        first,
        parent,
        _token_event(START, 70, 7, cached_input_tokens=50, writes=None),
        _token_event(START, 80, 8, cached_input_tokens=60, writes=None),
        second,
        third,
    ]
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert usage.warnings == ({"token_breakdown_unavailable"} if writes > 10 else set())


@pytest.mark.parametrize("writes", [10, 11])
def test_delayed_thread_reads_and_writes_share_the_same_gap(scan_usage, tmp_path, writes):
    first, second, third = _worker_cache_receipts(
        [(60, 50, None, None), (10, 0, 0, None), (10, 0, 0, writes)]
    )
    first["payload"]["usage"].pop("cached_input_tokens")
    for receipt in (first, second):
        receipt["payload"]["thread_token_usage"].pop("cached_input_tokens")
    for receipt in (first, second, third):
        receipt["payload"]["turn_token_usage"].pop("cached_input_tokens")
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, _token_event(START, 40, 4), [first, second, third]
    )
    assert usage.warnings == ({"token_breakdown_unavailable"} if writes > 10 else set())


@pytest.mark.parametrize("position", [2, 3])
@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize(("reads", "writes"), [(55, 15), (50, 10)])
def test_missing_reads_can_limit_writes_from_a_repeated_parent(
    scan_usage, tmp_path, position, legacy, reads, writes
):
    parent = _token_event(START, 60, 6, cached_input_tokens=50, writes=10)
    first, second = _worker_cache_receipts([(60, reads, None, None), (10, 0, 10, writes)])
    for field in ("usage", "thread_token_usage", "turn_token_usage"):
        first["payload"][field].pop("cached_input_tokens")
    second["payload"]["turn_token_usage"].pop("cached_input_tokens")
    second["payload"]["thread_token_usage"]["cache_write_input_tokens_reported"] = False
    events = [first, parent, second]
    events.insert(position, _token_event(START, 70, 7, cached_input_tokens=reads, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next" if legacy else None,
        following=_token_event(START, 80, 8, cached_input_tokens=reads, writes=writes),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == (88 if legacy else 77)
    # Only the ten writes on the second receipt are billable. A later
    # snapshot must not bill the earlier writes a second time.
    assert usage.tokens["cacheWriteInputTokens"] == 10


@pytest.mark.parametrize("position", [0, 1, 2])
def test_receipts_extend_a_worker_reset_after_two_parent_snapshots(scan_usage, tmp_path, position):
    parent = _token_event(START, 60, 6, cached_input_tokens=60)
    first, second, third, fourth = _worker_cache_receipts(
        [(10, 0, 10, 10), (50, 0, 50, 60), (20, 0, 0, 60), (20, 0, 0, 60)]
    )
    after_reset = [third, fourth]
    after_reset.insert(position, _token_event(START, 80, 8, writes=60))
    events = [
        _token_event(START, 70, 7, cached_input_tokens=60, writes=10),
        _token_event(START, 120, 12, cached_input_tokens=60, writes=60),
        first,
        second,
        _token_event(START, 60, 6, writes=60),
        *after_reset,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 110, 11, writes=60),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 121
    assert usage.tokens["cacheWriteInputTokens"] == 60


@pytest.mark.parametrize("position", [2, 3])
def test_partial_writes_from_one_response_leave_earlier_snapshot_intact(
    scan_usage, tmp_path, position
):
    parent = _token_event(START, 60, 6, cached_input_tokens=45, writes=15)
    first, second = _worker_cache_receipts([(60, 50, None, None), (10, 5, 5, 5)])
    second["payload"]["thread_token_usage"]["cache_write_input_tokens_reported"] = False
    events = [first, _token_event(START, 60, 6, cached_input_tokens=50, writes=10), second]
    events.insert(position, _token_event(START, 70, 7, cached_input_tokens=55, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 80, 8, cached_input_tokens=55, writes=15),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 88
    assert usage.tokens["cacheWriteInputTokens"] == 5


@pytest.mark.parametrize("position", [2, 3, 4])
def test_partial_writes_can_grow_before_the_thread_confirms_them(scan_usage, tmp_path, position):
    parent = _token_event(START, 40, 4)
    first, second, third = _worker_cache_receipts(
        [(60, 0, None, None), (10, 0, 0, 5), (10, 0, 0, 10)]
    )
    second["payload"]["thread_token_usage"]["cache_write_input_tokens_reported"] = False
    events = [first, _token_event(START, 60, 6, writes=None), second, third]
    events.insert(position, _token_event(START, 70, 7, writes=10))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 90, 9, writes=10),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 99
    assert usage.tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("prior_snapshot", [False, True])
def test_equal_size_receipt_can_restart_the_worker_counter(
    scan_usage, tmp_path, snapshot_first, prior_snapshot
):
    parent = _token_event(START, 60, 6) if prior_snapshot else _token_event(START, 100, 10)
    first, second = _worker_cache_receipts([(60, 0, 0, 0), (60, 0, 5, 5)])
    second["payload"]["thread_token_usage"] = _tokens(60, 6, writes=5)
    snapshot = _token_event(START, 60, 6, writes=5)
    events = [first]
    if prior_snapshot:
        events.append(_token_event(START, 120, 12))
    events.extend([snapshot, second] if snapshot_first else [second, snapshot])
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 70, 7, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 143
    assert usage.tokens["cacheWriteInputTokens"] == 5


def test_missing_thread_count_can_continue_the_worker_counter(scan_usage, tmp_path):
    first, second, third = _worker_cache_receipts([(60, 60, 0, 0), (60, 0, 5, 5), (10, 0, 0, 5)])
    del second["payload"]["thread_token_usage"]
    events = [
        first,
        _token_event(START, 120, 12, cached_input_tokens=60, writes=0),
        _token_event(START, 60, 6, cached_input_tokens=60, writes=0),
        second,
        _token_event(START, 60, 6, cached_input_tokens=60, writes=None),
        third,
        _token_event(START, 130, 13, cached_input_tokens=60, writes=5),
    ]
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, _token_event(START, 60, 6, writes=0), events
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 143
    assert usage.tokens["cacheWriteInputTokens"] == 5


def test_delayed_thread_total_includes_receipts_after_a_reset(scan_usage, tmp_path):
    first, second, third = _worker_cache_receipts([(60, 0, 0, 0), (60, 55, 5, 5), (60, 0, 10, 15)])
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(120, 12, cached_input_tokens=55, writes=15)
    events = [
        first,
        _token_event(START, 120, 12, writes=0),
        _token_event(START, 60, 6, cached_input_tokens=55, writes=5),
        second,
        third,
        _token_event(START, 60, 6, cached_input_tokens=55, writes=None),
        _token_event(START, 120, 12, cached_input_tokens=55, writes=15),
    ]
    usage = _read_worker_snapshots(scan_usage, tmp_path, _token_event(START, 60, 6), events)
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 198
    assert usage.tokens["cacheWriteInputTokens"] == 15


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize(("last_inputs", "last_writes", "expected"), [(10, 0, 154), (60, 10, 209)])
def test_same_turn_resume_keeps_a_pending_reset(
    scan_usage, tmp_path, snapshot_first, last_inputs, last_writes, expected
):
    first, second, third = _worker_cache_receipts(
        [(60, 0, 0, 0), (60, 0, 5, 5), (last_inputs, 0, last_writes, 5 + last_writes)]
    )
    del second["payload"]["thread_token_usage"]
    inputs = 60 + last_inputs
    writes = 5 + last_writes
    third["payload"]["thread_token_usage"] = _tokens(inputs, inputs // 10, writes=writes)
    snapshot = _token_event(START, 60, 6, writes=5)
    events = [first, _token_event(START, 120, 12)]
    events.extend([snapshot, second] if snapshot_first else [second, snapshot])
    events.extend([_task(START, "task_started", "turn-scan-worker"), third])
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6),
        events,
        turn="next",
        following=_token_event(START, inputs + 10, inputs // 10 + 1, writes=writes),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == expected
    assert usage.tokens["cacheWriteInputTokens"] == writes


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("report_at", [60, 70])
def test_reset_snapshot_writes_are_not_charged_to_the_next_turn(
    scan_usage, tmp_path, snapshot_first, report_at
):
    first, second, third = _worker_cache_receipts(
        [(60, 0, 0, 0), (60, 0, None, None), (10, 0, 0, None)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(70, 7, writes=None)
    events = [first, _token_event(START, 120, 12, writes=0)]
    if report_at == 60:
        snapshot = _token_event(START, 60, 6, writes=5)
        events.extend([snapshot, second] if snapshot_first else [second, snapshot])
        events.append(third)
    else:
        events.extend([_token_event(START, 60, 6, writes=None), second])
        snapshot = _token_event(START, 70, 7, writes=5)
        events.extend([snapshot, third] if snapshot_first else [third, snapshot])
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6, writes=0),
        events,
        turn="next",
        following=_token_event(START, 80, 8, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cacheWriteInputTokens"] == 0


def test_thread_reads_can_rule_out_a_snapshot_from_before_the_reset(scan_usage, tmp_path):
    first, second, third = _worker_cache_receipts(
        [(60, 55, 5, 5), (60, 60, 0, None), (10, 10, 0, None)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=70, writes=None)
    events = [
        first,
        _token_event(START, 120, 12, cached_input_tokens=55, writes=5),
        _token_event(START, 60, 6, cached_input_tokens=55, writes=5),
        second,
        third,
    ]
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, _token_event(START, 60, 6, writes=0), events
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 143
    assert usage.tokens["cachedInputTokens"] == 125
    assert usage.tokens["cacheWriteInputTokens"] == 5


@pytest.mark.parametrize("writes", [10, 11])
@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("reads", [None, 50])
def test_delayed_thread_writes_fit_only_where_receipts_omitted_them(
    scan_usage, tmp_path, writes, partial, reads
):
    first, second, third = _worker_cache_receipts(
        [(60, 60, 0, 0), (60, 50, None, None), (10, 0, 0, writes)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(
        70, 7, cached_input_tokens=reads, writes=writes
    )
    if partial:
        third["payload"]["thread_token_usage"]["cache_write_input_tokens_reported"] = False
    events = [
        first,
        _token_event(START, 120, 12, cached_input_tokens=60),
        _token_event(START, 60, 6, cached_input_tokens=60),
        second,
        third,
    ]
    usage = _read_worker_snapshots(scan_usage, tmp_path, _token_event(START, 60, 6), events)
    # Only the second receipt omits writes, with ten inputs left after reads.
    assert usage.warnings == ({"token_breakdown_unavailable"} if writes > 10 else set())


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize(
    "delayed, omit_reads, replay",
    [(False, False, False), (True, False, False), (False, True, False), (False, True, True)],
)
def test_matching_writes_survive_a_stale_read_count(
    scan_usage, tmp_path, snapshot_first, delayed, omit_reads, replay
):
    rows = [(60, 60, 0, 0), (60, 50, None, None), (10, 0, 0, None)]
    if delayed:
        rows.append((10, 0, 0, None))
    first, second, third, *later = _worker_cache_receipts(rows)
    del second["payload"]["thread_token_usage"]
    if delayed:
        del third["payload"]["thread_token_usage"]
        later[0]["payload"]["thread_token_usage"] = _tokens(
            80, 8, cached_input_tokens=50, writes=None
        )
    elif omit_reads:
        # The reset could account for 60 reads or 55 reads and five
        # writes. The thread confirms 50 reads at the exact write total.
        del second["payload"]["usage"]["cached_input_tokens"]
        for receipt in (second, third):
            del receipt["payload"]["turn_token_usage"]["cached_input_tokens"]
        third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=50, writes=None)
    else:
        third["payload"]["thread_token_usage"] = _tokens(
            70, 7, cached_input_tokens=None, writes=None
        )
    snapshot = _token_event(START, 70, 7, cached_input_tokens=None, writes=5)
    events = [
        first,
        _token_event(START, 120, 12, cached_input_tokens=60),
        _token_event(START, 60, 6, cached_input_tokens=60),
        second,
    ]
    reports = [snapshot]
    if replay:
        reports.append(_token_event(START, 70, 7, cached_input_tokens=None, writes=15))
    events.extend([*reports, third] if snapshot_first else [third, *reports])
    events.extend(later)
    inputs = 90 if delayed else 80
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6),
        events,
        turn="next",
        following=_token_event(START, inputs, inputs // 10, cached_input_tokens=None, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == (165 if delayed else 154)
    assert usage.tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("write_before_replay", [False, True])
def test_replayed_parent_cannot_erase_writes_confirmed_before_a_gap(
    scan_usage, tmp_path, snapshot_first, write_before_replay
):
    first, second, third, fourth = _worker_cache_receipts(
        [(60, 60, 0, 0), (60, 50, None, None), (10, 0, 0, None), (10, 0, 0, None)]
    )
    for receipt in (second, third):
        del receipt["payload"]["thread_token_usage"]
    del fourth["payload"]["usage"]["cached_input_tokens"]
    fourth["payload"]["thread_token_usage"] = _tokens(80, 8, cached_input_tokens=50, writes=None)
    parent = _token_event(START, 70, 7, cached_input_tokens=55, writes=None)
    events = [
        first,
        _token_event(START, 130, 13, cached_input_tokens=115),
        _token_event(
            START, 60, 6, cached_input_tokens=50, writes=None if write_before_replay else 5
        ),
        second,
    ]
    # The fourth receipt omits reads. Its inputs cannot explain the
    # parent's 55 reads at the earlier total, where only 50 fit.
    reports = [parent]
    if write_before_replay:
        reports.insert(0, _token_event(START, 70, 7, cached_input_tokens=50, writes=5))
    events.extend([*reports, third] if snapshot_first else [third, *reports])
    events.append(fourth)
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 90, 9, cached_input_tokens=None, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 165
    assert usage.tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("source", ["reset", "snapshot", "receipt", "reasoning", "tied"])
def test_parent_replay_respects_confirmed_worker_counts(
    scan_usage, tmp_path, snapshot_first, source
):
    writes = 5 if source == "receipt" else None
    reads = 50 if source == "receipt" else 55
    reasoning = 1 if source in ("reasoning", "tied") else 0
    parent_writes = 5 if source == "tied" else 0
    parent_reasoning = 3 * reasoning
    first, second, third = _worker_cache_receipts(
        [(60, 60, 0, 0), (60, 50, writes, None), (10, 0, 0, None)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=50, writes=writes)
    if reasoning:
        second["payload"]["usage"]["reasoning_output_tokens"] = reasoning
        for receipt in (second, third):
            receipt["payload"]["turn_token_usage"]["reasoning_output_tokens"] = reasoning
    parent = _token_event(
        START, 70, 7, cached_input_tokens=reads, writes=parent_writes, reasoning=parent_reasoning
    )
    events = [
        first,
        _token_event(
            START,
            130,
            13,
            cached_input_tokens=60 + reads,
            writes=parent_writes,
            reasoning=parent_reasoning,
        ),
        _token_event(START, 60, 6, cached_input_tokens=50, writes=5 if source == "reset" else None),
        second,
    ]
    reports = [parent]
    if source != "reset":
        reports.insert(
            0, _token_event(START, 70, 7, cached_input_tokens=50, writes=5, reasoning=reasoning)
        )
    events.extend([*reports, third] if snapshot_first else [third, *reports])
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(
            START, 80, 8, cached_input_tokens=None, writes=5, reasoning=reasoning
        ),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cacheWriteInputTokens"] == (writes or 0)
    assert usage.tokens["reasoningOutputTokens"] == reasoning


def _receipts_with_missing_cache_counts():
    first, second, third = _worker_cache_receipts(
        [(60, 60, 0, 0), (60, 50, None, None), (10, 0, 0, None)]
    )
    del second["payload"]["thread_token_usage"]
    del second["payload"]["usage"]["cached_input_tokens"]
    for receipt in (second, third):
        del receipt["payload"]["turn_token_usage"]["cached_input_tokens"]
    return first, second, third


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize(
    "reads, writes", [(55, 5), (55, 10), (50, 15), (50, 16), (55, 16), (None, 10)]
)
def test_filled_cache_counts_must_fit_the_same_receipts(
    scan_usage, tmp_path, position, reads, writes
):
    first, second, third = _receipts_with_missing_cache_counts()
    third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=55, writes=None)
    # Only the second response left any input unclassified. Its 55 reads
    # and five writes already account for all 60 tokens.
    events = [
        first,
        _token_event(START, 120, 12, cached_input_tokens=60),
        _token_event(START, 60, 6, cached_input_tokens=reads, writes=5),
    ]
    receipts = [second, third]
    receipts.insert(position, _token_event(START, 70, 7, cached_input_tokens=None, writes=writes))
    events.extend(receipts)
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6),
        events,
        turn="next",
        following=_token_event(START, 80, 8, cached_input_tokens=None, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("snapshot_first", [False, True])
def test_pending_reset_keeps_an_exact_match_on_the_continuing_counter(
    scan_usage, tmp_path, snapshot_first
):
    first, second, third = _worker_cache_receipts([(60, 0, 0, 0), (60, 0, 55, 55), (10, 0, 0, 55)])
    del second["payload"]["thread_token_usage"]
    parent = _token_event(START, 70, 7, cached_input_tokens=70)
    snapshot = _token_event(START, 120, 12, cached_input_tokens=None, writes=55)
    events = [
        first,
        _token_event(START, 130, 13, cached_input_tokens=70),
        _token_event(START, 60, 6),
        parent,
    ]
    events.extend([snapshot, second] if snapshot_first else [second, snapshot])
    events.append(third)
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 143
    assert usage.tokens["cacheWriteInputTokens"] == 55


def test_equal_totals_can_match_only_the_reset_counter(scan_usage, tmp_path):
    first, second, third = _worker_cache_receipts(
        [(60, 60, 0, 0), (60, 0, 55, 55), (60, 0, 10, 65)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(120, 12, cached_input_tokens=0, writes=65)
    parent = _token_event(START, 70, 7, cached_input_tokens=70)
    events = [
        first,
        _token_event(START, 130, 13, cached_input_tokens=130),
        _token_event(START, 60, 6, cached_input_tokens=60),
        # At receipt two, 60 reads and 65 writes cannot fit in 120 inputs.
        _token_event(START, 120, 12, cached_input_tokens=None, writes=65),
        _token_event(START, 120, 12, cached_input_tokens=0, writes=65),
        second,
        third,
    ]
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 198
    assert usage.tokens["cachedInputTokens"] == 60
    assert usage.tokens["cacheWriteInputTokens"] == 65


@pytest.mark.parametrize("position", [0, 1, 2])
def test_parent_replay_cannot_replace_the_validated_reset_counts(scan_usage, tmp_path, position):
    first, second, third = _worker_cache_receipts([(60, 0, 0, 0), (60, 0, 0, 0), (70, 70, 0, 0)])
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(130, 13, cached_input_tokens=70)
    parent = _token_event(START, 130, 13, cached_input_tokens=None, writes=65)
    receipts = [second, third]
    receipts.insert(position, parent)
    events = [
        first,
        _token_event(START, 190, 19, writes=65),
        _token_event(START, 60, 6),
        *receipts,
    ]
    usage = _read_worker_snapshots(scan_usage, tmp_path, parent, events)
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 209
    assert usage.tokens["cachedInputTokens"] == 70
    assert usage.tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize("position", [0, 1, 2])
def test_reset_uses_pending_reads_with_the_threads_confirmed_writes(scan_usage, tmp_path, position):
    first, second, third = _worker_cache_receipts(
        [(60, 0, 60, 60), (60, 0, None, None), (70, 0, 0, 5)]
    )
    del second["payload"]["thread_token_usage"]
    del second["payload"]["usage"]["cached_input_tokens"]
    for receipt in (second, third):
        del receipt["payload"]["turn_token_usage"]["cached_input_tokens"]
    third["payload"]["thread_token_usage"] = _tokens(130, 13, cached_input_tokens=None, writes=5)
    receipts = [second, third]
    receipts.insert(position, _token_event(START, 130, 13, cached_input_tokens=55, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 130, 13),
        [
            first,
            _token_event(START, 190, 19, writes=60),
            _token_event(START, 60, 6, writes=60),
            *receipts,
        ],
        turn="next",
        following=_token_event(START, 140, 14, cached_input_tokens=55, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 220
    assert usage.tokens["cachedInputTokens"] == 0
    assert usage.tokens["cacheWriteInputTokens"] == 60


@pytest.mark.parametrize("reasoning", [0, 2])
def test_thread_reasoning_survives_a_replayed_parent_total(scan_usage, tmp_path, reasoning):
    first, second = _worker_cache_receipts([(60, 0, 0, 0), (20, 0, 0, 0)])
    second["payload"]["thread_token_usage"]["reasoning_output_tokens"] = reasoning
    parent = _token_event(START, 80, 8, reasoning=3)
    events = [
        first,
        _token_event(START, 140, 14, reasoning=3),
        _token_event(START, 60, 6, reasoning=0),
        second,
        parent,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 110, 11, reasoning=3),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 121
    assert usage.tokens["reasoningOutputTokens"] == 3 - reasoning


def _read_sparse_worker_replay(
    scan_usage, tmp_path, first, second, parent, combined, following=None
):
    for key in ("usage", "turn_token_usage"):
        del first["payload"][key]["cached_input_tokens"]
    del second["payload"]["turn_token_usage"]["cached_input_tokens"]
    return _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        [
            first,
            combined,
            parent,
            second,
            _token_event(START, 80, 8, cached_input_tokens=None, writes=None),
        ],
        turn="next" if following else None,
        following=following,
    )


@pytest.mark.parametrize("writes", [0, 5, 60])
def test_worker_writes_can_rule_out_inherited_reads(scan_usage, tmp_path, writes):
    first, second = _worker_cache_receipts([(60, 0, None, None), (20, 20, 0, writes)])
    for receipt in (first, second):
        del receipt["payload"]["thread_token_usage"]["cached_input_tokens"]
    usage = _read_sparse_worker_replay(
        scan_usage,
        tmp_path,
        first,
        second,
        _token_event(START, 60, 6, cached_input_tokens=60),
        _token_event(START, 120, 12, cached_input_tokens=60, writes=writes),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 88
    assert usage.tokens["cachedInputTokens"] == 20
    assert usage.tokens["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize(
    "first_writes, partial_writes, known_writes",
    [(None, None, 20), (None, 20, 20), (None, 25, 25), (50, None, 70)],
)
@pytest.mark.parametrize("next_turn", [False, True])
def test_worker_reads_can_rule_out_inherited_writes(
    scan_usage, tmp_path, first_writes, partial_writes, known_writes, next_turn
):
    first, second = _worker_cache_receipts([(60, 0, None, first_writes), (20, 0, 20, None)])
    del first["payload"]["thread_token_usage"]["cached_input_tokens"]
    thread = _tokens(80, 8, cached_input_tokens=5, writes=partial_writes)
    if partial_writes is not None:
        thread["cache_write_input_tokens_reported"] = False
    second["payload"]["thread_token_usage"] = thread
    combined = _token_event(START, 120, 12, cached_input_tokens=5, writes=60 + (first_writes or 0))
    following = _token_event(START, 90, 9, cached_input_tokens=5, writes=known_writes)
    usage = _read_sparse_worker_replay(
        scan_usage,
        tmp_path,
        first,
        second,
        _token_event(START, 60, 6, writes=60),
        combined,
        following if next_turn else None,
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == (99 if next_turn else 88)
    assert usage.tokens["cachedInputTokens"] == 0
    assert usage.tokens["cacheWriteInputTokens"] == 20


@pytest.mark.parametrize("partial", [False, True])
def test_confirmed_counts_limit_only_the_inputs_available_at_that_point(scan_usage, partial):
    limits = scan_usage._CacheLimits()
    first = {**_counts(60, 0, 6), "cacheWriteInputTokensReported": False}
    limits.add(first, reads_missing=True, reasoning_missing=False)
    thread = {"cachedInputTokens": 50, "cacheWriteInputTokens": 5}
    if partial:
        thread["cacheWriteInputTokensReported"] = False
    limits.confirm(thread)
    # The first report leaves at most five more writes if it was partial.
    # The next ten inputs can only add reads.
    limits.add(_counts(10, 0, 1), reads_missing=True, reasoning_missing=False)
    assert limits.fits_cache({"cachedInputTokens": 60, "cacheWriteInputTokens": 5}, None)
    assert (
        limits.fits_cache({"cachedInputTokens": 50, "cacheWriteInputTokens": 10}, None) is partial
    )
    assert not limits.fits_cache({"cachedInputTokens": 50, "cacheWriteInputTokens": 11}, None)
    assert not limits.fits_cache({"cachedInputTokens": 61, "cacheWriteInputTokens": 5}, None)


@pytest.mark.parametrize("repeat_reads", [False, True])
@pytest.mark.parametrize("first_reads, writes, extra", [(50, 5, 0), (50, 0, 10), (0, 0, 10)])
def test_worker_keeps_the_last_confirmed_reads_across_a_sparse_report(
    scan_usage, tmp_path, repeat_reads, first_reads, writes, extra
):
    first, second = _worker_cache_receipts([(60, 0, None, None), (20, 20, 0, writes)])
    first["payload"]["thread_token_usage"]["cached_input_tokens"] = first_reads
    known = first_reads + 20
    second["payload"]["thread_token_usage"] = _tokens(
        80, 8, cached_input_tokens=known if repeat_reads else None, writes=writes
    )
    usage = _read_sparse_worker_replay(
        scan_usage,
        tmp_path,
        first,
        second,
        _token_event(START, 60, 6, cached_input_tokens=60),
        _token_event(START, 120, 12, cached_input_tokens=60 + first_reads, writes=writes),
        _token_event(START, 90, 9, cached_input_tokens=known + extra, writes=writes),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 99
    assert usage.tokens["cachedInputTokens"] == 20 + extra
    assert usage.tokens["cacheWriteInputTokens"] == 0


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


@pytest.mark.parametrize("reasoning", [None, 2])
@pytest.mark.parametrize("parent_reads", [0, 50, 60])
@pytest.mark.parametrize("extra", [0, 10])
def test_delayed_reset_keeps_counts_when_the_next_report_omits_them(
    scan_usage, tmp_path, parent_reads, extra, reasoning
):
    first, second, third = _receipts_with_missing_cache_counts()
    third["payload"]["thread_token_usage"] = _tokens(
        70, 7, cached_input_tokens=50, reasoning=reasoning
    )
    fourth = _response_event(START, "scan-worker", "fourth", 10, 1)
    fourth["payload"]["thread_token_usage"] = _tokens(80, 8, cached_input_tokens=None)
    fourth["payload"]["turn_token_usage"] = _tokens(140, 14, cached_input_tokens=None)
    parent = _token_event(START, 80, 8, cached_input_tokens=parent_reads, reasoning=0)
    events = [
        first,
        _token_event(START, 140, 14, cached_input_tokens=60 + parent_reads, reasoning=0),
        _token_event(START, 60, 6, cached_input_tokens=50),
        second,
        third,
        fourth,
        _token_event(START, 80, 8, cached_input_tokens=50, reasoning=reasoning),
        parent,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 90, 9, cached_input_tokens=50 + extra, reasoning=reasoning),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 165
    assert usage.tokens["cachedInputTokens"] == 60 + extra
    assert usage.tokens["reasoningOutputTokens"] == 0


@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("parent_reads, parent_writes", [(6, 5), (5, 6), (0, 0), (78, None)])
@pytest.mark.parametrize("snapshot_first", [False, True])
def test_thread_cache_survives_a_replayed_parent_total(
    scan_usage, tmp_path, parent_reads, parent_writes, snapshot_first, partial
):
    first, second = _worker_cache_receipts([(60, 0, 0, 0), (20, 0, None, None)])
    second["payload"]["usage"] = _tokens(20, 2, cached_input_tokens=None, writes=None)
    del second["payload"]["turn_token_usage"]["cached_input_tokens"]
    second["payload"]["thread_token_usage"] = _tokens(
        80, 8, cached_input_tokens=5, writes=5, reasoning=0
    )
    if partial:
        second["payload"]["thread_token_usage"]["cache_write_input_tokens_reported"] = False
    parent = _token_event(
        START, 80, 8, cached_input_tokens=parent_reads, writes=parent_writes, reasoning=3
    )
    events = [
        first,
        _token_event(
            START, 140, 14, cached_input_tokens=parent_reads, writes=parent_writes, reasoning=3
        ),
        _token_event(START, 60, 6, reasoning=0),
    ]
    events.extend([parent, second] if snapshot_first else [second, parent])
    # With matching reads, six writes can extend a partial count of five.
    # The next report of seven then adds just one.
    can_extend = partial and parent_reads == 5 and parent_writes == 6
    following_writes = 7 if can_extend else 5
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(
            START, 110, 11, cached_input_tokens=10, writes=following_writes, reasoning=3
        ),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 121
    assert usage.tokens["cachedInputTokens"] == 5
    assert usage.tokens["cacheWriteInputTokens"] == (1 if can_extend else 0)
    assert usage.tokens["reasoningOutputTokens"] == 3


@pytest.mark.parametrize("position", [0, 1, 2])
def test_matching_thread_writes_limit_a_replayed_snapshot(scan_usage, tmp_path, position):
    first, second, third = _receipts_with_missing_cache_counts()
    third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=None, writes=5)
    parent = _token_event(START, 70, 7, cached_input_tokens=45, writes=10, reasoning=0)
    receipts = [second, third]
    receipts[position:position] = [
        _token_event(START, 70, 7, cached_input_tokens=50, writes=5),
        parent,
    ]
    events = [
        first,
        _token_event(START, 130, 13, cached_input_tokens=105, writes=10, reasoning=0),
        _token_event(START, 60, 6, cached_input_tokens=50, writes=5),
        *receipts,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 80, 8, cached_input_tokens=50, writes=10),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cachedInputTokens"] == 60
    assert usage.tokens["cacheWriteInputTokens"] == 5


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize(
    "confirmed",
    [
        "reads",
        "writes",
        "reasoning",
        "reads_only",
        "higher_reasoning",
        "explicit_zero",
        "higher_reads",
    ],
)
def test_replay_keeps_the_cache_count_confirmed_by_the_thread(
    scan_usage, tmp_path, position, confirmed
):
    first, second, third = _receipts_with_missing_cache_counts()
    reasoning = {"reasoning": 1, "higher_reasoning": 1, "explicit_zero": 0}.get(confirmed)
    parent_reasoning = {"higher_reasoning": 2, "explicit_zero": 1}.get(confirmed, 0)
    next_reasoning = parent_reasoning or reasoning
    if confirmed != "writes":
        parent_writes = 0 if confirmed in ("reads_only", "higher_reads") else 5
        parent_reads = 55 if confirmed == "higher_reads" else 45
        thread_reads = 50 if confirmed == "higher_reads" else 55
        third["payload"]["thread_token_usage"] = _tokens(
            70, 7, cached_input_tokens=thread_reads, writes=None, reasoning=reasoning
        )
        parent = _token_event(
            START,
            70,
            7,
            cached_input_tokens=parent_reads,
            writes=parent_writes,
            reasoning=parent_reasoning,
        )
        events = [
            first,
            _token_event(
                START,
                130,
                13,
                cached_input_tokens=60 + parent_reads,
                writes=parent_writes,
                reasoning=parent_reasoning,
            ),
            _token_event(START, 60, 6, cached_input_tokens=thread_reads, writes=5),
        ]
        reports = [parent]
        if confirmed != "reads_only":
            reports.insert(
                0,
                _token_event(
                    START, 70, 7, cached_input_tokens=thread_reads, writes=5, reasoning=reasoning
                ),
            )
        following = _token_event(
            START, 80, 8, cached_input_tokens=55, writes=5, reasoning=next_reasoning
        )
    else:
        third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=None, writes=55)
        parent = _token_event(START, 60, 6)
        events = [
            first,
            _token_event(START, 120, 12, cached_input_tokens=60),
            _token_event(START, 60, 6, cached_input_tokens=5, writes=None),
        ]
        reports = [_token_event(START, 70, 7, cached_input_tokens=10, writes=None)]
        following = _token_event(START, 80, 8, cached_input_tokens=5, writes=55)
    receipts = [second, third]
    receipts[position:position] = reports
    usage = _read_worker_snapshots(
        scan_usage, tmp_path, parent, [*events, *receipts], turn="next", following=following
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cachedInputTokens"] == (65 if confirmed == "higher_reads" else 60)
    assert usage.tokens["cacheWriteInputTokens"] == 0
    assert usage.tokens["reasoningOutputTokens"] == int(parent_reasoning > 0)


@pytest.mark.parametrize("snapshot_first", [False, True])
def test_pending_zero_cannot_erase_a_workers_explicit_cache_counts(
    scan_usage, tmp_path, snapshot_first
):
    first, second, third = _worker_cache_receipts(
        [(60, 0, 0, 0), (60, 50, 5, None), (10, 0, 0, None)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=None, writes=None)
    parent = _token_event(START, 60, 6)
    events = [first, _token_event(START, 120, 12), parent, second]
    snapshot = _token_event(START, 70, 7, cached_input_tokens=None, writes=5)
    events.extend([snapshot, third] if snapshot_first else [third, snapshot])
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 80, 8, cached_input_tokens=None, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cacheWriteInputTokens"] == 5


@pytest.mark.parametrize("replay", [False, True])
def test_parent_reasoning_must_fit_the_missing_outputs(scan_usage, tmp_path, replay):
    first, second, third, fourth = _worker_cache_receipts(
        [(60, 0, 0, 0), (60, 0, 0, None), (10, 0, 0, None), (10, 0, 0, 0)]
    )
    second["payload"]["usage"]["reasoning_output_tokens"] = 1
    del third["payload"]["usage"]["cached_input_tokens"]
    for receipt in (second, third):
        del receipt["payload"]["thread_token_usage"]
    for receipt in (second, third, fourth):
        receipt["payload"]["turn_token_usage"]["reasoning_output_tokens"] = 1
    fourth["payload"]["thread_token_usage"] = _tokens(80, 8, cached_input_tokens=5)
    parent = _token_event(START, 70, 7, reasoning=3)
    events = [
        first,
        _token_event(START, 130, 13, reasoning=3),
        _token_event(START, 60, 6),
        second,
        third,
        _token_event(START, 70, 7, cached_input_tokens=5, reasoning=1),
    ]
    if replay:
        events.append(parent)
    events.append(fourth)
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 90, 9, cached_input_tokens=5, reasoning=1),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 165
    assert usage.tokens["reasoningOutputTokens"] == 1


@pytest.mark.parametrize("thread_writes", [None, 0])
def test_stale_snapshot_does_not_erase_receipt_reasoning(scan_usage, tmp_path, thread_writes):
    first, second, third = _worker_cache_receipts(
        [(60, 55, 5, 5), (60, 60, 0, None), (10, 10, 0, None)]
    )
    del second["payload"]["thread_token_usage"]
    second["payload"]["usage"]["reasoning_output_tokens"] = 1
    for receipt in (second, third):
        receipt["payload"]["turn_token_usage"]["reasoning_output_tokens"] = 1
    third["payload"]["thread_token_usage"] = _tokens(
        70, 7, cached_input_tokens=70, writes=thread_writes
    )
    events = [
        first,
        _token_event(START, 120, 12, cached_input_tokens=55, writes=5, reasoning=0),
        _token_event(START, 60, 6, cached_input_tokens=55, writes=5, reasoning=0),
        second,
        third,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6),
        events,
        turn="next",
        following=_token_event(START, 80, 8, cached_input_tokens=70, reasoning=1),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["reasoningOutputTokens"] == 1


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize(("reads", "writes"), [(None, None), (55, 5)])
def test_stale_cache_counts_do_not_discard_reasoning_after_reset(
    scan_usage, tmp_path, snapshot_first, reads, writes
):
    first, second, third = _worker_cache_receipts(
        [(60, 55, 5, 5), (60, 60, 0, None), (10, 10, 0, None)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=70, writes=None)
    snapshot = _token_event(START, 70, 7, cached_input_tokens=reads, writes=writes, reasoning=1)
    events = [
        first,
        _token_event(START, 120, 12, cached_input_tokens=55, writes=5),
        _token_event(START, 60, 6, cached_input_tokens=55, writes=5),
        second,
    ]
    events.extend([snapshot, third] if snapshot_first else [third, snapshot])
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6),
        events,
        turn="next",
        following=_token_event(START, 80, 8, cached_input_tokens=70, reasoning=1),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cacheWriteInputTokens"] == 5
    assert usage.tokens["reasoningOutputTokens"] == 0


@pytest.mark.parametrize("replay_first", [False, True])
def test_replayed_receipt_does_not_end_a_pending_reset(scan_usage, tmp_path, replay_first):
    first, second, third = _worker_cache_receipts([(60, 0, 0, 0), (60, 0, 5, 5), (10, 0, 0, 5)])
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(70, 7, writes=5)
    restart = _task(START, "task_started", "turn-scan-worker")
    events = [
        first,
        _token_event(START, 120, 12),
        _token_event(START, 60, 6, writes=5),
        second,
        restart,
    ]
    snapshot = _token_event(START, 70, 7, writes=5)
    events.extend([second, snapshot] if replay_first else [snapshot, second])
    events.extend([restart, third])
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6),
        events,
        turn="next",
        following=_token_event(START, 80, 8, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cacheWriteInputTokens"] == 5


@pytest.mark.parametrize("writes", [None, 5])
def test_repeated_parent_cannot_reduce_known_writes_after_a_reset(scan_usage, tmp_path, writes):
    first, second, third = _worker_cache_receipts(
        [(60, 0, 0, 0), (60, 0, writes, writes), (10, 0, 0, 5)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = {
        **_tokens(70, 7, writes=5),
        "cache_write_input_tokens_reported": False,
    }
    parent = _token_event(START, 60, 6, writes=0)
    events = [
        first,
        _token_event(START, 120, 12, writes=0),
        _token_event(START, 60, 6, writes=5),
        second,
        parent,
        _token_event(START, 70, 7, writes=None),
        third,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 80, 8, writes=5),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cacheWriteInputTokens"] == (writes or 0)


@pytest.mark.parametrize("repeat_parent", [False, True])
def test_omitted_reads_cannot_confirm_a_repeated_parent_zero(scan_usage, tmp_path, repeat_parent):
    first, second, third = _worker_cache_receipts([(60, 0, 0, 0), (60, 0, 0, 0), (10, 0, 0, 0)])
    del second["payload"]["thread_token_usage"]
    del second["payload"]["usage"]["cached_input_tokens"]
    second["payload"]["usage"]["reasoning_output_tokens"] = 1
    for receipt in (second, third):
        receipt["payload"]["turn_token_usage"]["reasoning_output_tokens"] = 1
        del receipt["payload"]["turn_token_usage"]["cached_input_tokens"]
    third["payload"]["thread_token_usage"] = _tokens(70, 7, cached_input_tokens=None)
    parent = _token_event(START, 60, 6, reasoning=0)
    events = [
        first,
        _token_event(START, 120, 12),
        _token_event(START, 60, 6, cached_input_tokens=5, reasoning=1),
        second,
    ]
    if repeat_parent:
        events.append(parent)
    events.extend([_token_event(START, 70, 7, cached_input_tokens=None), third])
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 80, 8, cached_input_tokens=5, reasoning=1),
    )
    assert not usage.warnings
    assert usage.tokens["cachedInputTokens"] == 0
    assert usage.tokens["reasoningOutputTokens"] == 1


@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("reasoning", [None, 1])
def test_lower_write_count_matches_receipts_after_a_reset(scan_usage, tmp_path, partial, reasoning):
    first, second, third = _worker_cache_receipts([(60, 0, 10, 10), (60, 0, 5, 5), (10, 0, 5, 10)])
    del second["payload"]["thread_token_usage"]
    if partial:
        del second["payload"]["usage"]["cached_input_tokens"]
        third["payload"]["usage"]["cache_write_input_tokens_reported"] = False
    third["payload"]["thread_token_usage"] = {
        **_tokens(70, 7, writes=10),
        "cache_write_input_tokens_reported": False,
    }
    events = [
        first,
        _token_event(START, 120, 12, writes=10),
        _token_event(START, 60, 6, writes=10),
        second,
        _token_event(START, 60, 6, writes=5, reasoning=reasoning),
        _token_event(START, 70, 7, writes=None),
        third,
    ]
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6),
        events,
        turn="next",
        following=_token_event(START, 80, 8, writes=10, reasoning=reasoning),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    assert usage.tokens["cacheWriteInputTokens"] == 20
    assert usage.tokens["reasoningOutputTokens"] == 0


@pytest.mark.parametrize("resume", [None, "before_receipt", "after_receipt"])
def test_sparse_snapshots_keep_earlier_writes_until_the_thread_confirms_a_reset(
    scan_usage, tmp_path, resume
):
    first, second, third = _worker_cache_receipts(
        [(60, 0, 0, 0), (60, 0, None, None), (10, 0, 5, None)]
    )
    del second["payload"]["thread_token_usage"]
    third["payload"]["thread_token_usage"] = _tokens(70, 7, writes=None)
    events = [
        first,
        _token_event(START, 120, 12, writes=0),
        _token_event(START, 60, 6, writes=5),
        _token_event(START, 60, 6, writes=None),
    ]
    snapshot = _token_event(START, 70, 7, writes=None)
    restart = _task(START, "task_started", "turn-scan-worker")
    if resume == "before_receipt":
        events.extend([restart, snapshot, restart, second])
    elif resume == "after_receipt":
        events.extend([second, restart, snapshot, restart])
    else:
        events.extend([snapshot, second])
    events.append(third)
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        _token_event(START, 60, 6, writes=0),
        events,
        turn="next",
        following=_token_event(START, 80, 8, writes=12),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 154
    # Five writes on the last receipt and two more on the next turn.
    assert usage.tokens["cacheWriteInputTokens"] == 7


@pytest.mark.parametrize("position", [4, 5])
def test_repeating_parent_cannot_erase_receipt_writes(scan_usage, tmp_path, position):
    parent = _token_event(START, 60, 6)
    first, second, third = _worker_cache_receipts(
        [(50, 0, None, None), (10, 0, 10, None), (10, 0, 0, 10)]
    )
    third["payload"]["thread_token_usage"]["cache_write_input_tokens_reported"] = False
    events = [first, second, _token_event(START, 60, 6, writes=10), parent, third]
    events.insert(position, _token_event(START, 70, 7, writes=None))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 80, 8, writes=10),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 88
    assert usage.tokens["cacheWriteInputTokens"] == 10


@pytest.mark.parametrize("position", [2, 3])
@pytest.mark.parametrize(
    ("receipt_writes", "snapshot_writes", "thread_writes", "resume", "confirm"),
    [
        (5, None, 5, False, False),
        (5, 10, 10, False, False),
        (0, None, 5, True, False),
        (0, None, 5, True, True),
    ],
)
def test_complete_thread_report_can_rule_out_tentative_parent_writes(
    scan_usage, tmp_path, position, receipt_writes, snapshot_writes, thread_writes, resume, confirm
):
    parent = _token_event(START, 60, 6, cached_input_tokens=50, writes=5)
    first, second, third = _worker_cache_receipts(
        [(60, 50, None, None), (10, 5, receipt_writes, receipt_writes), (10, 0, 0, thread_writes)]
    )
    second["payload"]["thread_token_usage"]["cache_write_input_tokens_reported"] = False
    events = [
        first,
        parent,
        second,
        third,
        _token_event(START, 80, 8, cached_input_tokens=55, writes=None),
    ]
    events.insert(
        position, _token_event(START, 70, 7, cached_input_tokens=55, writes=snapshot_writes)
    )
    if confirm:
        events.insert(
            events.index(third), _token_event(START, 70, 7, cached_input_tokens=55, writes=5)
        )
    if resume:
        events.insert(events.index(third), _task(START, "task_started", "turn-scan-worker"))
    usage = _read_worker_snapshots(
        scan_usage,
        tmp_path,
        parent,
        events,
        turn="next",
        following=_token_event(START, 90, 9, cached_input_tokens=55, writes=thread_writes),
    )
    assert not usage.warnings
    assert usage.tokens["totalTokens"] == 99
    assert usage.tokens["cacheWriteInputTokens"] == receipt_writes
