"""Merge usage coverage across observations without losing known gaps."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta
from itertools import permutations

import pytest
from test_workbench_scan_usage import (
    COMPLETION,
    _allowance_event,
    _append,
    _response_event,
    _rollout,
    _task,
    _token_event,
    _tokens,
    _worker_limited_receipt,
)
from test_workbench_scan_usage import deep as deep
from workbench_test_support import usage_counts as _counts


def _stored_cost(deep):
    with closing(sqlite3.connect(deep.state_dir / "workbench.sqlite3")) as db:
        (raw,) = db.execute("SELECT cost_json FROM scans WHERE id = ?", (deep.scan_id,)).fetchone()
    return json.loads(raw)


def scoped_usage(source, threads, seconds, input_tokens, output_tokens=0):
    return {
        "coverage": "complete",
        "coverageScope": [f"thread:{thread}" for thread in threads],
        "threadCount": len(threads),
        "source": source,
        "observedAt": f"2026-01-01T00:00:0{seconds}Z",
        **_counts(input_tokens, 0, output_tokens),
    }


@pytest.mark.parametrize(
    ("previous_input", "previous_output", "latest_roles"),
    [(21, 8, True), (37, 8, True), (20, 9, True), (21, 8, False)],
    ids=["equal-subtotal", "older-larger-subtotal", "different-token-fields", "no-latest-roles"],
)
def test_coverage_counts_and_roles_follow_the_latest_observation(
    workbench_api, previous_input: int, previous_output: int, latest_roles: bool
) -> None:
    merge = workbench_api["_WORKBENCH_DB_CONTEXT"].scan_usage.merge_scan_usage_fields
    previous = {
        **scoped_usage("codex_runtime", ["parent"], 0, previous_input, previous_output),
        "byRole": {
            "parent": {"threadCount": 1, **_counts(previous_input, 0, previous_output)},
            "workers": {"threadCount": 0, **_counts(0, 0, 0)},
        },
    }
    source = "codex_rollout" if latest_roles else "codex_runtime"
    observed = scoped_usage(source, ["parent", "worker"], 1, 21, 8)
    observed["cacheWriteInputTokensReported"] = False
    if latest_roles:
        observed["byRole"] = {
            "parent": {
                "threadCount": 1,
                "cacheWriteInputTokensReported": False,
                **_counts(21, 0, 8),
            },
            "workers": {"threadCount": 1, **_counts(0, 0, 0)},
        }
    merged = merge({"usage": previous}, {"usage": observed})
    usage = merged["usage"]
    assert usage["threadCount"] == 2
    assert usage["coverage"] == "complete"
    assert usage["coverageScope"] == observed["coverageScope"]
    assert usage["observedAt"] == observed["observedAt"]
    for field, value in _counts(previous_input, 0, previous_output).items():
        assert usage[field] == value
    if latest_roles and (previous_input, previous_output) == (21, 8):
        assert usage["byRole"] == observed["byRole"]
    else:
        assert "byRole" not in usage
    assert json.loads(workbench_api["parse_scan_cost"](json.dumps(merged))) == merged
    assert merge({"usage": observed}, {"usage": previous}) == merged
    assert merge(merged, {"usage": previous}) == merged


@pytest.mark.parametrize(
    ("previous_threads", "previous_tokens", "new_threads", "new_tokens", "combined_tokens"),
    [
        (["parent", "validation"], 1_000, ["parent", "worker"], 1_200, 1_400),
        (["parent", "validation"], 1_000, ["parent"], 1_200, 1_400),
        (["parent", "validation", "worker"], 1_010, ["parent", "worker"], 910, 1_110),
        (["validation"], 200, ["parent"], 800, 1_000),
    ],
    ids=["incomparable", "narrower-larger", "narrower-smaller", "disjoint"],
)
def test_newer_scoped_subtotals_need_encompassing_complete_evidence(
    workbench_api,
    previous_threads: list[str],
    previous_tokens: int,
    new_threads: list[str],
    new_tokens: int,
    combined_tokens: int,
) -> None:
    merge = workbench_api["_WORKBENCH_DB_CONTEXT"].scan_usage.merge_scan_usage_fields
    previous = scoped_usage("codex_runtime", previous_threads, 0, previous_tokens)
    observed = scoped_usage("codex_rollout", new_threads, 1, new_tokens)
    partial = merge({"usage": previous}, {"usage": observed})
    assert partial["usage"]["totalTokens"] == max(previous_tokens, new_tokens)
    assert partial["usage"]["coverage"] == "partial"
    assert partial["usage"]["warnings"] == ["usage_scope_incomplete"]
    assert partial["usage"]["coverageScope"] == sorted(
        set(previous["coverageScope"]) | set(observed["coverageScope"])
    )
    assert partial["usage"]["observedAt"] == observed["observedAt"]
    assert partial["usage"]["threadCount"] == len(new_threads)
    assert merge({"usage": observed}, {"usage": previous}) == partial
    assert merge(partial, {"usage": previous}) == partial

    complete = {
        **previous,
        "coverageScope": partial["usage"]["coverageScope"],
        "threadCount": len(partial["usage"]["coverageScope"]),
        "observedAt": "2026-01-01T00:00:02Z",
        **_counts(combined_tokens, 0, 0),
    }
    resolved = merge(partial, {"usage": complete})
    assert resolved["usage"] == complete
    assert merge(resolved, partial) == resolved
    assert merge(resolved, {"usage": observed}) == resolved


def test_legacy_partial_without_scope_does_not_claim_resolved_coverage(workbench_api) -> None:
    merge = workbench_api["_WORKBENCH_DB_CONTEXT"].scan_usage.merge_scan_usage_fields
    partial = {
        "coverage": "partial",
        "source": "codex_runtime",
        "threadCount": 1,
        "missingThreadCount": 1,
        **_counts(40, 0, 5),
    }
    complete = {
        "coverage": "complete",
        "coverageScope": ["thread:scan-parent"],
        "source": "codex_rollout",
        "threadCount": 1,
        **_counts(50, 0, 8),
    }
    merged = merge({"usage": partial}, {"usage": complete})["usage"]
    assert merged["coverage"] == "partial"
    assert merged["totalTokens"] == 58
    assert merged["missingThreadCount"] == 1
    assert "coverageScope" not in merged


def test_unscoped_complete_observation_keeps_known_gap_identity(workbench_api) -> None:
    merge = workbench_api["_WORKBENCH_DB_CONTEXT"].scan_usage.merge_scan_usage_fields
    partial = {
        "coverage": "partial",
        "coverageScope": ["thread:scan-parent", "thread:missing-worker"],
        "source": "codex_runtime",
        "threadCount": 1,
        "missingThreadCount": 1,
        **_counts(40, 0, 5),
    }
    legacy_complete = {
        "coverage": "complete",
        "source": "codex_runtime",
        "threadCount": 2,
        **_counts(50, 0, 8),
    }
    merged = merge({"usage": partial}, {"usage": legacy_complete})
    assert merged["usage"]["coverage"] == "partial"
    assert merged["usage"]["coverageScope"] == partial["coverageScope"]
    resolved = merge(
        merged,
        {"usage": {**legacy_complete, "coverageScope": partial["coverageScope"]}},
    )
    assert resolved["usage"]["coverage"] == "complete"
    assert not resolved["usage"].get("missingThreadCount")


def test_native_worker_can_use_an_earlier_compatible_subtotal(deep):
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    deep.write_rollout(
        "worker", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    for attempt, (reads, writes) in enumerate(((0, 12), (140, 0)), 1):
        tokens = _tokens(150, cached_input_tokens=reads, writes=writes)
        tokens["cache_write_input_tokens_reported"] = False
        deep.receipt("worker", tokens, attempt=attempt, delay=attempt)
        saved = deep.fail()["scan"]["usage"]
    fresh = deep.read_usage()
    assert saved["cachedInputTokens"] == fresh["cachedInputTokens"] == 0
    assert saved["cacheWriteInputTokens"] == fresh["cacheWriteInputTokens"] == 12
    assert saved["byRole"] == fresh["byRole"]


def test_sdk_subtotal_does_not_advance_a_native_worker_event(deep):
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    worker = deep.write_rollout(
        "worker", [_token_event(deep.started_at, 150, writes=None)], parent="scan-parent"
    )
    for attempt, (reads, writes) in enumerate(((0, 12), (140, 0)), 1):
        tokens = _tokens(150, cached_input_tokens=reads, writes=writes)
        tokens["cache_write_input_tokens_reported"] = False
        deep.receipt("worker", tokens, attempt=attempt, delay=attempt + 1)
    saved = deep.fail()["scan"]["usage"]
    assert saved["cacheWriteInputTokens"] == 12

    # The correction predates both SDK observations but follows the rollout.
    at = deep.started_at + timedelta(microseconds=1)
    _append(worker, _token_event(at, 150, cached_input_tokens=140, writes=None))
    fresh = deep.read_usage()
    retried = deep.fail()["scan"]["usage"]
    assert fresh["cachedInputTokens"] == retried["cachedInputTokens"] == 140
    assert fresh["cacheWriteInputTokens"] == retried["cacheWriteInputTokens"] == 0
    assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == deep.started_at
    assert datetime.fromisoformat(retried["tokensUpdatedAt"]) == at


@pytest.mark.parametrize("worker_exists", [False, True])
def test_worker_keeps_sdk_writes_when_the_rollout_catches_up(deep, worker_exists):
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    if worker_exists:
        worker = deep.write_rollout(
            "worker", [_token_event(deep.started_at, 100, writes=None)], parent="scan-parent"
        )
    first = {**_tokens(150), "cache_write_input_tokens_reported": False}
    deep.receipt("worker", first, delay=2)
    saved = deep.fail()["scan"]["usage"]
    assert saved["totalTokens"] == 150
    assert saved["cacheWriteInputTokens"] == 0

    # The rollout catches up after the save. Its event predates both receipts.
    at = deep.started_at + timedelta(microseconds=1)
    event = _token_event(at, 150, writes=None)
    if worker_exists:
        _append(worker, event)
    else:
        deep.write_rollout("worker", [event], parent="scan-parent")
    deep.receipt("worker", {**first, "cache_write_input_tokens": 12}, attempt=2, delay=3)
    fresh = deep.read_usage()
    retried = deep.fail()["scan"]["usage"]
    assert fresh["cacheWriteInputTokens"] == retried["cacheWriteInputTokens"] == 12
    assert retried["byRole"] == fresh["byRole"]
    assert datetime.fromisoformat(retried["tokensUpdatedAt"]) == at


@pytest.mark.parametrize("reported", [True, False])
def test_another_worker_rollout_cannot_hide_a_cache_correction(deep, reported):
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    first = {**_tokens(150, writes=12), "cache_write_input_tokens_reported": False}
    second = _tokens(150, cached_input_tokens=140)
    deep.receipt("worker-a", first, attempt=1, delay=1)
    deep.receipt(
        "worker-b", {**second, "cache_write_input_tokens_reported": reported}, attempt=2, delay=2
    )
    saved = deep.fail()["scan"]["usage"]
    assert saved["cacheWriteInputTokens"] == 12

    # B's rollout arrives after the save but predates its SDK receipt.
    # Its timestamp must not make the new reading for A look stale.
    at = deep.started_at + timedelta(microseconds=1)
    deep.write_rollout(
        "worker-b", [_token_event(at, 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.receipt(
        "worker-a", {**second, "cache_write_input_tokens_reported": False}, attempt=3, delay=3
    )
    fresh = deep.read_usage()
    retried = deep.fail()["scan"]["usage"]
    assert fresh["cachedInputTokens"] == retried["cachedInputTokens"] == 280
    assert fresh["cacheWriteInputTokens"] == retried["cacheWriteInputTokens"] == 0
    assert retried["byRole"] == fresh["byRole"]
    assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == deep.started_at
    assert datetime.fromisoformat(retried["tokensUpdatedAt"]) == at


@pytest.mark.parametrize("keep_partial", [False, True])
def test_superseded_worker_rollout_does_not_date_a_retry(deep, keep_partial):
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    worker = deep.write_rollout(
        "worker",
        [
            _token_event(
                deep.started_at + timedelta(microseconds=1),
                150 if keep_partial else 100,
                writes=None if keep_partial else 0,
            )
        ],
        parent="scan-parent",
    )
    deep.receipt("worker", _tokens(150, writes=12), delay=2)
    saved = deep.fail()["scan"]["usage"]
    assert saved["cacheWriteInputTokens"] == 12
    if not keep_partial:
        worker.unlink()
    deep.receipt("worker", _tokens(150, cached_input_tokens=140), attempt=2, delay=3)
    fresh = deep.read_usage()
    retried = deep.fail()["scan"]["usage"]
    assert fresh["cachedInputTokens"] == retried["cachedInputTokens"] == 140
    assert fresh["cacheWriteInputTokens"] == retried["cacheWriteInputTokens"] == 0
    assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == deep.started_at


@pytest.mark.parametrize("interrupted", ["none", "missing", "corrected"])
@pytest.mark.parametrize(
    "saved_time, extra_ns, expected", [(2, "", 3), (1, "", 12), (2, "001", 12)]
)
def test_older_runtime_record_can_identify_an_sdk_observation(
    deep, saved_time, extra_ns, expected, interrupted
):
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    receipt = deep.receipt("worker", _tokens(150, writes=12), delay=2)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    # Older collectors stamped the aggregate with the SDK observation at +2.
    # A different timestamp can be a real rollout event and must still win.
    at = deep.started_at + timedelta(microseconds=saved_time)
    stamp = at.isoformat(timespec="microseconds").replace("+00:00", extra_ns + "Z")
    with closing(sqlite3.connect(deep.state_dir / "workbench.sqlite3")) as db, db:
        db.execute(
            "UPDATE scans SET cost_json = json_set(json_remove(cost_json, '$.rolloutTokenTime', '$.rolloutTimes'), "
            "'$.usage.tokensUpdatedAt', ?) WHERE id = ?",
            (stamp, deep.scan_id),
        )
    if interrupted != "none":
        data = receipt.read_bytes()
        receipt.unlink()
        if interrupted == "corrected":
            deep.receipt("worker", _tokens(150, writes=3), attempt=2, delay=3)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
        retained = _stored_cost(deep)
        assert retained["tokenAttempts"] == [f"worker-attempt:{receipt.stem}"]
        if interrupted == "corrected":
            assert (
                len(
                    [
                        key
                        for key in retained["usage"]["coverageScope"]
                        if key.startswith("worker-attempt:")
                    ]
                )
                == 2
            )
        receipt.write_bytes(data)
    deep.receipt("worker", _tokens(150, writes=3), attempt=2, delay=3)
    assert deep.read_usage()["cacheWriteInputTokens"] == 3
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected


def _save_overlapping_attempts(deep, *, legacy, smaller):
    at = deep.started_at + timedelta(microseconds=2)
    deep.write_parent_rollout([_token_event(at, 100, writes=4)])
    deep.receipt("worker", _tokens(150, writes=12), delay=1 if smaller else 2)
    if smaller:
        deep.receipt("worker", _tokens(120, writes=1), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    if legacy:
        with closing(sqlite3.connect(deep.state_dir / "workbench.sqlite3")) as db, db:
            db.execute(
                "UPDATE scans SET cost_json = json_remove(cost_json, '$.rolloutTokenTime', '$.rolloutTimes') WHERE id = ?",
                (deep.scan_id,),
            )
    return at


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("smaller", [False, True])
def test_parent_timestamp_can_match_a_worker_receipt(deep, legacy, smaller):
    at = _save_overlapping_attempts(deep, legacy=legacy, smaller=smaller)
    earlier = deep.started_at + timedelta(microseconds=1)
    _rollout(deep.target.parent, "scan-parent", [_token_event(earlier, 100, writes=1)])
    assert deep.read_usage()["cacheWriteInputTokens"] == 13
    for _ in range(2):
        retried = deep.fail()["scan"]["usage"]
        assert retried["cacheWriteInputTokens"] == 16
        assert datetime.fromisoformat(retried["tokensUpdatedAt"]) == at


@pytest.mark.parametrize(
    "legacy, smaller, expected", [(False, False, 12), (True, True, 12), (True, False, 3)]
)
def test_worker_observation_must_have_contributed_to_the_saved_count(
    deep, legacy, smaller, expected
):
    _save_overlapping_attempts(deep, legacy=legacy, smaller=smaller)
    _rollout(deep.target.parent, "scan-parent", [_token_event(deep.started_at, 100, writes=4)])
    deep.receipt("worker", _tokens(150, writes=3), attempt=3, delay=3)
    assert deep.read_usage()["cacheWriteInputTokens"] == 7
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 4 + expected


def test_sdk_clock_marker_is_private_to_saved_usage(deep, workbench_api):
    _save_overlapping_attempts(deep, legacy=False, smaller=True)
    public = deep.saved()
    assert "rolloutTokenTime" not in public
    assert "rolloutTokenTime" not in public["usage"]
    stored = _stored_cost(deep)
    assert stored["rolloutTokenTime"] is True
    times = stored["rolloutTimes"]
    assert times == {"thread:scan-parent": public["usage"]["tokensUpdatedAt"]}
    counts = stored["rolloutCounts"]
    assert counts["thread:scan-parent"]["cacheWriteInputTokens"] == 4
    assert counts["thread:worker"]["cacheWriteInputTokens"] == 12
    assert "rolloutCounts" not in public and "rolloutCounts" not in public["usage"]
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({"usage": stored["usage"], "rolloutCounts": counts})
        )
    record = {"usage": stored["usage"], "rolloutTimes": times, "rolloutCounts": counts}
    assert json.loads(workbench_api["encode_scan_cost"](record)) == record
    at = (deep.started_at + timedelta(microseconds=1)).isoformat()
    observations = {"thread:worker": at}
    dated = {**record, "sdkObservedAt": observations}
    assert json.loads(workbench_api["encode_scan_cost"](dated)) == dated
    assert (
        workbench_api["_WORKBENCH_DB_CONTEXT"].scan_usage.merge_scan_usage_fields(dated)[
            "sdkObservedAt"
        ]
        == observations
    )
    for invalid in [{"thread:other": at}, {"thread:worker": "bad"}]:
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"]({**record, "sdkObservedAt": invalid})
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({"usage": stored["usage"], "sdkObservedAt": observations})
        )
    partial = {**counts["thread:worker"], "cacheWriteInputTokensReported": False}
    borrowed = {
        **dated,
        "rolloutCounts": {**counts, "thread:worker": partial},
        "sdkWriteObservedAt": {"thread:worker": deep.at(0).isoformat()},
    }
    encoded = workbench_api["encode_scan_cost"](borrowed)
    assert json.loads(encoded) == borrowed
    scan_usage = workbench_api["_WORKBENCH_DB_CONTEXT"].scan_usage
    assert "sdkWriteObservedAt" not in scan_usage.stored_scan_cost_fields(encoded)
    precise = {
        **borrowed,
        "sdkObservedAt": {"thread:worker": "2026-01-01T00:00:01.000000002Z"},
        "sdkWriteObservedAt": {"thread:worker": "2026-01-01T00:00:01.000000001Z"},
    }
    raw = workbench_api["encode_scan_cost"](precise)
    restored = scan_usage.stored_scan_cost_fields(raw, for_merge=True)
    merged = scan_usage.merge_scan_usage_fields(restored)
    assert merged["sdkWriteObservedAt"] == precise["sdkWriteObservedAt"]
    assert merged["sdkObservedAt"] == precise["sdkObservedAt"]
    assert json.loads(workbench_api["encode_scan_cost"](merged)) == merged
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["encode_scan_cost"](
            {**precise, "sdkWriteObservedAt": precise["sdkObservedAt"]}
        )
    saved = scan_usage.stored_scan_cost_fields(encoded, for_merge=True)
    assert (
        scan_usage.merge_scan_usage_fields(saved)["sdkWriteObservedAt"]
        == borrowed["sdkWriteObservedAt"]
    )
    for invalid in [{"thread:worker": at}, {"thread:other": at}, {"thread:worker": "bad"}]:
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"]({**borrowed, "sdkWriteObservedAt": invalid})
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({"usage": stored["usage"], "sdkWriteObservedAt": observations})
        )
    cutoffs = {"thread:worker": {"thread:scan-parent": at}}
    saved = {**record, "sdkCutoffs": cutoffs}
    assert json.loads(workbench_api["encode_scan_cost"](saved)) == saved
    confirmed = {**record, "sdkCutoffs": {"thread:worker": {**times, "thread:worker": at}}}
    assert json.loads(workbench_api["encode_scan_cost"](confirmed)) == confirmed
    compact = {**record, "sdkConfirmations": {"thread:worker": at}}
    assert json.loads(workbench_api["encode_scan_cost"](compact)) == compact
    merge = workbench_api["_WORKBENCH_DB_CONTEXT"].scan_usage.merge_scan_usage_fields
    for previous in (confirmed, compact):
        merged = merge(previous)
        assert merged["sdkConfirmations"] == compact["sdkConfirmations"]
        assert "sdkCutoffs" not in merged
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](json.dumps(compact))
    usage_only = {"usage": stored["usage"]}
    assert json.loads(workbench_api["parse_scan_cost"](json.dumps(usage_only))) == usage_only
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({**usage_only, "sdkConfirmations": compact["sdkConfirmations"]})
        )
    write_time = {"thread:worker": deep.at(0).isoformat()}
    promoted = {**compact, "rolloutTimes": {**times, "thread:worker": at}}
    assert json.loads(workbench_api["encode_scan_cost"](promoted)) == promoted
    rows = [
        {
            "inputTokens": 100,
            "cachedInputTokens": 0,
            "cacheWriteInputTokens": 12,
            "at": deep.at(0).isoformat(),
        },
        {"inputTokens": 50, "cachedInputTokens": 0, "cacheWriteInputTokens": 0, "at": at},
    ]
    counters = {"thread:worker": rows}
    floor = {"writes": 9, "at": deep.at(0).isoformat()}
    mixed = {
        **borrowed,
        "rolloutTimes": promoted["rolloutTimes"],
        "rolloutWriteTimes": {"thread:worker": None},
        "rolloutWriteFloors": {"thread:worker": floor},
    }
    encoded = workbench_api["encode_scan_cost"](mixed)
    assert "rolloutWriteFloors" not in scan_usage.stored_scan_cost_fields(encoded)
    restored = scan_usage.stored_scan_cost_fields(encoded, for_merge=True)
    assert merge(restored)["rolloutWriteFloors"] == mixed["rolloutWriteFloors"]
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({**usage_only, "rolloutWriteFloors": mixed["rolloutWriteFloors"]})
        )
    for change in ({"at": deep.at(3).isoformat()}, {"writes": 12}, {"writes": True}, {"writes": 0}):
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"](
                {**mixed, "rolloutWriteFloors": {"thread:worker": {**floor, **change}}}
            )

    # Later, smaller minimums survive a save. Equal or larger counts
    # would supersede the first one, and cannot be a second minimum.
    later = {"writes": 7, "at": at}

    def with_later(rows):
        return {**mixed, "rolloutWriteFloors": {"thread:worker": {**floor, "later": rows}}}

    history = with_later([later])
    encoded = workbench_api["encode_scan_cost"](history)
    restored = scan_usage.stored_scan_cost_fields(encoded, for_merge=True)
    assert merge(restored)["rolloutWriteFloors"] == history["rolloutWriteFloors"]
    for invalid in (
        [],
        [None],
        [floor],
        [later, later],
        [{**later, "writes": 9}],
        [{**later, "at": deep.at(3).isoformat()}],
    ):
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"](with_later(invalid))

    # A complete count can predate confirmation of part of that count.
    complete = {
        **promoted,
        "rolloutWriteTimes": write_time,
        "rolloutWriteFloors": {"thread:worker": {"writes": 9, "at": at}},
    }
    encoded = workbench_api["encode_scan_cost"](complete)
    restored = scan_usage.stored_scan_cost_fields(encoded, for_merge=True)
    assert merge(restored)["rolloutWriteFloors"] == complete["rolloutWriteFloors"]
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["encode_scan_cost"](
            {**complete, "rolloutWriteFloors": mixed["rolloutWriteFloors"]}
        )

    # A later lower bound can equal a complete count after a correction.
    equal = {**complete, "rolloutWriteFloors": {"thread:worker": {"writes": 12, "at": at}}}
    encoded = workbench_api["encode_scan_cost"](equal)
    restored = scan_usage.stored_scan_cost_fields(encoded, for_merge=True)
    assert merge(restored)["rolloutWriteFloors"] == equal["rolloutWriteFloors"]
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["encode_scan_cost"](
            {**complete, "rolloutWriteFloors": {"thread:worker": {"writes": 13, "at": at}}}
        )

    split = {**promoted, "rolloutWriteCounters": counters}
    assert json.loads(workbench_api["encode_scan_cost"](split)) == split
    assert merge(split)["rolloutWriteCounters"] == counters
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({**usage_only, "rolloutWriteCounters": counters})
        )
    # Rows can total less than the displayed count only while a dated
    # minimum covers the difference.
    smaller = {"thread:worker": [{**rows[0], "cacheWriteInputTokens": 3}, rows[1]]}
    raised = {**equal, "rolloutWriteCounters": smaller, "rolloutWriteTimes": {"thread:worker": at}}
    encoded = workbench_api["encode_scan_cost"](raised)
    assert "rolloutWriteCounters" not in scan_usage.stored_scan_cost_fields(encoded)
    restored = scan_usage.stored_scan_cost_fields(encoded, for_merge=True)
    assert merge(restored)["rolloutWriteCounters"] == smaller
    assert merge(restored)["rolloutWriteFloors"] == raised["rolloutWriteFloors"]

    # Replaying the same three writes with a later timestamp does not
    # contradict the worker's complete count of 12.
    parent, worker = "thread:scan-parent", "thread:worker"
    first, second = smaller[worker]
    replay = [{**first, "at": at}, second]
    events = {
        parent: scan_usage.RolloutEvent(times[parent], counts[parent]),
        worker: scan_usage.RolloutEvent(
            at, {**counts[worker], "cacheWriteInputTokens": 3}, counters=replay
        ),
    }
    usage = json.loads(encoded)["usage"]
    usage["cacheWriteInputTokens"] = 7
    usage["byRole"]["workers"]["cacheWriteInputTokens"] = 3
    scan_usage._merge_write_counters(
        usage, events, counts, raised["rolloutTimes"], raised, {parent}
    )
    assert events[worker].counters == replay
    assert usage["cacheWriteInputTokensReported"] is False
    assert not scan_usage._newer_worker_minimum(raised, events)
    result = merge(raised, collected=usage, rollout_events=events)["usage"]
    assert result["cacheWriteInputTokens"] == 16
    assert result.get("cacheWriteInputTokensReported", True)

    partial = {**counts["thread:worker"], "cacheWriteInputTokensReported": False}
    raised_partial = {**raised, "rolloutCounts": {**counts, "thread:worker": partial}}
    assert json.loads(workbench_api["encode_scan_cost"](raised_partial)) == raised_partial
    for invalid in (
        {**raised_partial, "rolloutWriteCounters": counters},
        {**promoted, "rolloutWriteCounters": smaller},
        {**complete, "rolloutWriteCounters": smaller},
        {**raised, "rolloutWriteCounters": counters},
        {
            **raised,
            "rolloutWriteFloors": {"thread:worker": {"writes": 12, "at": deep.at(0).isoformat()}},
        },
    ):
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"](invalid)

    for change in (
        {"at": deep.at(3).isoformat()},
        {"inputTokens": 49},
        {"cacheWriteInputTokens": 1},
        {"cachedInputTokens": False},
    ):
        invalid_rows = [rows[0], {**rows[1], **change}]
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"](
                {**promoted, "rolloutWriteCounters": {"thread:worker": invalid_rows}}
            )
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["encode_scan_cost"](
            {
                **promoted,
                "sdkObservedAt": observations,
                "rolloutWriteTimes": {"thread:worker": None},
            }
        )
    # A worker can confirm writes before the parent's time allows
    # its read count to become a contributor.
    for saved_count in (compact, promoted):
        separate = {**saved_count, "rolloutWriteTimes": write_time}
        assert json.loads(workbench_api["encode_scan_cost"](separate)) == separate
        assert merge(separate)["rolloutWriteTimes"] == write_time
        for invalid in [{"thread:worker": at}, {"thread:other": at}, {"thread:worker": "bad"}]:
            with pytest.raises(SystemExit, match="invalid measured"):
                workbench_api["encode_scan_cost"]({**saved_count, "rolloutWriteTimes": invalid})
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({**usage_only, "rolloutWriteTimes": write_time})
        )
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["encode_scan_cost"](
            {**promoted, "sdkConfirmations": {"thread:worker": public["usage"]["tokensUpdatedAt"]}}
        )
    for invalid in [{"thread:scan-parent": at}, {"thread:other": at}, {"thread:worker": "bad"}]:
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"]({**record, "sdkConfirmations": invalid})
    earlier = {**record, "sdkCutoffs": {"thread:worker": at}}
    assert json.loads(workbench_api["encode_scan_cost"](earlier)) == earlier
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({"usage": stored["usage"], "sdkCutoffs": cutoffs})
        )
    for invalid in [
        {"thread:scan-parent": times},
        {"thread:other": times},
        {"thread:worker": "bad"},
        {"thread:worker": {"thread:other": at}},
        {"thread:worker": {"thread:scan-parent": "bad"}},
    ]:
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"]({**record, "sdkCutoffs": invalid})
    # Older records included only counts with rollout timestamps.
    timed = {key: counts[key] for key in times}
    old = {**record, "rolloutCounts": timed}
    assert json.loads(workbench_api["encode_scan_cost"](old)) == old
    for invalid in [
        {"thread:worker": counts["thread:worker"]},
        {**counts, "thread:other": counts["thread:worker"]},
    ]:
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"]({**record, "rolloutCounts": invalid})
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["encode_scan_cost"]({**record, "rolloutCounts": {"thread:scan-parent": {}}})
    for key, value in [
        ("rolloutTimes", times),
        (
            "tokenAttempts",
            [
                item
                for item in stored["usage"]["coverageScope"]
                if item.startswith("worker-attempt:")
            ],
        ),
    ]:
        assert key not in public and key not in public["usage"]
        item = {"usage": stored["usage"], key: value}
        assert json.loads(workbench_api["encode_scan_cost"](item)) == item
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["parse_scan_cost"](json.dumps(item))
        with pytest.raises(SystemExit, match="invalid measured"):
            workbench_api["encode_scan_cost"](
                {
                    **item,
                    key: ["other"]
                    if key == "tokenAttempts"
                    else {"thread:other": public["usage"]["tokensUpdatedAt"]},
                }
            )
    receipt = {"usage": stored["usage"], "rolloutTokenTime": True}
    assert json.loads(workbench_api["encode_scan_cost"](receipt)) == receipt
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](json.dumps(receipt))
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["encode_scan_cost"]({**receipt, "rolloutTokenTime": 1})


@pytest.mark.parametrize("stale_parent", [False, True])
@pytest.mark.parametrize("repeat", ["none", "newer", "older"])
def test_partial_parent_does_not_hide_a_new_worker_write_count(deep, stale_parent, repeat):
    parent = deep.started_at + timedelta(microseconds=1)
    deep.write_parent_rollout([_token_event(parent, 100, cached_input_tokens=10, writes=None)])
    at = parent + timedelta(microseconds=1)
    worker = deep.write_rollout(
        "worker", [_token_event(at, 150, writes=None)], parent="scan-parent"
    )
    saved = deep.fail()["scan"]["usage"]
    assert saved["cacheWriteInputTokens"] == 0
    assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == at
    if stale_parent:
        _rollout(
            deep.target.parent, "scan-parent", [_token_event(deep.started_at, 100, writes=None)]
        )
    if repeat == "newer":
        _append(worker, _token_event(at + timedelta(microseconds=1), 150, writes=None))
    elif repeat == "older":
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(parent, 150, writes=None)],
            parent_thread_id="scan-parent",
        )
    deep.receipt("worker", _tokens(150, writes=12), delay=4)
    assert deep.read_usage()["cacheWriteInputTokens"] == 12
    for _ in range(2):
        retried = deep.fail()["scan"]["usage"]
        assert retried["cachedInputTokens"] == 10
        if stale_parent or repeat == "older":
            assert datetime.fromisoformat(retried["tokensUpdatedAt"]) == at
        else:
            assert retried["cacheWriteInputTokens"] == 12
            assert datetime.fromisoformat(retried["tokensUpdatedAt"]) == parent


def test_allowance_only_finalization_keeps_worker_timestamp(deep):
    parent = deep.started_at + timedelta(microseconds=1)
    at = parent + timedelta(microseconds=1)
    original = deep.write_parent_rollout(
        [_token_event(parent, 100, cached_input_tokens=10, writes=None)]
    )
    worker = deep.write_rollout(
        "worker", [_token_event(at, 150, writes=None)], parent="scan-parent"
    )
    saved = deep.complete(*COMPLETION)["scan"]["usage"]
    assert saved["cacheWriteInputTokens"] == 0
    saved_parent, saved_worker = original.read_bytes(), worker.read_bytes()
    worker.unlink()
    _rollout(deep.target.parent, "scan-parent", [_allowance_event(at, 6)])
    pending = deep.finalize(*COMPLETION)
    assert pending["completion"]["finalized"] is False
    assert pending["accountRateLimits"][0]["primary"]["usedPercent"] == 6
    original.write_bytes(saved_parent)
    worker.write_bytes(saved_worker)
    deep.receipt("worker", _tokens(150, writes=12), delay=3)
    final = deep.finalize(*COMPLETION)
    assert final["completion"]["finalized"] is True
    assert final["cacheWriteInputTokens"] == 12
    assert final["accountRateLimits"] == pending["accountRateLimits"]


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
    stored = _stored_cost(deep)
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


def test_worker_clock_does_not_belong_to_a_late_rollout_with_the_same_time(deep):
    deep.write_parent_rollout([_token_event(deep.started_at, 100, writes=None)])
    at = deep.started_at + timedelta(microseconds=3)
    deep.write_rollout(
        "worker-b", [_token_event(at, 150, cached_input_tokens=140)], parent="scan-parent"
    )
    partial = {**_tokens(150, writes=12), "cache_write_input_tokens_reported": False}
    deep.receipt("worker-a", partial, delay=5)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    deep.write_rollout("worker-a", [_token_event(at, 150, writes=None)], parent="scan-parent")
    deep.receipt("worker-a", _tokens(150, writes=12), attempt=2, delay=4)
    earlier = deep.started_at + timedelta(microseconds=1)
    _rollout(
        deep.target.parent, "worker-b", [_token_event(earlier, 150)], parent_thread_id="scan-parent"
    )
    assert deep.read_usage()["cachedInputTokens"] == 0
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == 140
        assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == at


def test_worker_clock_survives_a_smaller_reading(deep):
    deep.write_parent_rollout([_token_event(deep.started_at, 0)])
    at = deep.started_at + timedelta(microseconds=3)
    middle = deep.started_at + timedelta(microseconds=2)
    earlier = deep.started_at + timedelta(microseconds=1)
    deep.write_rollout(
        "worker-a",
        [_token_event(at, 150, cached_input_tokens=10, writes=None)],
        parent="scan-parent",
    )
    deep.write_rollout("worker-b", [_token_event(middle, 100, writes=None)], parent="scan-parent")
    saved = deep.fail()["scan"]["usage"]
    assert saved["cachedInputTokens"] == 10
    _rollout(
        deep.target.parent,
        "worker-b",
        [_token_event(earlier, 50, writes=None)],
        parent_thread_id="scan-parent",
    )
    receipt = deep.receipt("worker-a", _tokens(150, cached_input_tokens=10), delay=4)
    assert deep.read_usage()["inputTokens"] == 200
    smaller = deep.fail()["scan"]["usage"]
    assert smaller["inputTokens"] == 250
    assert datetime.fromisoformat(smaller["tokensUpdatedAt"]) == at
    receipt.unlink()
    for worker, count in (("worker-a", 150), ("worker-b", 100)):
        _rollout(
            deep.target.parent,
            worker,
            [_token_event(middle, count, writes=None)],
            parent_thread_id="scan-parent",
        )
    assert deep.read_usage()["cachedInputTokens"] == 0
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 10


@pytest.mark.parametrize("scoped", [True, False])
@pytest.mark.parametrize("smaller_attempt", [True, False])
def test_partial_usage_keeps_the_scope_of_the_winning_count(
    deep, workbench_api, scoped, smaller_attempt
):
    parent = deep.started_at + timedelta(microseconds=1)
    worker = parent + timedelta(microseconds=1)
    deep.write_parent_rollout([_token_event(parent, 100, cached_input_tokens=10, writes=None)])
    deep.write_rollout("worker", [_token_event(worker, 150, writes=None)], parent="scan-parent")
    if smaller_attempt:
        small = deep.receipt("worker", _tokens(120), delay=1)
    partial = {
        "source": "codex_runtime",
        "coverage": "partial",
        "threadCount": 1,
        "missingThreadCount": 1,
        "warnings": ["worker_usage_unavailable"],
        "observedAt": deep.started_at.isoformat(),
        **_counts(40, 0, 6),
    }
    if scoped:
        partial["coverageScope"] = ["thread:scan-parent", "thread:missing-worker"]
    saved = deep.fail("--cost-json", json.dumps({"usage": partial}))["scan"]["usage"]
    assert saved["totalTokens"] == 250
    assert saved["coverage"] == "partial"
    if scoped:
        assert "thread:missing-worker" in saved["coverageScope"]
    else:
        assert "coverageScope" not in saved
    assert "tokenScope" not in deep.saved() and "tokenScope" not in saved
    record = _stored_cost(deep)
    assert set(record["tokenScope"]) == {"thread:scan-parent", "thread:worker"}
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["parse_scan_cost"](
            json.dumps({"usage": record["usage"], "tokenScope": record["tokenScope"]})
        )
    with pytest.raises(SystemExit, match="invalid measured"):
        workbench_api["encode_scan_cost"]({**record, "tokenScope": ["thread:scan-parent"]})
    if smaller_attempt:
        small.unlink()
    deep.receipt("worker", _tokens(150, writes=12), attempt=2, delay=3)
    for _ in range(2):
        retried = deep.fail()["scan"]["usage"]
        assert retried["cacheWriteInputTokens"] == 12
        assert retried["totalTokens"] == 250
        assert retried["coverage"] == "partial"
        if scoped:
            assert "thread:missing-worker" in retried["coverageScope"]
        else:
            assert "coverageScope" not in retried


@pytest.mark.parametrize("stale", [True, False])
def test_repeated_worker_update_checks_the_other_workers_clock(deep, stale):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    first = deep.write_rollout(
        "first", [_token_event(deep.at(3), 150, writes=None)], parent="scan-parent"
    )
    deep.write_rollout(
        "second", [_token_event(deep.at(1), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    _append(first, _token_event(deep.at(4), 150, writes=None))
    deep.receipt("first", _tokens(150, writes=0), delay=5)
    _rollout(
        deep.target.parent,
        "second",
        [_token_event(deep.at(0 if stale else 2), 150)],
        parent_thread_id="scan-parent",
    )
    assert deep.read_usage()["cachedInputTokens"] == 0
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == (140 if stale else 0)


def test_multithread_restriction_retains_nanosecond_precision(workbench_api):
    api = workbench_api["_WORKBENCH_DB_CONTEXT"].scan_usage
    receipt = _worker_limited_receipt(updated=1)
    stamp = "2026-01-01T00:00:01.000000001Z"
    receipt["usage"]["tokensUpdatedAt"] = stamp
    merged = api.merge_scan_usage_fields(receipt)
    assert merged["multiThreadAt"] == stamp
    saved = api.stored_scan_cost_fields(workbench_api["encode_scan_cost"](merged), for_merge=True)
    assert saved["multiThreadAt"] == stamp
    assert api.merge_scan_usage_fields(saved) == merged


@pytest.mark.parametrize("second_time", [1, 6])
@pytest.mark.parametrize("receipt_reads", [140, 120])
def test_retry_checks_sdk_counts_when_another_worker_loses_its_rollout(
    deep, receipt_reads, second_time
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    first = deep.write_rollout(
        "first", [_token_event(deep.at(3), 150, writes=None)], parent="scan-parent"
    )
    second = deep.write_rollout(
        "second",
        [_token_event(deep.at(second_time), 150, cached_input_tokens=140)],
        parent="scan-parent",
    )
    deep.receipt("second", _tokens(150, cached_input_tokens=receipt_reads), delay=1)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    _append(first, _token_event(deep.at(4), 150, writes=None))
    second.unlink()
    deep.receipt("first", _tokens(150, writes=12), attempt=2, delay=5)
    assert deep.read_usage()["cacheWriteInputTokens"] == 12
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == 140
        assert saved["cacheWriteInputTokens"] == (12 if receipt_reads == 140 else 0)
        assert saved["coverage"] == "partial"

    if receipt_reads == 140:
        for delay in (3, 7):
            _rollout(
                deep.target.parent,
                "second",
                [_token_event(deep.at(delay), 150)],
                parent_thread_id="scan-parent",
            )
            restored = deep.fail()["scan"]["usage"]
            assert restored["cachedInputTokens"] == (140 if delay < second_time else 0)
            assert restored["cacheWriteInputTokens"] == 12


def test_sdk_fallback_must_match_the_same_workers_writes(deep):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    first = deep.write_rollout(
        "first", [_token_event(deep.at(3), 150, writes=None)], parent="scan-parent"
    )
    second = deep.write_rollout(
        "second", [_token_event(deep.at(6), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.receipt("second", _tokens(150, cached_input_tokens=140, writes=8), delay=1)
    supplement = {**_tokens(150, writes=8), "cache_write_input_tokens_reported": False}
    deep.receipt("first", supplement, attempt=2, delay=3)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 8
    _append(first, _token_event(deep.at(4), 150, writes=None))
    second.unlink()
    deep.receipt("first", _tokens(150, writes=8), attempt=3, delay=5)
    assert deep.read_usage()["cacheWriteInputTokens"] == 16
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cacheWriteInputTokens"] == 8
        assert saved["cachedInputTokens"] == 140


@pytest.mark.parametrize(("missing", "replayed"), [("first", "second"), ("second", "first")])
@pytest.mark.parametrize("delay", [3, 7])
@pytest.mark.parametrize("older_reads", [None, 140, 120])
def test_sdk_fallback_waits_for_all_worker_timestamps(deep, missing, replayed, delay, older_reads):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    original = deep.write_rollout(
        missing, [_token_event(deep.at(6), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.write_rollout(
        replayed, [_token_event(deep.at(5), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.receipt(missing, _tokens(150, cached_input_tokens=140), delay=1)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    if older_reads is None:
        original.unlink()
    else:
        _rollout(
            deep.target.parent,
            missing,
            [_token_event(deep.at(4), 150, cached_input_tokens=older_reads)],
            parent_thread_id="scan-parent",
        )
    _rollout(
        deep.target.parent,
        replayed,
        [_token_event(deep.at(delay), 150)],
        parent_thread_id="scan-parent",
    )
    assert deep.read_usage()["cachedInputTokens"] == (140 if older_reads is None else older_reads)
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == (280 if delay < 5 or older_reads == 120 else 140)
        assert saved["totalTokens"] == 400


@pytest.mark.parametrize("reads", [0, 140])
@pytest.mark.parametrize("remove_parent", [False, True])
def test_retry_checks_untimed_sdk_counts_after_all_rollouts_disappear(deep, reads, remove_parent):
    parent = deep.write_parent_rollout([], originator="codex_security_deep_scan")
    first = deep.write_rollout(
        "first", [_token_event(deep.at(5), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    second = deep.write_rollout(
        "second", [_token_event(deep.at(6), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.receipt("first", _tokens(150, cached_input_tokens=140), delay=1)
    deep.receipt("second", _tokens(150, cached_input_tokens=reads), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    if remove_parent:
        parent.unlink()
    else:
        _append(parent, _allowance_event(deep.at(7), 6))
    first.unlink()
    second.unlink()
    assert deep.read_usage()["cachedInputTokens"] == 140 + reads
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["coverage"] == "partial"
        if not remove_parent:
            assert saved["accountRateLimits"][0]["primary"]["usedPercent"] == 6
        assert saved["source"] == ("codex_runtime" if reads == 140 else "codex_rollout")
        assert saved["totalTokens"] == 300
        assert saved["cachedInputTokens"] == 280


@pytest.mark.parametrize("restored", [4, 7])
def test_retry_keeps_worker_times_when_an_older_rollout_supplies_writes(deep, restored):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    missing = deep.write_rollout(
        "missing", [_token_event(deep.at(6), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.write_rollout(
        "replayed",
        [_token_event(deep.at(5), 150, cached_input_tokens=140, writes=None)],
        parent="scan-parent",
    )
    deep.receipt("missing", _tokens(150, cached_input_tokens=140), delay=5)
    initial = deep.fail()["scan"]["usage"]
    assert initial["cachedInputTokens"] == 280
    assert initial["cacheWriteInputTokensReported"] is False
    missing.unlink()
    _rollout(
        deep.target.parent,
        "replayed",
        [_token_event(deep.at(3), 150, cached_input_tokens=140)],
        parent_thread_id="scan-parent",
    )
    upgrade = deep.fail()["scan"]["usage"]
    assert upgrade["cachedInputTokens"] == 280
    assert upgrade.get("cacheWriteInputTokensReported", True)
    _rollout(
        deep.target.parent,
        "missing",
        [_token_event(deep.at(restored), 150)],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == (280 if restored < 6 else 140)
        assert saved["totalTokens"] == 400


@pytest.mark.parametrize("replaced", [True, False])
def test_retry_cannot_date_an_older_receipt_with_an_unrelated_rollout(deep, replaced):
    deep.write_parent_rollout([_token_event(deep.at(6), 100, writes=4)])
    if replaced:
        deep.write_rollout(
            "worker", [_token_event(deep.at(1), 150, writes=None)], parent="scan-parent"
        )
    else:
        sibling = deep.write_rollout(
            "sibling", [_token_event(deep.at(0), 150)], parent="scan-parent"
        )
    deep.receipt("worker", _tokens(150, writes=3), delay=2)
    recent = deep.receipt("worker", _tokens(150, writes=12), delay=4, attempt=2)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    recent.unlink()
    _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(5), 100, writes=4)])
    if not replaced:
        _append(sibling, _token_event(deep.at(1), 150))
    assert deep.read_usage()["cacheWriteInputTokens"] == 7
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16


def _omit_untimed_count(deep):
    # Older records stored counts only for threads with a rollout.
    with closing(sqlite3.connect(deep.state_dir / "workbench.sqlite3")) as db, db:
        db.execute(
            """UPDATE scans SET cost_json = json_remove(cost_json,
                   '$.rolloutCounts."thread:second"') WHERE id = ?""",
            (deep.scan_id,),
        )


@pytest.mark.parametrize("delay", [3, 7])
@pytest.mark.parametrize("older_record", [False, True])
@pytest.mark.parametrize("save_repeat", [None, False, True])
def test_first_worker_rollout_can_correct_a_saved_sdk_count(deep, delay, older_record, save_repeat):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    deep.write_rollout(
        "first", [_token_event(deep.at(6), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    if save_repeat is not None:
        deep.write_rollout("third", [_token_event(deep.at(1), 150)], parent="scan-parent")
    deep.receipt("second", _tokens(150, cached_input_tokens=140), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    if older_record:
        _omit_untimed_count(deep)
    _rollout(
        deep.target.parent,
        "first",
        [_token_event(deep.at(4), 150, cached_input_tokens=140)],
        parent_thread_id="scan-parent",
    )
    if save_repeat is not None:
        _rollout(
            deep.target.parent,
            "third",
            [_token_event(deep.at(8), 150)],
            parent_thread_id="scan-parent",
        )
    if save_repeat:
        repeated = deep.fail()["scan"]
        assert "sdkCutoffs" not in repeated and "sdkCutoffs" not in repeated["usage"]
        assert datetime.fromisoformat(repeated["usage"]["tokensUpdatedAt"]) == deep.at(8)
    deep.write_rollout("second", [_token_event(deep.at(delay), 150)], parent="scan-parent")
    assert deep.read_usage()["cachedInputTokens"] == 140
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == (140 if delay > 6 else 280)


@pytest.mark.parametrize(("delay", "expected"), [(3, 140), (7, 0), (None, 140)])
def test_only_remaining_worker_can_correct_its_own_counts(deep, delay, expected):
    parent = deep.write_parent_rollout([], originator="codex_security_deep_scan")
    worker = deep.write_rollout("worker", [_token_event(deep.at(5), 150, cached_input_tokens=140)])
    artifact = deep.scan_dir / "artifacts" / "worker"
    deep.locate_threads({"worker": (artifact, deep.at(0))})
    deep.set_worker(str(uuid.uuid4()), artifact, 1, "worker")
    if delay is None:
        parent.unlink()
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    if delay is None:
        worker.unlink()
        deep.receipt("worker", _tokens(150), delay=1)
    else:
        parent.unlink()
        _rollout(deep.target.parent, "worker", [_token_event(deep.at(delay), 150)])
    assert deep.read_usage()["cachedInputTokens"] == 0
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == expected
        assert saved["coverage"] == "partial"


@pytest.mark.parametrize("delay", [7, 9])
def test_repeated_worker_advances_its_clock_even_if_the_parent_replays(deep, delay):
    def write_worker(offset, reads):
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(offset), 150, cached_input_tokens=reads)],
            parent_thread_id="scan-parent",
        )

    deep.write_parent_rollout([_token_event(deep.at(6), 100)])
    deep.write_rollout(
        "worker", [_token_event(deep.at(1), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(5), 100)])
    write_worker(8, 140)
    repeated = deep.fail()["scan"]["usage"]
    assert repeated["cachedInputTokens"] == 140
    write_worker(delay, 0)
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == (140 if delay < 8 else 0)
    assert datetime.fromisoformat(repeated["tokensUpdatedAt"]) == deep.at(8)


@pytest.mark.parametrize(
    ("existing", "replay"),
    [(False, None), (True, None), (True, "same"), (True, "fallback"), (True, "partial")],
)
@pytest.mark.parametrize("partial_receipt", [False, True])
def test_first_rollout_with_no_change_cannot_date_an_older_receipt(
    deep, existing, replay, partial_receipt
):
    def worker(writes):
        tokens = _tokens(150, writes=writes)
        if partial_receipt:
            tokens["cache_write_input_tokens_reported"] = False
        return tokens

    deep.write_parent_rollout([_token_event(deep.at(6), 100, writes=4)])
    deep.receipt("worker", worker(3), delay=2)
    recent = deep.receipt("worker", worker(12), delay=8, attempt=2)
    count = 150 if existing else 0
    writes = None if replay == "partial" else 0
    if existing:
        deep.receipt("sibling", _tokens(count, writes=writes), delay=3, attempt=3)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    if replay:
        deep.write_rollout(
            "sibling", [_token_event(deep.at(7), count, writes=writes)], parent="scan-parent"
        )
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    recent.unlink()
    if replay:
        events = [_token_event(deep.at(5), count, writes=0 if replay == "same" else None)]
        if replay == "partial":
            events.insert(0, _token_event(deep.at(4), 100, writes=1))
        _rollout(
            deep.target.parent,
            "sibling",
            events,
            parent_thread_id="scan-parent",
        )
    else:
        _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(5), 100, writes=4)])
        deep.write_rollout(
            "sibling", [_token_event(deep.at(7), count, writes=writes)], parent="scan-parent"
        )
    assert deep.read_usage()["cacheWriteInputTokens"] == (8 if replay == "partial" else 7)
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16

    if replay == "partial":
        # The extra write is usable once the other receipt agrees again.
        deep.receipt("worker", worker(12), delay=8, attempt=2)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 17


@pytest.mark.parametrize("save_upgrade", [False, True])
def test_replay_accepts_a_complete_write_count_for_the_same_inputs(deep, save_upgrade):
    deep.write_parent_rollout([_token_event(deep.at(6), 100, writes=4)])
    partial = {**_tokens(150, writes=3), "cache_write_input_tokens_reported": False}
    deep.receipt("worker", partial, delay=2)
    deep.receipt("sibling", _tokens(150, writes=None), delay=3, attempt=3)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 7
    deep.write_rollout(
        "sibling", [_token_event(deep.at(7), 150, writes=None)], parent="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 7
    deep.receipt("worker", _tokens(150, writes=12), delay=8, attempt=2)
    if save_upgrade:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    _rollout(
        deep.target.parent,
        "sibling",
        [_token_event(deep.at(4), 100, writes=1), _token_event(deep.at(5), 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 17


@pytest.mark.parametrize("save_sibling", [False, True])
@pytest.mark.parametrize(("idle", "keep_recent"), [(False, False), (True, False), (True, True)])
def test_partial_write_cannot_date_another_workers_older_receipt(
    deep, save_sibling, idle, keep_recent
):
    deep.write_parent_rollout([_token_event(deep.at(6), 100, writes=4)])
    deep.receipt("worker", _tokens(150, writes=3), delay=2)
    recent = deep.receipt("worker", _tokens(150, writes=12), delay=8, attempt=2)
    deep.receipt("sibling", _tokens(150, writes=None), delay=3, attempt=3)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    deep.write_rollout(
        "sibling", [_token_event(deep.at(7), 150, writes=None)], parent="scan-parent"
    )
    if save_sibling:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    if idle:
        deep.write_rollout("idle", [_token_event(deep.at(7), 0)], parent="scan-parent")
    if not keep_recent:
        recent.unlink()
    _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(5), 100, writes=4)])
    _rollout(
        deep.target.parent,
        "sibling",
        [_token_event(deep.at(4), 100, writes=1), _token_event(deep.at(8), 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    assert deep.read_usage()["cacheWriteInputTokens"] == (17 if keep_recent else 8)
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == (17 if keep_recent else 16)


@pytest.mark.parametrize("save_sibling", [False, True])
@pytest.mark.parametrize("save_change", [False, True])
@pytest.mark.parametrize(
    ("sdk", "initial", "later"), [(None, None, 0), (None, 0, None), (0, 0, None)]
)
def test_reporting_zero_writes_cannot_date_another_workers_older_receipt(
    deep, save_sibling, save_change, sdk, initial, later
):
    def partial(writes):
        return {**_tokens(150, writes=writes), "cache_write_input_tokens_reported": False}

    deep.write_parent_rollout([_token_event(deep.at(6), 100, writes=4)])
    deep.receipt("worker", partial(3), delay=2)
    recent = deep.receipt("worker", partial(12), delay=9, attempt=2)
    deep.receipt("sibling", _tokens(150, writes=sdk), delay=3, attempt=3)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    deep.write_rollout(
        "sibling", [_token_event(deep.at(7), 150, writes=initial)], parent="scan-parent"
    )
    if save_sibling:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    _rollout(
        deep.target.parent,
        "sibling",
        [_token_event(deep.at(8), 150, writes=later)],
        parent_thread_id="scan-parent",
    )
    if save_change:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    recent.unlink()
    _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(5), 100, writes=4)])
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16


def test_untimed_write_cannot_date_another_workers_older_receipt(deep):
    deep.write_parent_rollout([_token_event(deep.at(6), 100, writes=4)])
    sibling = deep.write_rollout(
        "sibling", [_token_event(deep.at(7), 150, writes=None)], parent="scan-parent"
    )
    deep.receipt("worker", _tokens(150, writes=3), delay=2)
    recent = deep.receipt("worker", _tokens(150, writes=12), delay=8, attempt=2)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16

    sibling.unlink()
    recent.unlink()
    partial = {**_tokens(150, writes=1), "cache_write_input_tokens_reported": False}
    deep.receipt("sibling", partial, attempt=3, delay=5)
    assert deep.read_usage()["cacheWriteInputTokens"] == 8
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 16
    deep.receipt("worker", _tokens(150, writes=12), delay=8, attempt=2)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 17


@pytest.mark.parametrize("complete", [False, True])
def test_restoring_writes_preserves_a_newer_read_confirmation(deep, complete):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    initial = [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)]
    if complete:
        initial = [_token_event(deep.at(7), 150, writes=12)]
    deep.write_rollout("worker", initial, parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12

    def retry(write_time, writes, read_time, reads):
        # Compare changes to the read count at the same reporting quality.
        reported = 12 if complete and reads else None
        _rollout(
            deep.target.parent,
            "worker",
            [
                _token_event(deep.at(write_time), 100, writes=writes),
                _token_event(deep.at(read_time), 150, cached_input_tokens=reads, writes=reported),
            ],
            parent_thread_id="scan-parent",
        )
        return deep.fail()["scan"]["usage"]

    saved = retry(5, 3, 9, 0)
    assert saved["cacheWriteInputTokens"] == 12
    assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == deep.at(9)
    assert retry(6, 12, 8, 40)["cachedInputTokens"] == 0
    assert retry(6, 12, 10, 40)["cachedInputTokens"] == 40


@pytest.mark.parametrize("later_reads", [False, True])
@pytest.mark.parametrize(
    "correct_reads, next_writes",
    [
        ("none", None),
        ("before", None),
        ("together", None),
        ("none", 15),
        ("before", 15),
        ("together", 15),
        ("together", 9),
    ],
)
def test_replayed_sibling_cannot_authorize_an_older_sdk_receipt(
    deep, later_reads, correct_reads, next_writes
):
    deep.write_parent_rollout([_token_event(deep.at(6), 100, writes=4)])
    initial = [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)]
    replay = [_token_event(deep.at(5), 150, writes=0)]
    if later_reads:
        initial = [_token_event(deep.at(7), 150, writes=12)]
        replay = [
            _token_event(deep.at(5), 100, writes=3),
            _token_event(deep.at(9), 150, writes=None),
        ]
    deep.write_rollout("sibling", initial, parent="scan-parent")
    if correct_reads != "none":
        deep.write_rollout(
            "third", [_token_event(deep.at(4), 150, cached_input_tokens=140)], parent="scan-parent"
        )
    deep.receipt("worker", _tokens(150, writes=3), delay=2)
    recent = deep.receipt("worker", _tokens(150, writes=12), delay=8, attempt=2)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 28
    if correct_reads != "none":
        _rollout(
            deep.target.parent,
            "third",
            [_token_event(deep.at(10), 150)],
            parent_thread_id="scan-parent",
        )
        if correct_reads == "before":
            assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 0
    if next_writes is None:
        recent.unlink()
    else:
        newest = deep.receipt("worker", _tokens(150, writes=next_writes), delay=11, attempt=3)
    _rollout(deep.target.parent, "sibling", replay, parent_thread_id="scan-parent")
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["cacheWriteInputTokens"] == 16 + (12 if next_writes is None else next_writes)
        assert usage["cachedInputTokens"] == 0
        latest = 10 if correct_reads != "none" else (9 if later_reads else 7)
        assert datetime.fromisoformat(usage["tokensUpdatedAt"]) == deep.at(latest)

    if next_writes is not None:
        # Restoring the sibling's rollout doesn't make attempt two current.
        newest.unlink()
        _rollout(deep.target.parent, "sibling", initial, parent_thread_id="scan-parent")
        for _ in range(2):
            usage = deep.fail()["scan"]["usage"]
            assert usage["cacheWriteInputTokens"] == 16 + next_writes
            assert usage["byRole"]["workers"]["cacheWriteInputTokens"] == 12 + next_writes


@pytest.mark.parametrize("save_first", [False, True])
@pytest.mark.parametrize("correction", ["none", "reads", "writes"])
@pytest.mark.parametrize("writes", [0, 4])
def test_stale_writes_allow_an_sdk_receipt_to_fill_missing_writes(
    deep, save_first, correction, writes
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    deep.write_rollout("worker", [_token_event(deep.at(3), 150, writes=None)], parent="scan-parent")
    deep.write_rollout(
        "sibling",
        [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)],
        parent="scan-parent",
    )
    if correction == "reads":
        deep.write_rollout(
            "third", [_token_event(deep.at(4), 150, cached_input_tokens=140)], parent="scan-parent"
        )
    elif correction == "writes":
        deep.write_rollout(
            "third",
            [_token_event(deep.at(4), 100, writes=12), _token_event(deep.at(10), 150, writes=None)],
            parent="scan-parent",
        )
    initial = 24 if correction == "writes" else 12
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == initial
    deep.receipt("worker", _tokens(150, writes=writes), delay=8)
    if save_first:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == initial + writes
    _rollout(
        deep.target.parent,
        "sibling",
        [_token_event(deep.at(5), 100, writes=3), _token_event(deep.at(9), 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    if correction == "reads":
        _rollout(
            deep.target.parent,
            "third",
            [_token_event(deep.at(10), 150)],
            parent_thread_id="scan-parent",
        )
    elif correction == "writes":
        _rollout(
            deep.target.parent,
            "third",
            [_token_event(deep.at(6), 150, writes=0)],
            parent_thread_id="scan-parent",
        )
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == 0
        assert saved["cacheWriteInputTokens"] == 12 + writes


@pytest.mark.parametrize("keep", ["both", "older", "neither"])
@pytest.mark.parametrize(
    "writes, delay, expected", [(15, 7, 15), (15, 11, 15), (9, 11, 12), (9, 13, 12)]
)
def test_sdk_write_update_keeps_the_later_read_time(deep, keep, writes, delay, expected):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])

    def receipt(writes, delay, attempt, reads=0):
        tokens = _tokens(150, cached_input_tokens=reads, writes=writes)
        tokens["cache_write_input_tokens_reported"] = False
        return deep.receipt("worker", tokens, delay=delay, attempt=attempt)

    older = receipt(12, 8, 1)
    latest = receipt(0, 12, 2)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    if keep != "both":
        latest.unlink()
    if keep == "neither":
        older.unlink()
    update = receipt(writes, delay, 3)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected

    # Keeping the largest subtotal must not move the read time backward.
    update.unlink()
    receipt(0, 11, 4, reads=140)
    usage = deep.fail()["scan"]["usage"]
    assert usage["cachedInputTokens"] == 0
    assert usage["cacheWriteInputTokens"] == expected
    receipt(0, 14, 5, reads=140)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140


@pytest.mark.parametrize("rollout_order", ["first", "later", "replay"])
@pytest.mark.parametrize(
    "latest, keep_older, update, expected",
    [
        (15, True, None, 15),
        (15, False, None, 15),
        (15, True, (0, 13), 15),
        (0, False, (9, 13), 12),
        (0, False, (15, 7), 15),
        (0, False, (15, 13), 15),
    ],
)
def test_rollout_reads_do_not_replace_a_missing_sdk_write_count(
    deep, latest, keep_older, update, expected, rollout_order
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])

    def rollout():
        deep.write_rollout(
            "worker", [_token_event(deep.at(7), 150, writes=None)], parent="scan-parent"
        )

    def receipt(writes, delay, attempt):
        partial = {**_tokens(150, writes=writes), "cache_write_input_tokens_reported": False}
        return deep.receipt("worker", partial, delay=delay, attempt=attempt)

    if rollout_order != "later":
        rollout()
    older = receipt(12, 8, 1)
    newest = receipt(latest, 12, 2)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == max(12, latest)
    if rollout_order == "later":
        rollout()
    elif rollout_order == "replay":
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(6), 150, writes=None)],
            parent_thread_id="scan-parent",
        )
    newest.unlink()
    if not keep_older:
        older.unlink()
    if update:
        receipt(*update, attempt=3)
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["cacheWriteInputTokens"] == expected
        assert usage["byRole"]["workers"]["cacheWriteInputTokens"] == expected
        assert usage["source"] == "codex_runtime"
    _rollout(
        deep.target.parent,
        "worker",
        [_token_event(deep.at(5), 150, writes=0)],
        parent_thread_id="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0


@pytest.mark.parametrize(
    "first, replay",
    [
        ("sdk", None),
        ("rollout", None),
        ("both", None),
        ("rollout", "reads"),
        ("both", "writes"),
        ("sdk", "writes"),
        ("rollout", "writes"),
        ("both", "more_writes"),
        ("both", "intermediate_save"),
        ("both", "without_save"),
        ("sdk", "more_writes"),
        ("both", "sdk_only"),
        ("rollout", "sdk_only"),
    ],
)
@pytest.mark.parametrize("correction, expected", [(3, 9), (4, 9), (5, 9), (6, 9), (7, 0), (8, 0)])
def test_sdk_supplement_preserves_the_rollouts_own_writes(
    deep, first, replay, correction, expected
):
    def report(at, writes):
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(at), 150, writes=writes)],
            parent_thread_id="scan-parent",
        )

    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    partial = {**_tokens(150, writes=12), "cache_write_input_tokens_reported": False}
    if first == "sdk":
        receipt = deep.receipt("worker", partial, delay=8)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
        receipt.unlink()
    rollout = deep.write_rollout(
        "worker",
        [_token_event(deep.at(6), 100, writes=9), _token_event(deep.at(7), 150, writes=None)],
        parent="scan-parent",
    )
    if first == "rollout":
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 9
    if replay == "reads":
        report(4, None)
    if first != "sdk":
        receipt = deep.receipt("worker", partial, delay=8)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    if first != "sdk":
        receipt.unlink()

    if replay == "sdk_only":
        rollout.unlink()
        larger = {**partial, "cache_write_input_tokens": 15}
        later = deep.receipt("worker", larger, delay=13, attempt=2)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 15
        later.unlink()
    if replay in ("intermediate_save", "without_save"):
        # Saving a correction below the nine confirmed writes shouldn't
        # hide a later report that adds two more.
        report(3, 10)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 10
        report(4, 0)
        if replay == "intermediate_save":
            assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 9
        report(5, 11)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 11
        if correction <= 5:
            expected = 11
    if replay in ("writes", "more_writes"):
        # Only the extra write is dated by the older complete report.
        complete = 10 if replay == "more_writes" else 9
        report(4, complete)
        usage = deep.fail()["scan"]["usage"]
        assert usage["cacheWriteInputTokens"] == complete
        assert usage.get("cacheWriteInputTokensReported") is not False

    # The zero replaces the SDK estimate. It can only replace the nine
    # writes recorded by the rollout if it comes after their own report.
    if replay == "more_writes" and correction <= 4:
        expected = 10
    report(correction, 0)
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["cacheWriteInputTokens"] == expected
        assert usage["byRole"]["workers"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("correction, expected", [(5, 12), (6, 12), (8, 0)])
def test_matching_sdk_subtotal_keeps_the_native_write_time(deep, correction, expected):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    deep.write_rollout(
        "worker",
        [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)],
        parent="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    _rollout(
        deep.target.parent,
        "worker",
        [_token_event(deep.at(9), 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    deep.receipt(
        "worker", {**_tokens(150, writes=12), "cache_write_input_tokens_reported": False}, delay=8
    )
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    _rollout(
        deep.target.parent,
        "worker",
        [_token_event(deep.at(correction), 150, writes=0)],
        parent_thread_id="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize(
    "retry, correction, expected",
    [
        ("none", 8, 0),
        ("match", 8, 0),
        ("sdk", 8, 0),
        ("sdk", 5, 12),
        ("rollout", 5, 12),
        ("rollout", 8, 0),
        ("earlier", 5, 12),
        ("earlier", 8, 0),
        ("later", 8, 12),
        ("reverse", 5, 12),
        ("reverse", 8, 0),
        ("late_parent", 5, 12),
        ("late_parent", 8, 0),
        ("sdk_only", 8, 0),
        ("sdk_only", 11, 0),
        ("sdk_only_late_parent", 8, 0),
        ("sdk_only_late_parent", 11, 0),
        ("sdk_fallback", 8, 0),
        ("sdk_fallback_late_parent", 8, 0),
        ("same_time", 8, 12),
        ("same_time", 11, 0),
        ("conflict", 5, 12),
        ("conflict", 8, 0),
    ],
)
def test_matching_sdk_rollout_keeps_the_time_of_the_last_write_report(
    deep, retry, correction, expected
):
    parent = (
        10
        if retry in ("late_parent", "same_time", "sdk_only_late_parent", "sdk_fallback_late_parent")
        else 2
    )
    deep.write_parent_rollout([_token_event(deep.at(parent), 100)])
    if retry not in ("rollout", "reverse"):
        partial = {**_tokens(150, writes=12), "cache_write_input_tokens_reported": False}
        deep.receipt("worker", partial, delay=1)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    if retry != "none":
        first = (4, 10) if retry == "reverse" else (6, 9)
        writes = (None, 12) if retry == "same_time" else (12, None)
        if retry.startswith(("sdk_only", "sdk_fallback")):
            writes = (None, None)
        path = deep.write_rollout(
            "worker",
            [
                _token_event(deep.at(first[0]), 100, writes=writes[0]),
                _token_event(deep.at(first[1]), 150, writes=writes[1]),
            ],
            parent="scan-parent",
        )
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
        if retry == "sdk" or retry.startswith("sdk_fallback"):
            path.unlink()
        elif retry == "conflict":
            _rollout(
                deep.target.parent,
                "worker",
                [_token_event(deep.at(4), 150, cached_input_tokens=40, writes=None)],
                parent_thread_id="scan-parent",
            )
        elif retry in ("earlier", "later", "rollout", "reverse"):
            at, reads = (6, 9) if retry == "reverse" else (9 if retry == "later" else 4, 10)
            _rollout(
                deep.target.parent,
                "worker",
                [
                    _token_event(deep.at(at), 100, writes=12),
                    _token_event(deep.at(reads), 150, writes=None),
                ],
                parent_thread_id="scan-parent",
            )
        if retry not in ("match", "late_parent", "sdk_only", "sdk_only_late_parent"):
            assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    events = [_token_event(deep.at(correction), 150, writes=0)]
    if retry == "none":
        deep.write_rollout("worker", events, parent="scan-parent")
    else:
        _rollout(deep.target.parent, "worker", events, parent_thread_id="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("correction, expected", [(5, 12), (6, 12), (8, 0)])
@pytest.mark.parametrize("prior_writes, another_turn", [(0, False), (4, False), (0, True)])
def test_reset_zero_uses_the_current_counters_write_time(
    deep, correction, expected, prior_writes, another_turn
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    first = [
        _token_event(deep.at(3), 100, writes=prior_writes),
        _task(deep.at(4), "task_complete", "turn-worker"),
        _task(deep.at(5), "task_started", "next"),
    ]
    if another_turn:
        first.extend(
            [
                _token_event(deep.at(5), 50, writes=0),
                _task(deep.at(5), "task_complete", "next"),
                _task(deep.at(5), "task_started", "third"),
            ]
        )
    inputs = 75 if another_turn else 50
    deep.write_rollout(
        "worker", [*first, _token_event(deep.at(6), inputs, writes=12)], parent="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == prior_writes + 12
    _rollout(
        deep.target.parent,
        "worker",
        [*first, _token_event(deep.at(correction), inputs, writes=0)],
        parent_thread_id="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == prior_writes + expected


def _reset_turns(deep, prefix, current):
    return [
        _token_event(deep.at(prefix[0]), 100, writes=prefix[1]),
        _task(deep.at(4), "task_complete", "turn-worker"),
        _task(deep.at(5), "task_started", "next"),
        _token_event(deep.at(current[0]), 50, writes=current[1]),
    ]


@pytest.mark.parametrize("confirmation", [None, "partial", "total"])
@pytest.mark.parametrize(
    "before, after, expected",
    [
        ((2, 4), (8, 0), 12),
        ((2, 4), (8, 3), 15),
        ((4, 4), (8, 0), 4),
        ((4, 4), (5, 3), 4),
    ],
)
def test_reset_zero_cannot_redate_writes_before_the_reset(
    deep, before, after, expected, confirmation
):
    deep.write_parent_rollout([_token_event(deep.at(1), 100)])
    deep.write_rollout("worker", _reset_turns(deep, (3, 12), (6, 0)), parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    if confirmation:
        events = (
            [_token_event(deep.at(7), 150, writes=12)]
            if confirmation == "total"
            else _reset_turns(deep, (3, 12), (7, None))
        )
        _rollout(deep.target.parent, "worker", events, parent_thread_id="scan-parent")
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    _rollout(
        deep.target.parent,
        "worker",
        _reset_turns(deep, before, after),
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cacheWriteInputTokens"] == expected
        assert saved["byRole"]["workers"]["cacheWriteInputTokens"] == expected


def test_partial_retry_confirms_writes_before_a_reset(deep):
    deep.write_parent_rollout([_token_event(deep.at(1), 100)])
    deep.write_rollout("worker", _reset_turns(deep, (2, 12), (6, 0)), parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    for prefix, current in [((4, 12), (7, None)), ((3, 4), (5, 3))]:
        _rollout(
            deep.target.parent,
            "worker",
            _reset_turns(deep, prefix, current),
            parent_thread_id="scan-parent",
        )
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12


@pytest.mark.parametrize(
    "rejected_rows, next_rows, expected",
    [
        (((4, 12), (6, 0)), ((3, 4), (6, 0)), 12),
        (((4, 12), (6, 0)), ((5, 4), (6, 0)), 4),
        (((4, 4), (8, 0)), ((4, 4), (7, 3)), 4),
        (((4, 4), (8, 0)), ((4, 4), (9, 3)), 7),
    ],
)
def test_rejected_retry_can_confirm_one_side_of_a_reset(deep, rejected_rows, next_rows, expected):
    deep.write_parent_rollout([_token_event(deep.at(1), 100)])
    deep.write_rollout("worker", _reset_turns(deep, (2, 12), (6, 0)), parent="scan-parent")
    deep.write_rollout(
        "sibling", [_token_event(deep.at(3), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12

    def retry(rows, sibling):
        _rollout(
            deep.target.parent,
            "worker",
            _reset_turns(deep, *rows),
            parent_thread_id="scan-parent",
        )
        _rollout(
            deep.target.parent,
            "sibling",
            [_token_event(deep.at(sibling), 150)],
            parent_thread_id="scan-parent",
        )
        return deep.fail()["scan"]["usage"]

    rejected = retry(rejected_rows, 1)
    assert rejected["cachedInputTokens"] == 140
    assert rejected["cacheWriteInputTokens"] == 12
    saved = retry(next_rows, 9)
    assert saved["cachedInputTokens"] == 0
    assert saved["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("partial", [None, 7, 11])
@pytest.mark.parametrize(
    "retry, confirm",
    [
        ("accept", None),
        ("reject", None),
        ("redistribute", None),
        ("accept", 11),
        ("reject", 11),
        (None, 9),
    ],
)
@pytest.mark.parametrize("offset", [-1, 1], ids=["older", "newer"])
@pytest.mark.parametrize("writes", [3, 15])
def test_rejected_retry_dates_the_saved_write_total(deep, partial, retry, confirm, offset, writes):
    deep.write_parent_rollout([_token_event(deep.at(1), 100)])
    deep.write_rollout("worker", _reset_turns(deep, (2, 12), (6, 0)), parent="scan-parent")
    deep.write_rollout(
        "sibling", [_token_event(deep.at(3), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12

    def save(events, sibling=None):
        _rollout(deep.target.parent, "worker", events, parent_thread_id="scan-parent")
        if sibling is not None:
            _rollout(
                deep.target.parent,
                "sibling",
                [_token_event(deep.at(sibling), 150)],
                parent_thread_id="scan-parent",
            )
        return deep.fail()["scan"]["usage"]

    if partial is not None:
        saved = save(_reset_turns(deep, (2, 12), (partial, None)))
        assert saved["cacheWriteInputTokens"] == 12
    if confirm is not None:
        # A single report confirms the total without dating the individual rows.
        confirmed = save([_token_event(deep.at(confirm), 150, writes=12)], sibling=1)
        assert confirmed["cachedInputTokens"] == 140
        assert confirmed["cacheWriteInputTokens"] == 12
    if retry is not None:
        accepted = retry == "accept"
        if retry == "redistribute":
            # The total still matches, but neither counter does.
            rows = ((4, 9), (9, 3))
        else:
            rows = ((2, 12) if accepted else (4, 4), (9, 0))
        retried = save(_reset_turns(deep, *rows), sibling=12 if accepted else 1)
        assert retried["cachedInputTokens"] == (0 if accepted else 140)
        assert retried["cacheWriteInputTokens"] == 12

    # The retry dates the second counter at 9. A separate confirmation
    # can date the total later without changing either counter.
    correction = (confirm or 9) + offset
    saved = save([_token_event(deep.at(correction), 150, writes=writes)], sibling=12)
    assert saved["cachedInputTokens"] == 0
    assert saved["cacheWriteInputTokens"] == (12 if offset < 0 else writes)


@pytest.mark.parametrize(
    "source, expected",
    [
        ("continued", 0),
        ("omitted", 0),
        ("reset", 12),
        ("native", 0),
        ("prefixed", 0),
        ("trailing", 12),
    ],
)
def test_winning_counter_dates_explicit_zero_writes(deep, source, expected):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    deep.write_rollout(
        "worker",
        [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)],
        parent="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    if source in ("continued", "omitted", "reset"):
        events = [
            _token_event(deep.at(3), 100, writes=0 if source == "continued" else None),
            _task(deep.at(4), "task_complete", "turn-worker"),
            _task(deep.at(5), "task_started", "next"),
            _token_event(deep.at(8), 50 if source == "reset" else 150, writes=0),
        ]
    else:
        # Only the native receipt contributed to this turn.
        events = [
            _response_event(deep.at(5 if source == "trailing" else 8), "worker", "only", 150, 0)
        ]
        if source == "prefixed":
            events.insert(0, _token_event(deep.at(3), 0, writes=0))
        if source == "trailing":
            events.append(_token_event(deep.at(9), 150, writes=0))
    _rollout(deep.target.parent, "worker", events, parent_thread_id="scan-parent")
    saved = deep.fail()["scan"]["usage"]
    assert saved["inputTokens"] == 250
    assert saved["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("complete", [False, True])
@pytest.mark.parametrize("save_worker_first", [False, True])
def test_stale_writes_do_not_hide_another_workers_input(deep, save_worker_first, complete):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    events = [_token_event(deep.at(7), 150, writes=12)]
    if not complete:
        events = [
            _token_event(deep.at(6), 100, writes=12),
            _token_event(deep.at(7), 150, writes=None),
        ]
    deep.write_rollout("worker", events, parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    deep.write_rollout("extra", [_token_event(deep.at(8), 300)], parent="scan-parent")
    if save_worker_first:
        assert deep.fail()["scan"]["usage"]["inputTokens"] == 550
    for at, expected in [(5, 12), (6, 12), (9, 0)]:
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(at), 150, writes=0)],
            parent_thread_id="scan-parent",
        )
        usage = deep.fail()["scan"]["usage"]
        assert usage["inputTokens"] == 550
        assert usage["byRole"]["workers"]["inputTokens"] == 450
        assert usage["cacheWriteInputTokens"] == expected
        assert usage["byRole"]["workers"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize(
    "correction, append", [(5, False), (7, False), (8, False), (9, False), (9, True)]
)
def test_missing_write_report_preserves_the_previous_subtotal(deep, correction, append):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    deep.write_rollout(
        "worker",
        [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)],
        parent="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    events = []
    for at, writes, expected in [(8, None, 12), (correction, 0, 12 if correction < 6 else 0)]:
        event = _token_event(deep.at(at), 150, writes=writes)
        events = [*events, event] if append else [event]
        _rollout(deep.target.parent, "worker", events, parent_thread_id="scan-parent")
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("correction, expected", [(5, 12), (6, 12), (8, 0)])
def test_missing_write_report_cannot_redate_a_cumulative_zero(deep, correction, expected):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    deep.write_rollout(
        "worker",
        [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)],
        parent="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    _rollout(
        deep.target.parent,
        "worker",
        [
            _token_event(deep.at(3), 150, writes=None),
            _token_event(deep.at(correction), 150, writes=0),
            _token_event(deep.at(9), 150, writes=None),
        ],
        parent_thread_id="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("complete_first", [False, True])
@pytest.mark.parametrize("repeat", [False, True])
def test_partial_rollout_keeps_the_latest_explicit_write_time(deep, complete_first, repeat):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    events = [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)]
    if repeat:
        events.insert(0, _token_event(deep.at(4), 80, writes=12))
    if complete_first:
        deep.write_rollout(
            "worker", [_token_event(deep.at(4), 150, writes=12)], parent="scan-parent"
        )
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
        _rollout(deep.target.parent, "worker", events, parent_thread_id="scan-parent")
    else:
        deep.write_rollout("worker", events, parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    for at, expected in [(5, 12), (8, 0)]:
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(at), 150, writes=0)],
            parent_thread_id="scan-parent",
        )
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("reject_retry", [False, True])
def test_an_omission_cannot_confirm_a_workers_zero_writes(deep, reject_retry):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    deep.write_rollout(
        "sibling", [_token_event(deep.at(3), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    initial = (
        _token_event(deep.at(4), 150)
        if reject_retry
        else _token_event(deep.at(7), 150, writes=None)
    )
    deep.write_rollout("worker", [initial], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140

    def update(worker, delay, **fields):
        _rollout(
            deep.target.parent,
            worker,
            [_token_event(deep.at(delay), 150, **fields)],
            parent_thread_id="scan-parent",
        )

    if reject_retry:
        update("sibling", 1)
        update("worker", 7, writes=None)
    else:
        update("worker", 4)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0
        update("worker", 6, writes=None)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    update("worker", 6 if reject_retry else 5, writes=12)
    update("sibling", 8)
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["cachedInputTokens"] == 0
        assert usage["cacheWriteInputTokens"] == 12


@pytest.mark.parametrize("parent_writes", [None, 0])
@pytest.mark.parametrize("save_first", [True, False])
@pytest.mark.parametrize("replay", [True, False])
def test_worker_minimum_preserves_independent_sibling_updates(
    deep, parent_writes, save_first, replay
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=parent_writes)])
    deep.write_rollout("worker", [_token_event(deep.at(4), 150, writes=9)], parent="scan-parent")
    sibling = (
        _token_event(deep.at(10), 100, writes=12)
        if replay
        else _token_event(deep.at(3), 150, cached_input_tokens=140, writes=0)
    )
    deep.write_rollout("sibling", [sibling], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == (21 if replay else 9)

    def update(name, events):
        _rollout(deep.target.parent, name, events, parent_thread_id="scan-parent")

    update(
        "sibling",
        [_token_event(deep.at(3), 100, writes=12)]
        if replay
        else [_token_event(deep.at(7), 150, writes=0)],
    )
    if save_first:
        deep.fail()
    update(
        "worker",
        [
            _token_event(deep.at(8), 100, writes=13),
            _token_event(deep.at(9), 150, writes=None),
        ],
    )
    usage = deep.fail()["scan"]["usage"]
    assert usage["cacheWriteInputTokens"] == (25 if replay else 13)
    assert usage["cachedInputTokens"] == 0
    update(
        "sibling",
        [_token_event(deep.at(5), 100, writes=0)]
        if replay
        else [_token_event(deep.at(5), 150, cached_input_tokens=140, writes=0)],
    )
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == (350 if replay else 400)
        assert usage["cacheWriteInputTokens"] == (25 if replay else 13)
        assert usage["cachedInputTokens"] == 0


def _partial_writes(deep, delay, count, *, gap=1):
    return [
        _token_event(deep.at(delay), 100, writes=count),
        _token_event(deep.at(delay + gap), 150, writes=None),
    ]


@pytest.mark.parametrize("first, second, writes", [(12, 0, 3), (12, 0, 15), (3, 9, None)])
@pytest.mark.parametrize("idle", [False, True])
def test_worker_minimum_stays_partial_when_a_sibling_replays_a_reset(
    deep, first, second, writes, idle
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=0)])
    deep.write_rollout("sibling", [_token_event(deep.at(4), 150, writes=9)], parent="scan-parent")
    deep.write_rollout("worker", _reset_turns(deep, (2, first), (6, second)), parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 21
    if idle:
        path = deep.write_rollout("idle", [_token_event(deep.at(7), 0)], parent="scan-parent")

    def update_sibling(at, count):
        _rollout(
            deep.target.parent,
            "sibling",
            _partial_writes(deep, at, count),
            parent_thread_id="scan-parent",
        )

    update_sibling(8, 13)
    retry = (
        _partial_writes(deep, 7, first)
        if writes is None
        else [_token_event(deep.at(5), 150, writes=writes)]
    )
    _rollout(deep.target.parent, "worker", retry, parent_thread_id="scan-parent")
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        assert usage["cacheWriteInputTokens"] == 25
        assert usage["cacheWriteInputTokensReported"] is False
        workers = usage["byRole"]["workers"]
        assert workers["cacheWriteInputTokens"] == 25
        assert workers["cacheWriteInputTokensReported"] is False

    if idle:
        path.unlink()
        update_sibling(10, 14)
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        assert usage["cacheWriteInputTokens"] == 26
        assert usage["cacheWriteInputTokensReported"] is False
        assert usage["coverage"] == "partial"
        assert usage["missingThreadCount"] == 1
        assert "rollout_unavailable" in usage["warnings"]


@pytest.mark.parametrize(
    "minimum, before, correction, expected",
    [
        (3, None, (5, 0), 26),
        (3, None, (7, 0), 17),
        (3, None, (7, 6), 20),
        (3, None, (8, 0), 17),
        (3, None, (9, 0), 14),
        # An older first row leaves the original three writes intact.
        (3, (1, 0), (7, 1), 18),
        (3, (1, 0), (7, 0), 17),
        (3, (1, 0), (9, 1), 18),
        # Newer rows can lower the sum once the minimum expires.
        (3, (3, 0), (7, 1), 17),
        (3, (3, 0), (9, 1), 15),
        # The stale first row can also overstate the sum on replay.
        (7, (1, 10), (8, 1), 21),
    ],
)
def test_worker_minimum_survives_a_correction_to_a_reset_total(
    deep, minimum, before, correction, expected
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=0)])
    deep.write_rollout("worker", _reset_turns(deep, (2, 3), (6, 9)), parent="scan-parent")
    deep.write_rollout("sibling", [_token_event(deep.at(4), 150, writes=9)], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 21

    def update(name, events):
        _rollout(deep.target.parent, name, events, parent_thread_id="scan-parent")

    # The worker confirmed 12 at +6 and a smaller minimum at +8.
    update("worker", _partial_writes(deep, 8, minimum))
    update("sibling", _partial_writes(deep, 8, 13))
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 25

    at, writes = correction
    retry = (
        _reset_turns(deep, before, correction)
        if before is not None
        else [_token_event(deep.at(at), 150, writes=writes)]
    )
    update("worker", retry)
    update("sibling", _partial_writes(deep, 10, 14))
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        assert usage["cacheWriteInputTokens"] == expected
        assert usage["cacheWriteInputTokensReported"] is False

    # Replaying the reset cannot block the next update from the sibling.
    update("sibling", _partial_writes(deep, 12, 15))
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected + 1


def _save_worker_minimum_after_reset(deep, gap=1, *, complete_sibling=False):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=0)])
    deep.write_rollout("worker", _reset_turns(deep, (2, 3), (6, 9)), parent="scan-parent")
    deep.write_rollout("sibling", [_token_event(deep.at(4), 150, writes=9)], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 21

    def update(name, events):
        _rollout(deep.target.parent, name, events, parent_thread_id="scan-parent")

    update("worker", _partial_writes(deep, 8, 7, gap=gap))
    update(
        "sibling",
        [_token_event(deep.at(8), 150, writes=13)]
        if complete_sibling
        else _partial_writes(deep, 8, 13),
    )
    usage = deep.fail()["scan"]["usage"]
    assert usage["cacheWriteInputTokens"] == 25
    assert usage.get("cacheWriteInputTokensReported", True) is complete_sibling
    return update


@pytest.mark.parametrize("sibling", [13, 14, 20])
@pytest.mark.parametrize(
    "at, writes, reported",
    [(5, 12, True), (6, 12, True), (7, 7, False), (8, 7, False), (10, 4, True)],
)
def test_worker_minimum_replaces_a_corrected_reset_total(deep, sibling, at, writes, reported):
    update = _save_worker_minimum_after_reset(deep, complete_sibling=True)
    # The worker saved three writes before the reset and nine after it.
    # A correction between the second row and the minimum invalidates
    # the exact count of 12, but the worker still reported at least seven.
    update("worker", _reset_turns(deep, (1, 0), (at, 1)))
    update("sibling", [_token_event(deep.at(10), 150, writes=sibling)])
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        assert usage["cacheWriteInputTokens"] == writes + sibling
        assert usage.get("cacheWriteInputTokensReported", True) is reported
        workers = usage["byRole"]["workers"]
        assert workers["cacheWriteInputTokens"] == writes + sibling
        assert workers.get("cacheWriteInputTokensReported", True) is reported


@pytest.mark.parametrize("first", [0, 10])
@pytest.mark.parametrize("at, gap", [(7, 1), (8, 1), (8, 0)])
@pytest.mark.parametrize("save", [False, True])
def test_worker_minimum_keeps_reset_rows_for_the_next_retry(deep, first, at, gap, save):
    update = _save_worker_minimum_after_reset(deep, gap)
    if save:
        # The minimum of seven hides the separate counts of three and one.
        update("worker", _reset_turns(deep, (1, first), (at, 1)))
        update("sibling", _partial_writes(deep, 10, 14))
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 21

    # The newer second row supersedes the minimum. The first row is still stale.
    update("worker", _reset_turns(deep, (1, first), (10, 1)))
    update("sibling", _partial_writes(deep, 12, 15))
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        assert usage["cacheWriteInputTokens"] == 19
        assert usage["byRole"]["workers"]["cacheWriteInputTokens"] == 19
        assert usage["cacheWriteInputTokensReported"] is False


@pytest.mark.parametrize("at, complete", [(7, True), (8, False)])
@pytest.mark.parametrize("minimum", [7, 8])
@pytest.mark.parametrize("split", [False, True])
def test_worker_minimum_after_saving_reset_rows(deep, at, complete, minimum, split):
    update = _save_worker_minimum_after_reset(deep)
    update("worker", _reset_turns(deep, (1, 0), (at, 1)))
    update(
        "sibling",
        [_token_event(deep.at(10), 150, writes=14)] if complete else _partial_writes(deep, 10, 14),
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 21

    update("worker", _partial_writes(deep, 11 if complete else 10, minimum))
    if not complete:
        update("sibling", _partial_writes(deep, 12, 15))
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        assert usage["cacheWriteInputTokens"] == minimum + (14 if complete else 15)
        if minimum > 7 or not complete:
            assert usage["cacheWriteInputTokensReported"] is False

    if split:
        # Three before the reset plus one after it. The older zero is stale.
        update("worker", _reset_turns(deep, (1, 0), (13, 1)))
        expected = 20
    else:
        # The +9 correction is newer than the reset. The later partial
        # report confirms only a minimum, so all 11 writes still count.
        update("worker", [_token_event(deep.at(9), 150, writes=11)])
        expected = 27
    update("sibling", _partial_writes(deep, 14, 16))
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        assert usage["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize(
    "second, expected, reported",
    [
        ((13, None), 24, False),
        ((9, 1), 24, False),
        (None, 24, False),
        ((9, 5), 24, True),
        ((9, 6), 25, True),
        ((13, 1), 20, True),
    ],
)
def test_worker_minimum_after_an_incomplete_reset(deep, second, expected, reported):
    update = _save_worker_minimum_after_reset(deep)
    update("worker", _reset_turns(deep, (1, 0), (8, 1)))
    update("sibling", _partial_writes(deep, 10, 14))
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 21

    update("worker", _partial_writes(deep, 10, 8))
    update("sibling", _partial_writes(deep, 12, 15))
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 23

    # The worker saved three writes before the reset and one after it.
    # Only a newer count or a sum of at least eight can settle the minimum.
    retry = (
        _reset_turns(deep, (1, 0), second)
        if second is not None
        else [_token_event(deep.at(9), 150, writes=4)]
    )
    update("worker", retry)
    update("sibling", [_token_event(deep.at(14), 150, writes=16)])
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        for counts in (usage["byRole"]["workers"], usage):
            assert counts["cacheWriteInputTokens"] == expected
            assert counts.get("cacheWriteInputTokensReported", True) is reported


@pytest.mark.parametrize("inputs, expected", [(0, 13), (1, 9)])
def test_worker_minimum_after_losing_a_worker(deep, inputs, expected):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=0)])
    deep.write_rollout("worker", [_token_event(deep.at(4), 150, writes=9)], parent="scan-parent")
    deep.write_rollout("other", [_token_event(deep.at(3), 100, writes=0)], parent="scan-parent")
    missing = deep.write_rollout(
        "sibling", [_token_event(deep.at(7), inputs)], parent="scan-parent"
    )
    initial = deep.fail()["scan"]["usage"]
    assert initial["cacheWriteInputTokens"] == 9
    assert initial["totalTokens"] == 350 + inputs

    missing.unlink()
    # Keep the scan total fixed so only the missing worker's own count matters.
    _rollout(
        deep.target.parent,
        "other",
        [_token_event(deep.at(10), 100 + inputs, writes=0)],
        parent_thread_id="scan-parent",
    )
    _rollout(
        deep.target.parent, "worker", _partial_writes(deep, 8, 13), parent_thread_id="scan-parent"
    )
    usage = deep.fail()["scan"]["usage"]
    assert usage["totalTokens"] == initial["totalTokens"]
    assert usage["cacheWriteInputTokens"] == expected
    assert usage["coverage"] == "partial"
    assert usage["missingThreadCount"] == 1
    assert "rollout_unavailable" in usage["warnings"]


@pytest.mark.parametrize("save_first", [True, False])
@pytest.mark.parametrize(
    "start, corrections, gap, expected",
    [
        (5, (0,), 1, 25),
        (5, (12,), 1, 25),
        (5, (14,), 1, 27),
        (6, (14,), 1, 27),
        (7, (14,), 1, 27),
        (7, (14,), 3, 27),
        (7, (0,), 3, 13),
        (8, (0,), 1, 13),
        (7, (14, 0), 3, 13),
        (7, (0, 14), 3, 27),
        (7, (14, 0, 11), 4, 24),
    ],
)
def test_worker_minimum_with_a_sibling_write_correction(
    deep, save_first, start, corrections, gap, expected
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=0)])
    deep.write_rollout("worker", [_token_event(deep.at(4), 150, writes=9)], parent="scan-parent")
    deep.write_rollout("sibling", _partial_writes(deep, 6, 12, gap=gap), parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 21

    def update(name, events):
        _rollout(deep.target.parent, name, events, parent_thread_id="scan-parent")

    update("sibling", [_token_event(deep.at(3), 150, writes=13)])
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 22
    # Save each correction except the last, which can arrive with the worker update.
    for offset, writes in enumerate(corrections):
        update("sibling", [_token_event(deep.at(start + offset), 150, writes=writes)])
        if save_first or offset + 1 < len(corrections):
            deep.fail()
    update("worker", _partial_writes(deep, 8, 13))
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 400
        assert usage["cacheWriteInputTokens"] == expected
        assert usage["byRole"]["workers"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("parent_writes", [None, 0])
@pytest.mark.parametrize("partial_first", [False, True])
@pytest.mark.parametrize("order", list(permutations(range(3))))
@pytest.mark.parametrize("correction, expected", [(5, 12), (7, 9), (10, 0)])
def test_worker_minimum_expires_only_after_its_own_correction(
    deep, parent_writes, partial_first, order, correction, expected
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=parent_writes)])
    complete = [_token_event(deep.at(4), 150, writes=13)]
    partial = _partial_writes(deep, 6, 12)
    deep.write_rollout("worker", partial if partial_first else complete, parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == (12 if partial_first else 13)
    reports = [
        complete if partial_first else partial,
        _partial_writes(deep, 8, 9),
        [_token_event(deep.at(correction), 150, writes=0)],
    ]
    for index in order:
        _rollout(deep.target.parent, "worker", reports[index], parent_thread_id="scan-parent")
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 250
    assert usage["cacheWriteInputTokens"] == expected
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("order", list(permutations(range(3))))
@pytest.mark.parametrize("parent_writes", [None, 0])
def test_worker_minimum_keeps_the_latest_complete_report_time(deep, order, parent_writes):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=parent_writes)])
    reports = [
        [_token_event(deep.at(3), 150, writes=15)],
        [_token_event(deep.at(4), 150, writes=13)],
        _partial_writes(deep, 6, 14),
    ]
    deep.write_rollout("worker", reports[order[0]], parent="scan-parent")
    deep.fail()
    for index in order[1:]:
        _rollout(deep.target.parent, "worker", reports[index], parent_thread_id="scan-parent")
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 250
    assert usage["cacheWriteInputTokens"] == 14
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 14


@pytest.mark.parametrize("order", list(permutations(range(3))))
@pytest.mark.parametrize("parent_writes", [None, 0])
@pytest.mark.parametrize("at, writes, expected", [(3, 15, 13), (8, 12, 13), (8, 14, 14)])
def test_worker_write_count_is_independent_of_save_order(
    deep, order, parent_writes, at, writes, expected
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=parent_writes)])

    reports = [
        _partial_writes(deep, 6, 12),
        [_token_event(deep.at(4), 150, writes=13)],
        _partial_writes(deep, at, writes),
    ]
    deep.write_rollout("worker", reports[order[0]], parent="scan-parent")
    deep.fail()
    for index in order[1:]:
        _rollout(deep.target.parent, "worker", reports[index], parent_thread_id="scan-parent")
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 250
    assert usage["cacheWriteInputTokens"] == expected
    assert usage["byRole"]["workers"]["cacheWriteInputTokens"] == expected


@pytest.mark.parametrize("complete, replay", [(None, False), (12, False), (13, False), (13, True)])
@pytest.mark.parametrize("correction", [5, 6, 8])
@pytest.mark.parametrize("parent_writes", [None, 0])
def test_older_complete_report_cannot_backdate_known_writes(
    deep, complete, replay, correction, parent_writes
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=parent_writes)])
    original = [
        _token_event(deep.at(6), 100, writes=12),
        _token_event(deep.at(7), 150, writes=None),
    ]
    deep.write_rollout("worker", original, parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    if complete is not None:
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(4), 150, writes=complete)],
            parent_thread_id="scan-parent",
        )
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == complete

    if replay:
        _rollout(deep.target.parent, "worker", original, parent_thread_id="scan-parent")
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == complete

    _rollout(
        deep.target.parent,
        "worker",
        [_token_event(deep.at(correction), 150, writes=0)],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == (
            12 if correction <= 6 else 0
        )


@pytest.mark.parametrize("parent_writes", [None, 0])
@pytest.mark.parametrize("older_first", [True, False])
@pytest.mark.parametrize("sdk", [True, False])
def test_older_complete_report_cannot_override_an_intervening_zero(
    deep, parent_writes, older_first, sdk
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=parent_writes)])
    deep.write_rollout(
        "worker",
        [_token_event(deep.at(6), 100, writes=12), _token_event(deep.at(7), 150, writes=None)],
        parent="scan-parent",
    )
    if sdk:
        partial = {**_tokens(150, writes=15), "cache_write_input_tokens_reported": False}
        receipt = deep.receipt("worker", partial, delay=8)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == (15 if sdk else 12)
    if sdk:
        receipt.unlink()

    def report(at, count):
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(at), 150, writes=count)],
            parent_thread_id="scan-parent",
        )
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 250
        return usage["cacheWriteInputTokens"]

    if older_first:
        assert report(3, 13) == 13
    assert report(4, 0) == 12
    if not older_first:
        assert report(3, 13) == 12
    assert report(5, 14) == 14
    assert report(8, 0) == 0


@pytest.mark.parametrize(
    "save_zero, written, expected", [(True, 8, 13), (False, 8, 13), (True, 3, 9)]
)
@pytest.mark.parametrize("parent_writes", [None, 0])
def test_newer_native_minimum_survives_an_earlier_correction(
    deep, save_zero, written, expected, parent_writes
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=parent_writes)])
    deep.write_rollout(
        "worker",
        [_token_event(deep.at(6), 100, writes=9), _token_event(deep.at(7), 150, writes=None)],
        parent="scan-parent",
    )
    partial = {**_tokens(150, writes=12), "cache_write_input_tokens_reported": False}
    receipt = deep.receipt("worker", partial, delay=8)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    receipt.unlink()
    if save_zero:
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(4), 150, writes=0)],
            parent_thread_id="scan-parent",
        )
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 9
    _rollout(
        deep.target.parent,
        "worker",
        [
            _token_event(deep.at(written), 100, writes=13),
            _token_event(deep.at(9), 150, writes=None),
        ],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 250
        assert usage["cacheWriteInputTokens"] == expected
        assert usage["byRole"]["workers"]["cacheWriteInputTokens"] == expected
        if expected == 13:
            assert usage["cacheWriteInputTokensReported"] is False


@pytest.mark.parametrize("save_first", [False, True])
@pytest.mark.parametrize("parent_writes", [None, 0])
def test_missing_sibling_flag_does_not_block_a_write_correction(deep, save_first, parent_writes):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=parent_writes)])
    deep.write_rollout(
        "sibling", [_token_event(deep.at(3), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.write_rollout("worker", [_token_event(deep.at(7), 150, writes=None)], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    _rollout(
        deep.target.parent,
        "worker",
        [_token_event(deep.at(6), 150, writes=12)],
        parent_thread_id="scan-parent",
    )
    if save_first:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    _rollout(
        deep.target.parent,
        "sibling",
        [_token_event(deep.at(8), 150, cached_input_tokens=140, writes=None)],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cacheWriteInputTokens"] == 12
        assert saved["cachedInputTokens"] == 140
        assert saved["byRole"]["workers"].get("cacheWriteInputTokensReported", True)
        assert saved.get("cacheWriteInputTokensReported", True) is (parent_writes is not None)


@pytest.mark.parametrize("confirmation", [None, 4, 6, 9])
def test_write_correction_uses_the_time_of_the_write_report(deep, confirmation):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    deep.write_rollout(
        "sibling", [_token_event(deep.at(3), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.write_rollout("worker", [_token_event(deep.at(7), 150, writes=None)], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140

    def update(worker, delay, **fields):
        _rollout(
            deep.target.parent,
            worker,
            [_token_event(deep.at(delay), 150, **fields)],
            parent_thread_id="scan-parent",
        )

    if confirmation is not None:
        update("worker", 4, writes=0)
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0
    if confirmation in (6, 9):
        # The sibling's older event blocks the retry, but the worker
        # has still confirmed its zero writes.
        update("sibling", 1)
        update("worker", confirmation, writes=0)
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    update("worker", 6, writes=12)
    update("sibling", 8)
    if confirmation in (6, 9):
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0
        return
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == 0
        assert saved["cacheWriteInputTokens"] == 12

    assert "rolloutWriteTimes" not in deep.saved()
    # A replay must not undo the newer writes or change reads confirmed at +7.
    update("worker", 5, writes=0)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    update("worker", 6, writes=12, cached_input_tokens=100)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 0


@pytest.mark.parametrize("save_first", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
def test_each_worker_must_correct_its_own_sdk_count(deep, save_first, reverse):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    deep.write_rollout(
        "first", [_token_event(deep.at(6), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.write_rollout("third", [_token_event(deep.at(1), 150)], parent="scan-parent")
    deep.receipt("second", _tokens(150, cached_input_tokens=140), attempt=2, delay=2)
    deep.receipt("fourth", _tokens(150, cached_input_tokens=140), attempt=4, delay=5)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 420
    _rollout(
        deep.target.parent,
        "first",
        [_token_event(deep.at(4), 150, cached_input_tokens=140)],
        parent_thread_id="scan-parent",
    )
    _rollout(
        deep.target.parent, "third", [_token_event(deep.at(8), 150)], parent_thread_id="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 420
    newer, older = ("fourth", "second") if reverse else ("second", "fourth")
    deep.write_rollout(newer, [_token_event(deep.at(7), 150)], parent="scan-parent")
    if save_first:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    deep.write_rollout(older, [_token_event(deep.at(3), 150)], parent="scan-parent")
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["cachedInputTokens"] == 280
    _rollout(
        deep.target.parent, older, [_token_event(deep.at(9), 150)], parent_thread_id="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140


@pytest.mark.parametrize("older_record", [True, False])
def test_partial_sdk_count_can_be_confirmed_when_parent_also_omits_writes(deep, older_record):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    deep.write_rollout(
        "first", [_token_event(deep.at(6), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.receipt("second", _tokens(150, cached_input_tokens=140, writes=None), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    if older_record:
        _omit_untimed_count(deep)
    # The conflicting first worker blocks the retry, but the second
    # worker still confirms its partial count at eight microseconds.
    _rollout(
        deep.target.parent,
        "first",
        [_token_event(deep.at(4), 150, cached_input_tokens=120)],
        parent_thread_id="scan-parent",
    )
    deep.write_rollout(
        "second",
        [_token_event(deep.at(8), 150, cached_input_tokens=140, writes=None)],
        parent="scan-parent",
    )
    saved = deep.fail()["scan"]["usage"]
    assert saved["cachedInputTokens"] == 280
    assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == deep.at(8)

    _rollout(
        deep.target.parent,
        "first",
        [_token_event(deep.at(5), 150, cached_input_tokens=140)],
        parent_thread_id="scan-parent",
    )
    _rollout(
        deep.target.parent,
        "second",
        [_token_event(deep.at(7), 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280


@pytest.mark.parametrize("save_replacement", [False, True])
@pytest.mark.parametrize("repeat", [None, "parent", "first", "tied"])
def test_sdk_replacement_retires_the_old_rollout_time(deep, save_replacement, repeat):
    deep.write_parent_rollout(
        [_token_event(deep.at(6 if repeat == "tied" else 2), 100, writes=None)]
    )
    deep.write_rollout(
        "first",
        [_token_event(deep.at(6), 150, cached_input_tokens=140, writes=None)],
        parent="scan-parent",
    )
    deep.receipt("second", _tokens(150, cached_input_tokens=140), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    if repeat == "parent":
        _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(8), 100, writes=None)])
    elif repeat == "first":
        _rollout(
            deep.target.parent,
            "first",
            [_token_event(deep.at(8), 150, cached_input_tokens=140, writes=None)],
            parent_thread_id="scan-parent",
        )
    if repeat in ("parent", "first"):
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    deep.receipt("first", _tokens(150, cached_input_tokens=140), attempt=1, delay=9)
    if save_replacement:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    if repeat != "parent":
        _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(1), 100, writes=None)])
    deep.write_rollout(
        "second", [_token_event(deep.at(7 if repeat == "parent" else 4), 150)], parent="scan-parent"
    )
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == (
            280 if repeat == "tied" else 140
        )


@pytest.mark.parametrize("save_replacement", [False, True])
@pytest.mark.parametrize(
    ("has_parent_count", "fallback", "correction", "expected"),
    [
        (True, False, 4, 280),
        (False, False, 4, 280),
        (False, True, 4, 280),
        (True, False, 6, 140),
    ],
)
def test_matching_rollout_keeps_its_time_after_another_worker_is_replaced(
    deep, save_replacement, has_parent_count, fallback, correction, expected
):
    deep.write_parent_rollout(
        [_token_event(deep.at(2), 100, writes=None)] if has_parent_count else []
    )
    deep.write_rollout(
        "first",
        [_token_event(deep.at(6), 150, cached_input_tokens=140, writes=None)],
        parent="scan-parent",
    )
    deep.receipt("second", _tokens(150, cached_input_tokens=140), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280

    # The second worker confirms its own count before the first worker's cutoff.
    matching = deep.write_rollout(
        "second", [_token_event(deep.at(5), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    scan = deep.fail()["scan"]
    assert scan["usage"]["cachedInputTokens"] == 280
    assert "sdkConfirmations" not in scan and "sdkConfirmations" not in scan["usage"]
    stored = _stored_cost(deep)
    assert stored["sdkConfirmations"] == {"thread:second": deep.at(5).isoformat()}
    assert "sdkCutoffs" not in stored
    if fallback:
        matching.unlink()
    deep.receipt("first", _tokens(150, cached_input_tokens=140), attempt=1, delay=9)
    if save_replacement:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    _rollout(
        deep.target.parent,
        "second",
        [_token_event(deep.at(correction), 150)],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == expected
        assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == deep.at(max(5, correction))


@pytest.mark.parametrize("save_writes", [False, True])
def test_partial_writes_keep_the_confirmed_read_count(deep, save_writes):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    deep.write_rollout(
        "first",
        [_token_event(deep.at(6), 150, cached_input_tokens=140, writes=None)],
        parent="scan-parent",
    )
    deep.receipt("second", _tokens(150, writes=None), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    deep.write_rollout("second", [_token_event(deep.at(5), 150, writes=None)], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140

    # An older partial report adds writes but cannot date the confirmed reads.
    _rollout(
        deep.target.parent,
        "second",
        [_token_event(deep.at(2), 100, writes=12), _token_event(deep.at(3), 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    if save_writes:
        partial = deep.fail()["scan"]["usage"]
        assert partial["cacheWriteInputTokens"] == 12
        assert datetime.fromisoformat(partial["tokensUpdatedAt"]) == deep.at(6)
    deep.receipt("first", _tokens(150, cached_input_tokens=140), attempt=1, delay=9)
    _rollout(
        deep.target.parent,
        "second",
        [_token_event(deep.at(4), 150, cached_input_tokens=140, writes=None)],
        parent_thread_id="scan-parent",
    )
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == 140
        assert saved["cacheWriteInputTokens"] == (12 if save_writes else 0)


@pytest.mark.parametrize("save_replacement", [False, True])
@pytest.mark.parametrize("replay_writes", [None, 0])
def test_confirmed_sdk_replay_does_not_block_a_sibling_correction(
    deep, save_replacement, replay_writes
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    deep.write_rollout(
        "first",
        [_token_event(deep.at(6), 150, cached_input_tokens=140, writes=None)],
        parent="scan-parent",
    )
    deep.receipt("second", _tokens(150, cached_input_tokens=140), attempt=2, delay=2)
    deep.receipt("third", _tokens(150, cached_input_tokens=140), attempt=3, delay=3)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 420
    matching = deep.write_rollout(
        "second", [_token_event(deep.at(5), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 420
    matching.unlink()
    deep.receipt("first", _tokens(150, cached_input_tokens=140), attempt=1, delay=9)
    if save_replacement:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 420

    # Only the third worker's correction is newer than the saved counts.
    _rollout(
        deep.target.parent,
        "second",
        [_token_event(deep.at(4), 150, writes=replay_writes)],
        parent_thread_id="scan-parent",
    )
    deep.write_rollout("third", [_token_event(deep.at(7), 150)], parent="scan-parent")
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == 280
        assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == deep.at(7)


@pytest.mark.parametrize("save_confirmation", [False, True])
@pytest.mark.parametrize("sibling", [False, True])
def test_confirmed_sdk_count_can_gain_partial_writes(deep, save_confirmation, sibling):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    if sibling:
        deep.write_rollout(
            "sibling",
            [_token_event(deep.at(3), 150, cached_input_tokens=140)],
            parent="scan-parent",
        )
    deep.receipt("worker", _tokens(150, writes=None), delay=1)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0
    deep.write_rollout("worker", [_token_event(deep.at(5), 150, writes=None)], parent="scan-parent")
    if save_confirmation:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0
    partial = {**_tokens(150, writes=12), "cache_write_input_tokens_reported": False}
    deep.receipt("worker", partial, attempt=2, delay=6)
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cacheWriteInputTokens"] == 12
        assert saved["cacheWriteInputTokensReported"] is False

    if sibling:
        # Saving the confirmation separately must not affect the later correction.
        _rollout(
            deep.target.parent,
            "worker",
            [_token_event(deep.at(4), 150, cached_input_tokens=140, writes=None)],
            parent_thread_id="scan-parent",
        )
        _rollout(
            deep.target.parent,
            "sibling",
            [_token_event(deep.at(7), 150)],
            parent_thread_id="scan-parent",
        )
        for _ in range(2):
            saved = deep.fail()["scan"]["usage"]
            assert saved["cachedInputTokens"] == 0
            assert saved["cacheWriteInputTokens"] == 12


@pytest.mark.parametrize("reject_retry", [False, True])
@pytest.mark.parametrize("native", [False, True])
def test_partial_write_confirms_reads_even_when_the_retry_is_rejected(deep, reject_retry, native):
    def update(name, event):
        _rollout(deep.target.parent, name, [event], parent_thread_id="scan-parent")

    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    deep.write_rollout(
        "sibling", [_token_event(deep.at(3), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.receipt("worker", _tokens(150, writes=None), delay=1)
    if not native:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    deep.write_rollout("worker", [_token_event(deep.at(5), 150, writes=None)], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    partial = {**_tokens(150, writes=12), "cache_write_input_tokens_reported": False}
    deep.receipt("worker", partial, attempt=2, delay=6)
    if reject_retry:
        update("worker", _token_event(deep.at(6), 150, writes=None))
        update("sibling", _token_event(deep.at(1), 150))
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140
    if native:
        update("worker", _token_event(deep.at(5), 150, writes=None))
    else:
        update("worker", _token_event(deep.at(4), 150, cached_input_tokens=140, writes=None))
    update("sibling", _token_event(deep.at(7), 150))
    for _ in range(2):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cachedInputTokens"] == 0
        if native:
            assert saved["cacheWriteInputTokens"] == 12


@pytest.mark.parametrize("save_first", [False, True])
def test_repeated_sdk_confirmation_still_allows_another_worker_to_correct_reads(deep, save_first):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    deep.write_rollout(
        "first", [_token_event(deep.at(6), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    deep.receipt("second", _tokens(150, cached_input_tokens=140), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    deep.write_rollout(
        "second", [_token_event(deep.at(7), 150, cached_input_tokens=140)], parent="scan-parent"
    )
    if save_first:
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    _rollout(
        deep.target.parent,
        "second",
        [_token_event(deep.at(8), 150, cached_input_tokens=140)],
        parent_thread_id="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    for worker, offset in [("second", 5), ("first", 9)]:
        _rollout(
            deep.target.parent,
            worker,
            [_token_event(deep.at(offset), 150)],
            parent_thread_id="scan-parent",
        )
    for _ in range(2):
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 140


@pytest.mark.parametrize(
    ("confirmation", "replacement", "correction"),
    [(None, "remove", 4), (4, "remove", 5), (5, "keep", 4), (5, "defer", 4)],
)
def test_rejected_sdk_replacement_keeps_the_original_cutoff(
    deep, confirmation, replacement, correction
):
    deep.write_parent_rollout([_token_event(deep.at(2), 100, writes=None)])
    deep.write_rollout(
        "first",
        [_token_event(deep.at(6), 150, cached_input_tokens=140, writes=None)],
        parent="scan-parent",
    )
    deep.write_rollout("third", [_token_event(deep.at(3), 150, writes=1)], parent="scan-parent")
    deep.receipt("second", _tokens(150, cached_input_tokens=140), attempt=2, delay=2)
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
    if confirmation is not None:
        _rollout(
            deep.target.parent,
            "first",
            [_token_event(deep.at(8), 150, cached_input_tokens=140, writes=None)],
            parent_thread_id="scan-parent",
        )
        assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280
        deep.write_rollout(
            "second",
            [_token_event(deep.at(confirmation), 150, cached_input_tokens=140)],
            parent="scan-parent",
        )

    def replace_first():
        return deep.receipt("first", _tokens(150, cached_input_tokens=140), attempt=1, delay=9)

    receipt = None if replacement == "defer" else replace_first()
    _rollout(
        deep.target.parent, "third", [_token_event(deep.at(1), 150)], parent_thread_id="scan-parent"
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 1
    if replacement == "remove":
        assert receipt is not None
        receipt.unlink()
    elif replacement == "defer":
        replace_first()
    _rollout(
        deep.target.parent,
        "third",
        [_token_event(deep.at(3), 150, writes=1)],
        parent_thread_id="scan-parent",
    )
    if confirmation is not None:
        _rollout(
            deep.target.parent,
            "second",
            [_token_event(deep.at(correction), 150)],
            parent_thread_id="scan-parent",
        )
    else:
        _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(1), 100, writes=None)])
        deep.write_rollout("second", [_token_event(deep.at(correction), 150)], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cachedInputTokens"] == 280


@pytest.mark.parametrize("retries", [1, 2])
def test_earlier_partial_rollout_can_supply_known_sdk_writes(deep, retries):
    deep.write_parent_rollout([_token_event(deep.at(6), 100)])
    deep.receipt("worker", _tokens(150, writes=None), delay=5)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 0
    deep.write_rollout(
        "worker",
        [_token_event(deep.at(3), 100, writes=12), _token_event(deep.at(4), 150, writes=None)],
        parent="scan-parent",
    )
    assert deep.read_usage()["cacheWriteInputTokens"] == 12
    for _ in range(retries):
        saved = deep.fail()["scan"]["usage"]
        assert saved["cacheWriteInputTokens"] == 12
        assert datetime.fromisoformat(saved["tokensUpdatedAt"]) == deep.at(6)

    _rollout(
        deep.target.parent,
        "worker",
        [_token_event(deep.at(5), 150, writes=None)],
        parent_thread_id="scan-parent",
    )
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12


@pytest.mark.parametrize("save_first", [True, False])
def test_complete_sdk_write_change_gets_a_new_cutoff(deep, save_first):
    deep.write_parent_rollout([_token_event(deep.at(2), 100)])
    deep.receipt("worker", _tokens(150, writes=3), delay=1)
    if save_first:
        assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 3
    _rollout(deep.target.parent, "scan-parent", [_token_event(deep.at(8), 100)])
    deep.receipt("worker", _tokens(150, writes=12), attempt=2, delay=9)
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
    deep.write_rollout("worker", [_token_event(deep.at(7), 150, writes=3)], parent="scan-parent")
    assert deep.fail()["scan"]["usage"]["cacheWriteInputTokens"] == 12
