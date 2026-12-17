"""Track worker token counts and the times that confirmed them across retries."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import cached_property
from typing import Any, Iterator, Mapping

from workbench_target_state import _timestamp_ns

TOKEN_FIELDS = {
    "input_tokens": "inputTokens",
    "cached_input_tokens": "cachedInputTokens",
    "cache_write_input_tokens": "cacheWriteInputTokens",
    "output_tokens": "outputTokens",
    "reasoning_output_tokens": "reasoningOutputTokens",
    "total_tokens": "totalTokens",
}

_MAX_REPLAY_SUBTOTALS = 4096
_CACHE_FIELDS = ("inputTokens", "cachedInputTokens", "cacheWriteInputTokens")
WriteCounters = list[dict[str, Any]]


def _counter_totals_match(
    counters: WriteCounters,
    tokens: Mapping[str, int],
    *,
    allow_missing: bool = False,
    minimum: int = 0,
) -> bool:
    # A later partial report can raise the minimum above a complete set of rows.
    if tokens.get("cacheWriteInputTokensReported") is False and not minimum:
        if not allow_missing or all("at" in row for row in counters):
            return False
    for key in _CACHE_FIELDS:
        total = sum(row[key] for row in counters)
        if key == "cacheWriteInputTokens" and minimum:
            if total >= minimum:
                return False
            total = minimum
        if total != tokens[key]:
            return False
    return True


@dataclass
class RolloutUsage:
    """Collect token counts, their update time, warnings, and account rate-limit observations for a rollout."""

    tokens: dict[str, int]
    warnings: set[str]
    tokens_updated_at: datetime | None
    rate_limits: dict[str, dict[str, Any]]
    writes_updated_at: datetime | None = None
    snapshot_writes_at: datetime | None = None
    response_writes_at: datetime | None = None
    zero_inputs: int | None = None
    inputs_before_reset: int = 0
    partial_response: bool = False
    counters: WriteCounters = field(default_factory=list)
    has_responses: bool = False

    def write_counters(self) -> WriteCounters | None:
        # Keep missing write reports only long enough to compare the input
        # ranges with a complete set of saved counters.
        if self.has_responses or len(self.counters) < 2 or not all(self.counters):
            return None
        if _counter_totals_match(self.counters, self.tokens, allow_missing=True):
            return self.counters
        return None

    def record_snapshot(
        self,
        timestamp: datetime,
        snapshot: dict[str, int],
        legacy: dict[str, int],
        delta: dict[str, int],
        *,
        reset: bool,
    ) -> None:
        # A cumulative zero can cover several turns, but a reset cannot
        # account for inputs that preceded the new counter.
        self.tokens_updated_at = max(self.tokens_updated_at or timestamp, timestamp)
        flag = "cacheWriteInputTokensReported"
        before = self.tokens["inputTokens"] + legacy["inputTokens"]
        if reset:
            self.inputs_before_reset = before
        if reset or not self.counters:
            self.counters.append({})
        if not snapshot["cacheWriteInputTokens"]:
            if snapshot.get(flag) is False:
                if "at" not in self.counters[-1] and snapshot["inputTokens"]:
                    self.counters[-1] = {key: snapshot[key] for key in _CACHE_FIELDS}
                return
            # A zero can date the current counter even when earlier counters
            # recorded writes. It only fills omissions on inputs it covers.
            if snapshot["inputTokens"] != before + delta["inputTokens"] - self.inputs_before_reset:
                return
            if not self.inputs_before_reset and not self.tokens["cacheWriteInputTokens"]:
                self.zero_inputs = snapshot["inputTokens"]
            if (
                self.inputs_before_reset <= self.tokens["inputTokens"]
                and not legacy["cacheWriteInputTokens"]
            ):
                legacy.pop(flag, None)
            delta.pop(flag, None)
        if snapshot["inputTokens"] and snapshot.get(flag) is not False:
            self.counters[-1] = {
                **{key: snapshot[key] for key in _CACHE_FIELDS},
                "at": timestamp.isoformat(),
            }
        self.snapshot_writes_at = max(self.snapshot_writes_at or timestamp, timestamp)

    def record_response(self, timestamp: datetime, usage: Mapping[str, int]) -> None:
        self.tokens_updated_at = max(self.tokens_updated_at or timestamp, timestamp)
        if (
            usage["cacheWriteInputTokens"]
            or usage.get("cacheWriteInputTokensReported") is not False
        ):
            self.response_writes_at = max(self.response_writes_at or timestamp, timestamp)

    def finish_turn(self, responses: dict[str, int] | None) -> None:
        # Only the source counted for this turn can date its writes.
        at = self.response_writes_at if responses is not None else self.snapshot_writes_at
        if at is not None:
            self.writes_updated_at = max(self.writes_updated_at or at, at)
        if responses is not None:
            self.has_responses = True
            self.partial_response |= responses.get("cacheWriteInputTokensReported") is False
        else:
            self.apply_cumulative_zero(self.tokens)
        self.zero_inputs = None
        self.response_writes_at = self.snapshot_writes_at = None

    def apply_cumulative_zero(self, counts: dict[str, int]) -> None:
        # Only a cumulative zero covering every input can fill a missing
        # write count, and only for turns measured by snapshots.
        if (
            not self.partial_response
            and self.zero_inputs == counts["inputTokens"]
            and not counts["cacheWriteInputTokens"]
        ):
            counts.pop("cacheWriteInputTokensReported", None)


@dataclass(frozen=True)
class RolloutEvent:
    """A thread's final count can include writes reported before its latest reads."""

    at: str | None
    counts: dict[str, int]
    writes_at: str | None = None
    sdk_at: str | None = None
    # A null write time means the rollout confirmed only the reads.
    # An absent time means writes and reads were reported together.
    sdk_writes: bool = False
    counters: WriteCounters | None = None
    sdk_write_at: str | None = None
    write_floor: dict[str, Any] | None = None
    corrected_reset: bool = False

    @classmethod
    def from_reading(
        cls,
        reading: Mapping[str, Any],
        at: datetime | None,
        writes_at: str | None,
        counters: WriteCounters | None,
    ) -> RolloutEvent:
        """Keep the times of the contributing reports separate from the token counts."""
        counts = {key: reading[key] for key in TOKEN_FIELDS.values()}
        partial = reading.get("cacheWriteInputTokensReported") is False
        if partial:
            counts["cacheWriteInputTokensReported"] = False
        return cls(
            at.isoformat() if at else None,
            counts,
            writes_at,
            sdk_at=reading.get("observedAt"),
            sdk_writes=at is not None
            and "observedAt" in reading
            and partial
            and counts["cacheWriteInputTokens"] > 0,
            counters=counters,
            sdk_write_at=reading.get("sdkWriteAt"),
            write_floor=reading.get("writeFloor"),
        )

    def with_read_time(self, at: str, writes_at: str | None) -> RolloutEvent:
        """A saved rollout can date reads without confirming a larger SDK estimate."""
        if self.sdk_writes or (
            self.at is None
            and self.sdk_at is not None
            and self.counts.get("cacheWriteInputTokensReported") is False
            and self.counts["cacheWriteInputTokens"] > 0
        ):
            return replace(self, at=at, sdk_writes=True, writes_at=None)
        if self.at is not None and (
            self.counts.get("cacheWriteInputTokensReported") is not False
            or self.counts["cacheWriteInputTokens"]
        ):
            # Both a complete report and a higher minimum date their own writes.
            # Only the reads inherit the later observation time.
            writes_at = self.writes_at or self.at
        return replace(self, at=at, writes_at=writes_at)

    def confirmed(self, at: str | None, saved_write: str | None) -> RolloutEvent:
        """Keep the last actual write report when equal counts confirm a read."""
        if (
            not self.counts["cacheWriteInputTokens"]
            and self.counts.get("cacheWriteInputTokensReported") is False
        ):
            return RolloutEvent(at, self.counts, sdk_at=self.sdk_at)
        if self.sdk_writes and saved_write is None:
            return replace(self, at=at)
        reported = self.writes_at or (None if self.sdk_writes else self.at)
        if saved_write is not None and (
            reported is None or _timestamp_ns(saved_write) > _timestamp_ns(reported)
        ):
            reported = saved_write
        if at is None or reported is None or _timestamp_ns(reported) >= _timestamp_ns(at):
            reported = None
        return replace(self, at=at, writes_at=reported, sdk_writes=False)

    def replays_reads(self, saved: Mapping[str, int]) -> bool:
        """Only the cached reads changed on a dated rollout with incomplete writes."""
        return (
            self.at is not None
            and saved.get("cacheWriteInputTokensReported") is False
            and {**self.counts, "cachedInputTokens": saved["cachedInputTokens"]} == saved
        )

    def supplies_writes(
        self, saved: Mapping[str, int], writes_at: str | None, sdk_only: bool
    ) -> bool:
        """A replay can fill missing writes or correct an earlier write report."""
        if self.at is None or self.counts.get("cacheWriteInputTokensReported") is False:
            return False
        if _breakdown(self.counts) != _breakdown(saved):
            return False
        if writes_at is not None:
            return _timestamp_ns(self.writes_at or self.at) > _timestamp_ns(writes_at)
        # An older saved count may have known writes without a separate timestamp.
        return saved.get("cacheWriteInputTokensReported") is False and (
            sdk_only or not saved["cacheWriteInputTokens"]
        )


RolloutEvents = dict[str, RolloutEvent]


def _breakdown(usage: Mapping[str, Any]) -> tuple[int, ...]:
    return tuple(
        usage[key]
        for key in ("inputTokens", "cachedInputTokens", "outputTokens", "reasoningOutputTokens")
    )


def _same_sdk_count(current: Mapping[str, Any], saved: Mapping[str, Any]) -> bool:
    """Partial writes can supplement a rollout without changing the breakdown it confirms."""
    return current == saved or (
        current.get("cacheWriteInputTokensReported") is False
        and saved.get("cacheWriteInputTokensReported") is False
        and _breakdown(current) == _breakdown(saved)
    )


def _preserves_sdk_count(current: Mapping[str, Any], saved: Mapping[str, Any]) -> bool:
    """A complete count can replace a partial one without losing any known writes."""
    return current == saved or (
        saved.get("cacheWriteInputTokensReported") is False
        and _breakdown(current) == _breakdown(saved)
        and current["cacheWriteInputTokens"] >= saved["cacheWriteInputTokens"]
    )


def _stale_replay(
    events: RolloutEvents,
    saved: Mapping[str, dict[str, int]],
    retired: set[str],
    newer: set[str],
    corrected_writes: set[str],
    stale_writes: bool,
) -> bool:
    """Check a replacement only after dating each worker’s own corrections."""
    if stale_writes and retired:
        # Keep the cutoff on a flag-only retry, but allow an independent
        # correction to take effect when the replacement preserves the count.
        if (
            not newer
            and not corrected_writes
            and not any(
                key in saved
                and events[key].counts["cacheWriteInputTokens"]
                > saved[key]["cacheWriteInputTokens"]
                for key in retired
            )
        ):
            return True
    elif any(key not in saved or events[key].counts != saved[key] for key in retired):
        return False
    # An independently dated correction may change that worker's breakdown.
    # Every other worker must keep its counts. Idle workers can add coverage.
    return any(
        not _preserves_sdk_count(event.counts, saved[key])
        if key in saved
        else event.counts["totalTokens"] != 0
        for key, event in events.items()
        if key not in newer and key not in corrected_writes
    )


def _sdk_confirmations(stored: Mapping[str, Any]) -> dict[str, str]:
    """Read confirmation times from both current and older saved counts."""
    confirmations = dict(stored.get("sdkConfirmations", {}))
    for key, clocks in stored.get("sdkCutoffs", {}).items():
        # Earlier records kept the worker's own time among its contributors.
        if not isinstance(clocks, str) and key in clocks:
            confirmations.setdefault(key, clocks[key])
    return confirmations


def _sdk_clocks(
    stored: Mapping[str, Any], counts: Mapping[str, Any], times: Mapping[str, str]
) -> dict[str, str | Mapping[str, str]]:
    """Keep the contributors that dated each SDK count, even across identical repeats."""
    originals = {}
    for key in counts.keys() - times.keys():
        clocks = stored.get("sdkCutoffs", {}).get(key, times)
        # A saved timestamp alone doesn't identify the worker. Keep it
        # when its original contributors can no longer be determined.
        if isinstance(clocks, str) and clocks in times.values():
            clocks = {
                owner: at
                for owner, at in times.items()
                if _timestamp_ns(at) <= _timestamp_ns(clocks)
            }
        originals[key] = clocks
    return originals


def _sdk_cutoff(clocks: str | Mapping[str, str], surviving: Mapping[str, str]) -> str | None:
    if isinstance(clocks, str):
        return clocks
    # An empty set means all contributors were replaced. A later
    # repeat by another worker must not supply a new cutoff.
    return max(
        (at for owner, at in clocks.items() if owner in surviving),
        key=_timestamp_ns,
        default=None,
    )


def _sdk_cutoffs(
    originals: Mapping[str, str | Mapping[str, str]],
    times: Mapping[str, str],
    surviving: Mapping[str, str],
) -> dict[str, str | None]:
    # Workers without overrides all share the same set of contributors.
    default = _sdk_cutoff(times, surviving) if originals else None
    return {
        key: default if clocks is times else _sdk_cutoff(clocks, surviving)
        for key, clocks in originals.items()
    }


def _retain_reported_writes(
    usage: dict[str, Any],
    events: RolloutEvents,
    saved: Mapping[str, dict[str, int]],
    times: Mapping[str, str],
    stored: Mapping[str, Any],
    parents: set[str],
    matched: set[str],
) -> bool:
    """Restore stale writes and keep all workers in the reporting check."""
    write_times = stored.get("rolloutWriteTimes", {})
    sdk_times = stored.get("sdkObservedAt", {})
    counters = stored.get("rolloutWriteCounters", {})
    restored = False
    stale = False
    workers = usage["byRole"]["workers"]
    for key, event in events.items():
        if key in matched:
            continue
        previous = saved.get(key)
        if key in parents or previous is None or _breakdown(event.counts) != _breakdown(previous):
            continue
        at = write_times.get(key, times.get(key))
        if (
            key in write_times
            and at is None
            and event.sdk_at is not None
            and previous == event.counts
        ):
            # An exact SDK fallback still has no rollout write report.
            events[key] = replace(event, sdk_writes=True)
            continue
        partial = event.counts.get("cacheWriteInputTokensReported") is False
        difference = previous["cacheWriteInputTokens"] - event.counts["cacheWriteInputTokens"]
        if (
            partial
            and previous.get("cacheWriteInputTokensReported") is False
            and key not in times
            and event.at is None
            and event.sdk_at is not None
            and key in sdk_times
        ):
            # As in _best_usage, keep the largest partial count for this
            # breakdown, even if a later receipt reports fewer writes.
            read = max(event.sdk_at, sdk_times[key], key=_timestamp_ns)
            prior = stored.get("sdkWriteObservedAt", {}).get(key, sdk_times[key])
            written = event.sdk_write_at or event.sdk_at
            if difference > 0:
                # Check an older receipt alongside the other workers before
                # restoring its count, so it cannot hide a sibling replay.
                if _timestamp_ns(event.sdk_at) < _timestamp_ns(sdk_times[key]):
                    continue
                usage["cacheWriteInputTokens"] += difference
                workers["cacheWriteInputTokens"] += difference
                event = replace(event, counts=previous)
                written = prior
            elif not difference:
                written = max(prior, written, key=_timestamp_ns)
            events[key] = replace(
                event,
                sdk_at=read,
                sdk_write_at=written if event.counts["cacheWriteInputTokens"] else None,
            )
            continue
        reported = event.writes_at or event.at
        if previous == event.counts and (event.writes_at is not None or event.sdk_writes):
            # Repeating the subtotal in an SDK receipt doesn't erase the
            # time when the rollout last reported it.
            events[key] = event.confirmed(event.at, at)
            continue
        floor = None
        if difference:
            if (
                difference > 0
                and partial
                and at is None
                and key in sdk_times
                and (key in write_times or event.at is not None)
                and previous.get("cacheWriteInputTokensReported") is False
            ):
                # The rollout dates the reads. A newer partial SDK receipt
                # cannot lower the known writes for that same breakdown.
                usage["source"] = "codex_runtime"
                usage["cacheWriteInputTokens"] += difference
                workers["cacheWriteInputTokens"] += difference
                events[key] = RolloutEvent(
                    event.at,
                    previous,
                    sdk_at=sdk_times[key],
                    sdk_writes=True,
                    sdk_write_at=stored.get("sdkWriteObservedAt", {}).get(key),
                    write_floor=event.write_floor
                    if event.sdk_writes
                    else _write_floor(event.counts, event.writes_at or event.at),
                )
                continue
            if at is None or event.at is None:
                continue
            # After a reset, a stale total can be higher or lower than
            # the confirmed sum. Restore it before comparing other workers.
            if difference < 0 and (
                partial or event.sdk_writes or (key not in counters and not event.counters)
            ):
                continue
            # Matching reset rows were reconciled above. A partial report
            # without the same split cannot lower their confirmed sum.
            if not partial or (key not in counters and event.counts["cacheWriteInputTokens"]):
                if _timestamp_ns(reported) > _timestamp_ns(at):
                    continue
                stale = True
            elif not event.sdk_writes and _timestamp_ns(reported) > _timestamp_ns(at):
                # A correction between the reset and the partial report can
                # replace the sum, but not the writes confirmed after it.
                floor = _write_floor(event.counts, reported)
            usage["cacheWriteInputTokens"] += difference
            workers["cacheWriteInputTokens"] += difference
        else:
            if not partial or previous.get("cacheWriteInputTokensReported") is False:
                continue
            if event.counts["cacheWriteInputTokens"] and reported is not None:
                if at is None or _timestamp_ns(reported) > _timestamp_ns(at):
                    at = reported
        # Leave the read time intact. The caller needs the original time
        # both to detect a replay and to recognize a later confirmation.
        if event.at is None or at is None or _timestamp_ns(at) >= _timestamp_ns(event.at):
            at = None
        events[key] = RolloutEvent(
            event.at, previous, at, counters=counters.get(key), write_floor=floor
        )
        restored = True
    if restored:
        _refresh_write_reporting(usage, events, parents)
    return stale


def _refresh_write_reporting(
    usage: dict[str, Any], events: RolloutEvents, parents: set[str]
) -> None:
    workers = usage["byRole"]["workers"]
    flag = "cacheWriteInputTokensReported"
    if any(e.counts.get(flag) is False for k, e in events.items() if k not in parents):
        workers[flag] = usage[flag] = False
    else:
        workers.pop(flag, None)
        if usage["byRole"]["parent"].get(flag) is not False:
            usage.pop(flag, None)


def _confirmed_write_times(
    write_times: Mapping[str, str | None],
    times: Mapping[str, str],
    events: RolloutEvents,
    counts: Mapping[str, dict[str, int]],
    counter_times: Mapping[str, str],
) -> dict[str, str | None]:
    """A rejected retry can confirm reads and writes at different times."""
    updated = dict(write_times)
    for key, event in events.items():
        if key in counter_times:
            # A retry can confirm one counter without confirming the sum.
            # A single report can confirm the sum without dating either row.
            written = counter_times[key]
            reported = event.writes_at or event.at
            if (
                reported is not None
                and not event.sdk_writes
                and event.counts.get("cacheWriteInputTokensReported") is not False
                and event.counts == counts.get(key)
            ):
                written = max(written, reported, key=_timestamp_ns)
            if _timestamp_ns(written) < _timestamp_ns(times[key]):
                updated[key] = written
            else:
                updated.pop(key, None)
            continue
        if key not in times or event.counts != counts.get(key):
            continue
        if event.writes_at is not None or event.sdk_writes:
            updated[key] = event.writes_at
        elif event.at == times[key]:
            updated.pop(key, None)
    return updated


def _best_usage(
    readings: list[dict[str, Any]],
    saved: list[dict[str, Any]],
    restrictions: list[tuple[int, str | None]],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Select readings by time and retain compatible partial writes for future corrections."""
    quality = max(map(_token_quality, readings))
    tied = [item for item in reversed(readings) if _token_quality(item) == quality]
    # A fresh read of an old rollout can undo a newer token correction.
    # Eliminate stale events before comparing observation times. Runtime
    # readings without event timestamps still compete by observation time.
    updates = [_timestamp_ns(item.get("tokensUpdatedAt")) for item in tied]
    latest = max((update for update in updates if update is not None), default=None)
    current = [item for item, update in zip(tied, updates, strict=True) if update in (None, latest)]

    # Persisted receipts can distinguish instants within the same microsecond.
    def observation_order(reading):
        observed = _timestamp_ns(reading.get("observedAt"))
        return observed is not None, observed

    # Match writes by worker because different workers can have equal totals.
    writes = {}
    if not quality[1]:
        for row in [*tied, *saved]:
            if (
                row.get("threadCount", 1) != 1
                or row["totalTokens"] != quality[0]
                or not row["cacheWriteInputTokens"]
            ):
                continue
            key = _breakdown(row)
            if (
                key not in writes
                or row["cacheWriteInputTokens"] > writes[key]["cacheWriteInputTokens"]
            ):
                writes[key] = {field: row[field] for field in TOKEN_FIELDS.values()}

    # A later reading of the same event can hide a multi-thread observation.
    # Keep its restriction until a newer event or token total displaces it.
    blocked_at = [
        when
        for total, when in restrictions
        if total == quality[0] and _timestamp_ns(when) in (None, latest)
    ]
    blocked_at.extend(
        item.get("tokensUpdatedAt") for item in current if item.get("threadCount", 1) > 1
    )
    can_reuse = not blocked_at

    def strongest_writes(reading):
        if not can_reuse or not writes:
            return reading
        best = writes.get(_breakdown(reading))
        if best is None or best["cacheWriteInputTokens"] == reading["cacheWriteInputTokens"]:
            return reading
        revised = {**reading, "cacheWriteInputTokens": best["cacheWriteInputTokens"]}
        revised.pop("byRole", None)
        return revised

    latest_reading = max(current, key=observation_order)
    # A delayed correction can displace the latest rollout without
    # displacing runtime usage. Keep one observation of each kind.
    timed = "tokensUpdatedAt" in latest_reading
    alternate = max(
        (item for item in current if ("tokensUpdatedAt" in item) != timed),
        key=observation_order,
        default=None,
    )
    best = strongest_writes(latest_reading)
    retained = {}
    if alternate is not None:
        retained["alternateUsage"] = alternate
    if best is not latest_reading:
        # A delayed worker can rule out a borrowed subtotal. Restore the
        # original reading on reload and reconsider the subtotal separately.
        retained["tokenWrites"] = latest_reading["cacheWriteInputTokens"]
        if "byRole" in latest_reading:
            retained["tokenRoles"] = latest_reading["byRole"]
    if blocked_at and not quality[1]:
        # Runtime readings have no event timestamp and survive rollout updates.
        retained["multiThreadAt"] = None if None in blocked_at else blocked_at[0]
    if can_reuse and writes and best is latest_reading:
        writes.pop(_breakdown(best), None)
    if writes:
        retained["partialWrites"] = [writes[key] for key in sorted(writes)]
    return best, retained, latest_reading


def _token_quality(usage: Mapping[str, Any]) -> tuple[int, bool]:
    return usage.get("totalTokens", -1), usage.get("cacheWriteInputTokensReported") is not False


def _empty_token_usage() -> dict[str, int]:
    return {field: 0 for field in TOKEN_FIELDS.values()}


def _add_token_usage(target: dict[str, int], addition: Mapping[str, int]) -> None:
    for key in TOKEN_FIELDS.values():
        target[key] += addition[key]
    if addition.get("cacheWriteInputTokensReported") is False:
        target["cacheWriteInputTokensReported"] = False


@dataclass(frozen=True)
class WorkerReceipt:
    thread: str
    observed: datetime
    tokens: dict[str, int]
    writes_unreported: bool


@dataclass(frozen=True)
class _WorkerReport:
    at: datetime
    counts: dict[str, int]
    snapshot: dict[str, int] | None = None
    before_cutoff: dict[str, int] | None = None


@dataclass
class _WorkerEvidence:
    receipt_total: int | None = None
    saved: _WorkerReport | None = None
    resumed: _WorkerReport | None = None
    changed_after_save: bool = False
    pending: _WorkerReport | None = None
    matches: dict[tuple[int, ...], datetime | None] = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, int] | None:
        return self.saved.counts if self.saved is not None else None

    def at_cutoff(self, saved_at: datetime | None) -> dict[str, int] | None:
        # An earlier count contributes to the subtotal but cannot explain the saved time.
        return self.saved.counts if self.saved is not None and self.saved.at == saved_at else None

    def observe(
        self,
        saved_at: datetime,
        at: datetime,
        counts: dict[str, int],
        snapshot_total: int | None,
    ) -> None:
        # A partial response can already match a smaller, earlier snapshot.
        # Wait for the resumed total before choosing between the two.
        if self.resumed is not None and counts["totalTokens"] < self.resumed.counts["totalTokens"]:
            self.changed_after_save = self.changed_after_save or at > saved_at
            return
        # Responses can arrive after a snapshot but carry an earlier time.
        # Confirm the breakdown before deciding which timestamp to keep.
        if self.pending is not None:
            for report in (self.resumed, self.saved):
                if report is not None and _preserves_sdk_count(counts, report.counts):
                    self.saved = self.pending = self.resumed = None
                    self.remember(saved_at, report)
                    break
        prior = self.counts
        if at > saved_at or self.changed_after_save:
            if counts != prior:
                self.changed_after_save = True
            return
        if (
            prior is not None
            and counts["totalTokens"] < prior["totalTokens"]
            and (self.pending is not None or prior["totalTokens"] == snapshot_total)
        ):
            # A complete save with the SDK subtotal leaves no room for a
            # larger count on any worker. Once this subtotal matches its
            # receipt, later work cannot reinstate the discarded snapshot.
            if counts["totalTokens"] != self.receipt_total:
                self.pending = _WorkerReport(at, counts)
                return
            self.saved = None
        self.pending = self.resumed = None
        self.remember(saved_at, _WorkerReport(at, counts), has_response=snapshot_total is not None)

    def remember(
        self, saved_at: datetime, report: _WorkerReport, *, has_response: bool = False
    ) -> None:
        saved = self.saved
        if saved is None or saved.at != saved_at:
            if (
                saved is not None
                and report.at == saved_at
                and saved.counts["totalTokens"] == report.counts["totalTokens"]
                and _breakdown(saved.counts) != _breakdown(report.counts)
            ):
                # The old subtotal can distinguish a correction from a prefix.
                report = replace(report, before_cutoff=saved.counts)
            self.saved = report
        elif has_response and _preserves_sdk_count(report.counts, saved.counts):
            # A response dated before the save can arrive after it. Keep the
            # snapshot too, so the saved subtotal can distinguish the two.
            self.saved = replace(
                saved, counts=report.counts, snapshot=saved.snapshot or saved.counts
            )
        elif report.at == saved_at and report.counts != saved.counts:
            self.saved = report
        if report.at != saved_at:
            key = _breakdown(report.counts)
            if key in self.matches and self.matches[key] is None:
                self.matches[key] = report.at


@dataclass
class LegacyUsage:
    """Evidence for the single timestamp saved by older workbenches."""

    at: datetime | None
    stored: Mapping[str, Any]
    receipts: dict[str, WorkerReceipt] = field(default_factory=dict)
    resumed_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    segment_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    provisional: dict[str, tuple[_WorkerEvidence, dict[str, int]]] = field(default_factory=dict)

    @cached_property
    def attempts(self) -> set[str]:
        scope = self.stored["usage"].get("coverageScope", [])
        return set(
            self.stored.get("tokenAttempts", [k for k in scope if k.startswith("worker-attempt:")])
        )

    @cached_property
    def workers(self) -> defaultdict[str, _WorkerEvidence]:
        workers: defaultdict[str, _WorkerEvidence] = defaultdict(_WorkerEvidence)
        for key in self.attempts:
            receipt = self.receipts.get(key)
            if receipt is None:
                continue
            worker = workers[f"thread:{receipt.thread}"]
            # The SDK chooses the largest total before breaking ties on writes and time.
            worker.receipt_total = max(worker.receipt_total or 0, receipt.tokens["totalTokens"])
            if receipt.observed == self.at:
                worker.matches[_breakdown(receipt.tokens)] = None
        return workers

    @staticmethod
    def matches_turn(
        receipt_id: object, current_id: object, started: set[str], measured: set[str]
    ) -> bool:
        if receipt_id is not None:
            return receipt_id == current_id
        # A receipt without an ID could belong to any earlier turn, even a
        # completed one. Use it only when no other turn has been seen.
        current = {current_id} if isinstance(current_id, str) else set()
        return started <= current and measured <= current

    def record(
        self,
        thread: str,
        at: datetime,
        rollout: RolloutUsage,
        snapshots: dict[str, int],
        response: dict[str, int] | None = None,
    ) -> None:
        if self.at is None:
            return
        worker = f"thread:{thread}"
        evidence = self.workers[worker]
        if evidence.changed_after_save and evidence.pending is None:
            return
        # A late receipt from a previous turn can already be in the subtotal.
        completed = self.resumed_counts.get(worker, rollout.tokens)
        counts = self.segment_counts.get(worker, completed).copy()
        if response is not None:
            provisional = self.provisional.pop(worker, None)
            if provisional is not None:
                candidate, _ = provisional
                if (
                    candidate.saved is not None
                    and candidate.saved != evidence.saved
                    and candidate.saved.counts["totalTokens"] == evidence.receipt_total
                ):
                    evidence.resumed = candidate.saved
            _add_token_usage(counts, response)
            self.segment_counts[worker] = counts
        elif worker not in self.segment_counts:
            _add_token_usage(counts, snapshots)
            rollout.apply_cumulative_zero(counts)
            if worker in self.resumed_counts:
                # A resumed segment uses either its snapshot deltas or its
                # responses. Keep the snapshot evidence separate until we
                # know which source the collector used.
                if worker in self.provisional:
                    evidence, _ = self.provisional[worker]
                else:
                    evidence = replace(evidence, matches=evidence.matches.copy())
                self.provisional[worker] = evidence, counts
        snapshot_total = None
        if worker in self.segment_counts:
            snapshot_total = completed["totalTokens"] + snapshots["totalTokens"]
        evidence.observe(self.at, at, counts, snapshot_total)

    def finish_turn(self, thread: str, current_id: object = None, next_id: object = None) -> None:
        if self.at is None:
            return
        worker = f"thread:{thread}"
        completed = self.resumed_counts.pop(worker, None)
        total = self.segment_counts.pop(worker, completed)
        if worker in self.provisional:
            self.workers[worker], total = self.provisional.pop(worker)
        evidence = self.workers[worker]
        if total is None or evidence.pending is None:
            return
        if isinstance(current_id, str) and current_id and current_id == next_id:
            self.resumed_counts[worker] = total
            return
        pending = evidence.pending
        evidence.pending = evidence.resumed = None
        # The responses never confirmed the snapshot. Use their saved
        # subtotal only if this turn's final count confirms it.
        evidence.saved = None
        if _preserves_sdk_count(total, pending.counts):
            evidence.remember(self.at, pending)


def _matches_snapshot_writes(deltas: list[int], missing: int) -> bool:
    """Could whole responses arriving after the save explain the extra writes?"""
    total = sum(deltas)
    if missing <= 0 or missing > total:
        return False
    if missing == total:
        return True
    # Check single responses and pairs before the search can reach its limit.
    seen = set()
    for delta in deltas:
        if delta == missing or missing - delta in seen:
            return True
        seen.add(delta)
    # Use a fixed order so attempt IDs cannot affect the search limit.
    possible = {0}
    remaining = total
    for delta in sorted(deltas, reverse=True):
        remaining -= delta
        if delta > missing:
            continue
        if missing - delta in possible:
            return True
        # Drop sums that cannot reach the target even with every remaining write.
        possible = {
            candidate
            for n in possible
            for candidate in (n, n + delta)
            if missing - remaining <= candidate < missing
        }
        # When the history is too ambiguous, fall back to the SDK receipts.
        if len(possible) > _MAX_REPLAY_SUBTOTALS:
            return False
    return False


def _matches_worker_subtotal(
    subtotal: dict[str, int], write_deltas: list[int], workers: Mapping[str, Any]
) -> bool:
    if subtotal == workers:
        return True
    if not write_deltas:
        return False
    # Only adjust the historical subtotal. Live reports keep all confirmed writes.
    adjusted = {
        **subtotal,
        "cacheWriteInputTokens": workers["cacheWriteInputTokens"],
        "cacheWriteInputTokensReported": False,
    }
    missing = subtotal["cacheWriteInputTokens"] - workers["cacheWriteInputTokens"]
    return adjusted == workers and _matches_snapshot_writes(write_deltas, missing)


def _matches_earlier_subtotal(
    fixed: dict[str, int],
    reports: dict[str, _WorkerReport],
    workers: Mapping[str, Any],
) -> bool:
    """Could the save precede a correction while including another worker's update?"""
    if not any(report.before_cutoff is not None for report in reports.values()):
        return False
    # Work backwards from the save. Each remaining worker can contribute
    # one report, so even its largest count may leave a shortfall. Reject
    # impossible read totals before enumerating combinations of writes.
    bounds = {counter: (workers[counter], workers[counter]) for counter in TOKEN_FIELDS.values()}
    steps = []
    for key in sorted(reports, reverse=True):
        report = reports[key]
        choices = [(report.counts, False)]
        if report.snapshot is not None:
            choices.append((report.snapshot, False))
        if report.before_cutoff is not None:
            choices.append((report.before_cutoff, True))
        steps.append((choices, bounds.copy()))
        for counter, (low, high) in bounds.items():
            values = [counts[counter] for counts, _ in choices]
            bounds[counter] = low - max(values), high - min(values)

    if any(not low <= fixed[counter] <= high for counter, (low, high) in bounds.items()):
        return False
    possible = [(fixed, False)]
    for choices, bounds in reversed(steps):
        seen = set()
        following = []
        for subtotal, corrected in possible:
            for counts, before_cutoff in choices:
                total = subtotal.copy()
                _add_token_usage(total, counts)
                if any(
                    not low <= total[counter] <= high for counter, (low, high) in bounds.items()
                ):
                    continue
                used = corrected or before_cutoff
                state = (frozenset(total.items()), used)
                if state in seen:
                    continue
                seen.add(state)
                following.append((total, used))
                if len(following) > _MAX_REPLAY_SUBTOTALS:
                    # Too many plausible histories to overrule the SDK receipts.
                    return True
        possible = following
    return any(used and total == workers for total, used in possible)


def _legacy_receipt_clocks(
    legacy: LegacyUsage,
    workers: Mapping[str, Any],
    events: RolloutEvents,
    *,
    parents: set[str],
) -> RolloutEvents | None:
    """Return native read times to keep, or None if the saved time is still needed."""
    stored = legacy.stored
    previous = stored["usage"]
    updated_at = previous["tokensUpdatedAt"]
    attempts = legacy.attempts
    if not attempts or not attempts.issubset(legacy.receipts):
        return None
    receipts = [legacy.receipts[key] for key in sorted(attempts)]
    # A later save may have replaced coverage without replacing the count.
    complete_coverage = (
        previous.get("coverage") == "complete"
        and "tokensObservedAt" not in previous
        and stored.keys().isdisjoint(
            {"tokenTimeMissing", "tokenRoles", "tokenThreadCount", "tokenScope"}
        )
    )
    # Earlier collectors left omitted writes unknown even on fully cached inputs.
    # Replay each rule across all attempts because the flag can change the winner.
    for original_flags in (False, True):
        best: dict[str, tuple[dict[str, int], datetime]] = {}
        for receipt in receipts:
            counts = receipt.tokens
            if original_flags and receipt.writes_unreported:
                counts = {**counts, "cacheWriteInputTokensReported": False}
            prior = best.get(receipt.thread)
            # Sorted attempts keep the first report on a microsecond tie.
            if prior is None or (*_token_quality(counts), receipt.observed) > (
                *_token_quality(prior[0]),
                prior[1],
            ):
                best[receipt.thread] = counts, receipt.observed
        subtotal = {**_empty_token_usage(), "threadCount": len(best)}
        for counts, _ in best.values():
            _add_token_usage(subtotal, counts)
        latest = max(at for _, at in best.values())
        if subtotal != workers or _timestamp_ns(latest.isoformat()) != _timestamp_ns(updated_at):
            continue
        # With only one worker, the SDK supplied the saved runtime count.
        # A native report on retry can be that worker's first rollout.
        if len(best) == 1:
            return {}

        # Complete coverage means every worker had a rollout. Only an SDK
        # receipt reporting writes could win a tie, and the runtime source
        # tells us at least one receipt won.
        candidates = {
            f"thread:{thread}": observed
            for thread, (counts, observed) in best.items()
            if counts.get("cacheWriteInputTokensReported") is not False
        }
        if complete_coverage and set(candidates.values()) == {latest}:
            # The SDK supplied this time, even if another worker has already
            # corrected its cached reads before the first retry.
            return {}
        native_time = complete_coverage and latest not in candidates.values()
        # An unchanged parent or sibling can already explain the saved
        # time. Do not copy it to a worker with an earlier matching report.
        date_earlier_match = False
        if native_time:
            at_saved_time = {
                key: event.counts
                for key, event in events.items()
                # An identical repeat advances the read time. Its earlier
                # snapshot still explains the saved count, unlike a correction.
                if event.at is not None
                and (
                    _timestamp_ns(event.at) == _timestamp_ns(updated_at)
                    or legacy.workers[key].at_cutoff(legacy.at) == event.counts
                )
            }
            # The sole possible SDK winner could not have had a matching
            # native report then. A match now is a replacement.
            winner = next(iter(candidates)) if len(candidates) == 1 else None
            if winner is not None:
                at_saved_time.pop(winner, None)
            date_earlier_match = parents.isdisjoint(at_saved_time) and not any(
                at_saved_time.get(f"thread:{thread}") == counts
                for thread, (counts, _) in best.items()
            )

        retained: RolloutEvents = {}
        conflicts: RolloutEvents = {}
        for thread, (counts, observed) in best.items():
            key = f"thread:{thread}"
            event = events.get(key)
            if (
                event is None
                or event.at is None
                or event.sdk_at is not None
                or _timestamp_ns(event.at) >= _timestamp_ns(updated_at)
                or _token_quality(event.counts) != _token_quality(counts)
            ):
                continue
            if not _preserves_sdk_count(event.counts, counts):
                # A sibling may explain the saved time, but its later repeat
                # cannot validate a conflicting older count on this worker.
                if native_time and observed == latest:
                    # The worker may refine a matching count later in the
                    # same microsecond. A lone conflicting replay has no match.
                    match = legacy.workers[key].matches.get(_breakdown(counts))
                    if (
                        not date_earlier_match
                        and match is not None
                        and _timestamp_ns(match.isoformat()) <= _timestamp_ns(event.at)
                    ):
                        continue
                    conflicts[key] = RolloutEvent(updated_at, counts)
                    continue
                return None
            # When another rollout explains the saved time, filling in writes
            # does not move this worker's earlier read to that time.
            higher_minimum = event.counts["cacheWriteInputTokens"] > counts["cacheWriteInputTokens"]
            if observed == latest and (date_earlier_match or (not native_time and higher_minimum)):
                retained[key] = event.confirmed(updated_at, None)

        if native_time and conflicts:
            # Compare the workers as of the save. A later correction on one
            # worker must not cancel a stale replay on another.
            replay = {**_empty_token_usage(), "threadCount": 0}
            write_deltas = []
            fixed = replay.copy()
            reports = {}
            different_split = False
            for thread, (counts, _) in best.items():
                key = f"thread:{thread}"
                event = events.get(key)
                if key == winner:
                    # The SDK supplied this worker's saved count, even if a
                    # later native report has since replaced it.
                    reported = counts
                elif event is None:
                    break
                elif event.sdk_writes or (
                    event.at and _timestamp_ns(event.at) > _timestamp_ns(updated_at)
                ):
                    prior_count = legacy.workers[key].counts
                    # An SDK receipt extending a shorter rollout would have
                    # made coverage partial, so it cannot explain this save.
                    if prior_count is None or prior_count["totalTokens"] < counts["totalTokens"]:
                        break
                    # The old collector kept the native count on ties. Only
                    # the live retry can supplement it with partial writes.
                    reported = (
                        counts
                        if _token_quality(counts) > _token_quality(prior_count)
                        else prior_count
                    )
                else:
                    reported = event.counts
                if (
                    key in at_saved_time or legacy.workers[key].at_cutoff(legacy.at) is not None
                ) and _breakdown(reported) != _breakdown(counts):
                    different_split = True
                _add_token_usage(replay, reported)
                replay["threadCount"] += 1
                saved = legacy.workers[key].saved
                delta = 0
                if (
                    key != winner
                    and saved is not None
                    and saved.snapshot is not None
                    and reported == saved.counts
                    and _token_quality(saved.snapshot) >= _token_quality(counts)
                ):
                    delta = (
                        reported["cacheWriteInputTokens"] - saved.snapshot["cacheWriteInputTokens"]
                    )
                    if delta > 0:
                        write_deltas.append(delta)
                # Test the same SDK replacements that would be retained on retry.
                # A refinement of a matching receipt stays in both histories.
                if key in conflicts:
                    _add_token_usage(fixed, counts)
                elif delta > 0 and saved is not None:
                    if _breakdown(reported) == _breakdown(counts):
                        saved = replace(saved, before_cutoff=None)
                    reports[key] = saved
                else:
                    _add_token_usage(fixed, reported)
                fixed["threadCount"] += 1
            keep_split = different_split and _matches_worker_subtotal(replay, write_deltas, workers)
            if keep_split and replay != workers:
                keep_split = not _matches_earlier_subtotal(fixed, reports, workers)
            if not keep_split:
                retained.update(conflicts)
        return retained
    return None


def _prefer_usage(candidate: Mapping[str, Any], previous: Mapping[str, Any]) -> bool:
    current = _token_quality(candidate)
    prior = _token_quality(previous)
    if current != prior:
        return current > prior
    # Partial write counts are comparable only for the same token breakdown.
    if not current[1] and _breakdown(candidate) == _breakdown(previous):
        if candidate["cacheWriteInputTokens"] != previous["cacheWriteInputTokens"]:
            return candidate["cacheWriteInputTokens"] > previous["cacheWriteInputTokens"]
    return False


def _merge_rollout_clocks(
    merged: dict[str, Any], source: Mapping[str, Any], observations: tuple[Mapping[str, Any], ...]
) -> None:
    """Keep timing evidence for the winning counts, independently of coverage."""
    merged["rolloutTimes"] = source["rolloutTimes"]
    if source.get("rolloutWriteTimes"):
        merged["rolloutWriteTimes"] = source["rolloutWriteTimes"].copy()
    if source.get("rolloutWriteCounters"):
        merged["rolloutWriteCounters"] = source["rolloutWriteCounters"].copy()
    counts = source.get("rolloutCounts")
    if not counts:
        return
    merged["rolloutCounts"] = counts
    # An SDK observation orders receipts for one worker. It never dates
    # the rollout or advances another worker's cutoff.
    observed = {}
    writes = {}
    for prior in observations:
        for key, at in prior.get("sdkObservedAt", {}).items():
            if key in counts and counts[key] == prior.get("rolloutCounts", {}).get(key):
                if key not in observed or _timestamp_ns(at) > _timestamp_ns(observed[key]):
                    observed[key] = at
                written = prior.get("sdkWriteObservedAt", {}).get(key, at)
                if key not in writes or _timestamp_ns(written) > _timestamp_ns(writes[key]):
                    writes[key] = written
    if observed:
        merged["sdkObservedAt"] = observed
        earlier = {
            key: at
            for key, at in writes.items()
            if _timestamp_ns(at) < _timestamp_ns(observed[key])
        }
        if earlier:
            merged["sdkWriteObservedAt"] = earlier
    # Retire a clock only when its replacement wins. A
    # rejected retry still uses the original contributors.
    cutoffs = {}
    confirmations = {}
    times = source["rolloutTimes"]
    for prior in observations:
        prior_counts = prior.get("rolloutCounts", {})
        confirmed = _sdk_confirmations(prior)
        prior_cutoffs = prior.get("sdkCutoffs", {})
        for key in dict.fromkeys((*confirmed, *prior_cutoffs)):
            old = prior_counts.get(key)
            if key not in counts or old is None:
                continue
            if not _same_sdk_count(counts[key], old):
                continue
            # The confirmation dates the breakdown, even when
            # a partial reading supplies more known writes.
            if key in confirmed and (key not in times or times[key] == confirmed[key]):
                confirmations[key] = confirmed[key]
            if key in times or key not in prior_cutoffs:
                continue
            clocks = prior_cutoffs[key]
            if isinstance(clocks, str):
                cutoffs[key] = clocks
            elif clocks != times:
                kept = {owner: at for owner, at in clocks.items() if owner in times}
                if kept != times:
                    cutoffs[key] = kept
    if cutoffs:
        merged["sdkCutoffs"] = cutoffs
    if confirmations:
        merged["sdkConfirmations"] = confirmations
    _merge_write_floors(merged, observations)


def _newer_worker_minimum(previous: Mapping[str, Any], events: RolloutEvents | None) -> bool:
    """A newer native minimum can disprove an older complete write count."""
    times = previous.get("rolloutTimes", {})
    write_times = previous.get("rolloutWriteTimes", {})
    saved = previous.get("rolloutCounts")
    if not times or not events or not saved:
        return False
    # Only idle workers can join or leave without changing the token totals.
    if any(saved[key]["totalTokens"] for key in saved.keys() - events.keys()):
        return False
    corrected = False
    for key, event in events.items():
        if key not in saved:
            if event.counts["totalTokens"]:
                return False
            continue
        prior = saved[key]
        if event.counts == prior:
            continue
        if not event.at or key not in times or event.sdk_writes:
            return False
        confirmed = write_times.get(key, times[key])
        raised = (
            event.counts["cacheWriteInputTokens"] > prior["cacheWriteInputTokens"]
            and confirmed
            and event.write_floor
            and _timestamp_ns(event.write_floor["at"]) > _timestamp_ns(confirmed)
        )
        if (
            (raised or event.corrected_reset)
            and prior.get("cacheWriteInputTokensReported") is not False
            and event.counts.get("cacheWriteInputTokensReported") is False
            and _breakdown(event.counts) == _breakdown(prior)
        ):
            corrected = True
        elif _timestamp_ns(event.at) <= _timestamp_ns(times[key]):
            # A sibling can correct writes without moving its read clock.
            if event.at != times[key] or not event.supplies_writes(
                prior, confirmed, sdk_only=False
            ):
                return False
    return corrected


def _write_minima(
    counts: Mapping[str, int], at: str | None, floor: dict[str, Any] | None
) -> Iterator[dict[str, Any]]:
    """Read the primary count before smaller, later minimums without copying the history."""
    if not floor or (
        counts.get("cacheWriteInputTokensReported") is False
        and floor["writes"] < counts["cacheWriteInputTokens"]
    ):
        if primary := _write_floor(counts, at):
            yield primary
    if floor:
        yield {"at": floor["at"], "writes": floor["writes"]}
        yield from floor.get("later", ())


def _dated_minima(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Keep a minimum only if no later report confirms at least that many writes."""
    kept = []
    for row in sorted(rows, key=lambda r: (_timestamp_ns(r["at"]), r["writes"]), reverse=True):
        if not kept or row["writes"] > kept[-1]["writes"]:
            kept.append(row)
    if len(kept) < 2:
        return kept[0] if kept else None
    return {**kept[-1], "later": kept[-2::-1]}


def _merge_write_floors(
    merged: dict[str, Any], observations: tuple[Mapping[str, Any], ...]
) -> None:
    """Keep the rollout subtotal when a larger count has no later confirmation."""
    bounds = {**merged["rolloutTimes"], **merged.get("sdkConfirmations", {})}
    floors = {}
    counters = merged.get("rolloutWriteCounters", {})
    # A minimum can coincide with the last reset row, even at the read time.
    # Keep both timestamps so a later correction can retire just the minimum.
    write_times = merged.get("rolloutWriteTimes", {})
    for key in dict.fromkeys((*write_times, *counters)):
        if key not in bounds:
            continue
        current = merged["rolloutCounts"][key]
        parts = counters.get(key)
        above_sum = (
            parts
            and sum(part["cacheWriteInputTokens"] for part in parts)
            < current["cacheWriteInputTokens"]
        )
        if key not in write_times and not above_sum:
            continue
        at = write_times.get(key, bounds[key])
        confirmed = _timestamp_ns(at) if at is not None else None
        upper = _timestamp_ns(bounds[key])
        rows = []
        for prior in observations:
            previous = prior.get("rolloutCounts", {}).get(key)
            if previous is None or _breakdown(previous) != _breakdown(current):
                continue
            read = prior.get("rolloutTimes", {}).get(key)
            for row in _write_minima(
                previous,
                prior.get("rolloutWriteTimes", {}).get(key, read),
                prior.get("rolloutWriteFloors", {}).get(key),
            ):
                if row["writes"] > current["cacheWriteInputTokens"]:
                    continue
                if at is None and row["writes"] == current["cacheWriteInputTokens"]:
                    continue
                observed = _timestamp_ns(row["at"])
                if confirmed is not None and (
                    observed < confirmed or (observed == confirmed and not above_sum)
                ):
                    continue
                # A rejected retry cannot move the clock past the winning read.
                if observed <= upper:
                    rows.append(row)
        minimum = _dated_minima(rows)
        if above_sum:
            # An unsplit correction can retire the minimum without confirming the rows.
            if minimum and minimum["writes"] == current["cacheWriteInputTokens"]:
                write_times[key] = at
            else:
                del counters[key]
        if minimum and key in write_times:
            floors[key] = minimum
    if floors:
        merged["rolloutWriteFloors"] = floors
        merged["rolloutWriteTimes"] = write_times
    if not counters:
        merged.pop("rolloutWriteCounters", None)


def _rollout_fields(rollout_events: RolloutEvents) -> dict[str, Any]:
    source: dict[str, Any] = {}
    # Failed and losing attempts belong in coverage only.
    source["tokenScope"] = sorted(rollout_events)
    source["rolloutTimes"] = {
        key: event.at for key, event in rollout_events.items() if event.at is not None
    }
    source["sdkObservedAt"] = {
        key: event.sdk_at for key, event in rollout_events.items() if event.sdk_at is not None
    }
    source["sdkWriteObservedAt"] = {
        key: event.sdk_write_at
        for key, event in rollout_events.items()
        if event.sdk_write_at is not None
    }
    source["rolloutWriteFloors"] = {
        key: event.write_floor
        for key, event in rollout_events.items()
        if event.write_floor and (event.sdk_writes or event.writes_at)
    }
    source["rolloutWriteTimes"] = {
        key: event.writes_at
        for key, event in rollout_events.items()
        if event.writes_at is not None or event.sdk_writes
    }
    # A first rollout can confirm or correct a saved SDK reading.
    # Keep the counts even for threads that have no rollout time yet.
    source["rolloutCounts"] = {key: event.counts for key, event in rollout_events.items()}
    source["rolloutWriteCounters"] = {
        key: event.counters
        for key, event in rollout_events.items()
        if event.counters is not None
        and event.at is not None
        and all("at" in row for row in event.counters)
    }
    return source


def _merge_write_counters(
    usage: dict[str, Any],
    events: RolloutEvents,
    saved: Mapping[str, dict[str, int]],
    times: Mapping[str, str],
    stored: Mapping[str, Any],
    parents: set[str],
) -> set[str]:
    """Reconcile separately dated write counts for matching input ranges."""
    write_times = stored.get("rolloutWriteTimes", {})
    counters = stored.get("rolloutWriteCounters", {})
    floors = stored.get("rolloutWriteFloors", {})
    matched = set()
    restored = False
    # Compare each side of a reset before applying a minimum to the sum.
    # Applying it to the incoming rows alone can discard a newer saved row.
    for key in (events.keys() & counters.keys() & times.keys()) - parents:
        event = events[key]
        rows, prior = event.counters, counters[key]
        if not event.at or _breakdown(saved[key]) != _breakdown(event.counts):
            continue
        if not rows:
            # Confirming the total does not change when each side of the
            # reset was last observed.
            if event.counts == saved[key]:
                events[key] = replace(event, counters=prior)
            continue
        if len(rows) != len(prior) or any(
            a["inputTokens"] != b["inputTokens"] or a["cachedInputTokens"] != b["cachedInputTokens"]
            for a, b in zip(rows, prior)
        ):
            continue
        best = [
            a if "at" in a and _timestamp_ns(a["at"]) > _timestamp_ns(b["at"]) else b
            for a, b in zip(rows, prior)
        ]
        field = "cacheWriteInputTokens"
        writes = sum(row[field] for row in best)
        change = writes - event.counts[field]
        usage[field] += change
        usage["byRole"]["workers"][field] += change
        at = max(event.at, times[key], key=_timestamp_ns)
        last_write = max((row["at"] for row in best), key=_timestamp_ns)
        # A later report can confirm the total without dating either row.
        # Keep that confirmation only while the total still agrees.
        confirmed = write_times.get(key, times[key])
        if writes == saved[key][field] and confirmed is not None:
            last_write = max(last_write, confirmed, key=_timestamp_ns)
        counts = {**event.counts, field: writes}
        if counts.pop("cacheWriteInputTokensReported", None) is False:
            restored = True
        events[key] = RolloutEvent(
            at,
            counts,
            last_write if _timestamp_ns(last_write) < _timestamp_ns(at) else None,
            counters=best,
        )
        matched.add(key)

    for key in (events.keys() & saved.keys() & times.keys()) - parents:
        event = events[key]
        previous = saved[key]
        floor = floors.get(key)
        prior_at = None
        complete = write_times.get(key)
        partial = (
            event.at is not None
            and not event.sdk_writes
            and event.counts.get("cacheWriteInputTokensReported") is False
            and _breakdown(event.counts) == _breakdown(previous)
        )
        # When a minimum overtakes a complete report, the earlier
        # timestamp still rules out replays of older complete reports.
        promoted = floor and complete and floor["writes"] == previous["cacheWriteInputTokens"]
        if previous.get("cacheWriteInputTokensReported") is False and not promoted:
            prior_at = write_times.get(key, times[key])
            if partial and prior_at and event.at:
                # Keep the larger count with its own timestamp. A later
                # partial report confirms only the writes it contains.
                prior = _write_floor(previous, prior_at)
                now = _write_floor(event.counts, event.writes_at or event.at)
                if prior and now and prior["writes"] != now["writes"]:
                    lower, higher = sorted((prior, now), key=lambda row: row["writes"])
                    if _timestamp_ns(lower["at"]) > _timestamp_ns(higher["at"]):
                        extra = higher["writes"] - now["writes"]
                        usage["cacheWriteInputTokens"] += extra
                        usage["byRole"]["workers"]["cacheWriteInputTokens"] += extra
                        events[key] = RolloutEvent(
                            max(times[key], event.at, key=_timestamp_ns),
                            previous if extra else event.counts,
                            higher["at"],
                            write_floor=lower,
                        )
                        matched.add(key)
                        continue
            complete = None
        elif partial and event.at:
            # A partial report can disprove an earlier total only if the
            # worker has since confirmed more writes. Otherwise preserve
            # the complete count and date the partial subtotal separately.
            complete = complete or times[key]
            reported = event.writes_at or event.at
            newer = _timestamp_ns(reported) > _timestamp_ns(complete)
            extra = previous["cacheWriteInputTokens"] - event.counts["cacheWriteInputTokens"]
            if newer and extra < 0:
                events[key] = replace(
                    event,
                    at=max(times[key], event.at, key=_timestamp_ns),
                    writes_at=complete,
                    counters=counters.get(key, event.counters),
                    write_floor=_write_floor(event.counts, reported),
                )
                matched.add(key)
                continue
            usage["cacheWriteInputTokens"] += extra
            usage["byRole"]["workers"]["cacheWriteInputTokens"] += extra
            at = max(times[key], event.at, key=_timestamp_ns)
            events[key] = RolloutEvent(
                at,
                previous,
                complete if _timestamp_ns(complete) < _timestamp_ns(at) else None,
                counters=counters.get(key),
                write_floor=_write_floor(event.counts, reported) if newer else None,
            )
            restored = True
            matched.add(key)
            continue
        # The write time can still precede the read after the last minimum expires.
        if not (floor or prior_at or complete):
            continue
        reported = event.writes_at or event.at
        if (
            promoted
            and key not in matched
            and reported
            and event.at
            and not event.sdk_writes
            and _breakdown(event.counts) == _breakdown(previous)
            and _timestamp_ns(reported) <= _timestamp_ns(complete)
        ):
            extra = previous["cacheWriteInputTokens"] - event.counts["cacheWriteInputTokens"]
            usage["cacheWriteInputTokens"] += extra
            usage["byRole"]["workers"]["cacheWriteInputTokens"] += extra
            events[key] = RolloutEvent(
                max(times[key], event.at, key=_timestamp_ns),
                previous,
                complete,
                counters=counters.get(key),
                write_floor=floor,
            )
            matched.add(key)
            restored = True
            continue
        if key not in matched and not event.supplies_writes(
            saved[key], complete, sdk_only=complete is None
        ):
            continue
        floor = next(
            (
                row
                for row in _write_minima(previous, prior_at, floor)
                if _timestamp_ns(reported) <= _timestamp_ns(row["at"])
            ),
            None,
        )
        # A correction can exceed the minimum or arrive after it expires.
        # Keep the later read time in both cases when saving sibling updates.
        if floor is None and _timestamp_ns(event.at) >= _timestamp_ns(times[key]):
            continue
        change = floor["writes"] - event.counts["cacheWriteInputTokens"] if floor else 0
        at = max(times[key], event.at, key=_timestamp_ns)
        written = reported if _timestamp_ns(reported) < _timestamp_ns(at) else None
        if change > 0:
            usage["cacheWriteInputTokens"] += change
            usage["byRole"]["workers"]["cacheWriteInputTokens"] += change
            counts = {**event.counts, "cacheWriteInputTokens": floor["writes"]}
            rows = event.counters if key in matched else None
            if rows or (promoted and previous.get("cacheWriteInputTokensReported") is False):
                # A lower sum or an older total cannot confirm the minimum.
                counts["cacheWriteInputTokensReported"] = False
            # A newer row can invalidate the old total even when the
            # remaining minimum is smaller. A later timestamp alone cannot.
            corrected = (
                rows is not None
                and sum(row["cacheWriteInputTokens"] for row in counters[key])
                != event.counts["cacheWriteInputTokens"]
            )
            events[key] = RolloutEvent(
                at, counts, written, counters=rows, corrected_reset=corrected
            )
            restored = True
        else:
            events[key] = replace(event, at=at, writes_at=written)
        matched.add(key)
    if restored:
        _refresh_write_reporting(usage, events, parents)
    return matched


def _saved_rollout_counts(
    stored: Mapping[str, Any], scope: set[str], workers: Mapping[str, Any], parents: set[str]
) -> dict[str, dict[str, int]]:
    """Recover an omitted SDK subtotal only when one worker accounts for the difference."""
    counts = stored.get("rolloutCounts", {})
    threads = {key for key in scope if key.startswith("thread:")} - parents
    missing = threads - counts.keys()
    if (
        not stored.get("rolloutTimes")
        or len(missing) != 1
        or len(threads) != workers["threadCount"]
    ):
        return counts
    # Older records stored only timed counts. The parent can also omit
    # writes, so subtract known workers from their own role's subtotal.
    known = [counts[key] for key in threads & counts.keys()]
    remainder = {
        field: workers[field] - sum(row[field] for row in known) for field in TOKEN_FIELDS.values()
    }
    if (
        min(remainder.values()) < 0
        or remainder["cachedInputTokens"] + remainder["cacheWriteInputTokens"]
        > remainder["inputTokens"]
    ):
        return counts
    if workers.get("cacheWriteInputTokensReported") is False and all(
        row.get("cacheWriteInputTokensReported") is not False for row in known
    ):
        remainder["cacheWriteInputTokensReported"] = False
    return {**counts, missing.pop(): remainder}


def _corrects_count(current: Mapping[str, Any], saved: Mapping[str, Any]) -> bool:
    # Gaining or losing the reporting flag cannot date a sibling's correction.
    if all(current[key] == saved[key] for key in TOKEN_FIELDS.values()):
        return False
    return not (_same_sdk_count(current, saved) or _preserves_sdk_count(current, saved))


def _confirmed_counters(
    counters: Mapping[str, WriteCounters],
    events: RolloutEvents,
    matched: set[str],
    times: Mapping[str, str],
    write_times: Mapping[str, str | None],
    confirmed: dict[str, str],
) -> tuple[dict[str, WriteCounters], dict[str, str]]:
    """A rejected retry can confirm one counter without confirming its siblings."""
    updated = dict(counters)
    counter_times = {}
    for key in matched & counters.keys():
        rows = events[key].counters
        if rows and key in times:
            updated[key] = [
                new if new["cacheWriteInputTokens"] == old["cacheWriteInputTokens"] else old
                for new, old in zip(rows, counters[key])
            ]
            # The worker clock bounds its saved rows. Only matching counters
            # can move that bound on a rejected retry.
            last = max((row["at"] for row in updated[key]), key=_timestamp_ns)
            # A single report may have confirmed the total more recently
            # than any individual row, before this retry advances the clock.
            prior = write_times.get(key, times[key])
            counter_times[key] = max(last, prior, key=_timestamp_ns) if prior else last
            if _timestamp_ns(last) > _timestamp_ns(confirmed.get(key, times[key])):
                confirmed[key] = last
    return updated, counter_times


def _write_observation(readings: list[dict[str, Any]], best: dict[str, Any]) -> str:
    """Date a borrowed SDK subtotal with the receipt that supplied the writes."""
    return max(
        (
            row["observedAt"]
            for row in readings
            if row["cacheWriteInputTokens"] == best["cacheWriteInputTokens"]
            and _breakdown(row) == _breakdown(best)
        ),
        key=_timestamp_ns,
    )


def _write_floor(counts: Mapping[str, int], at: str | None) -> dict[str, Any] | None:
    if at and counts["cacheWriteInputTokens"]:
        return {"writes": counts["cacheWriteInputTokens"], "at": at}
    return None


def _sdk_reading(
    best: dict[str, Any],
    selected: dict[str, Any],
    candidates: list[dict[str, Any]],
    native: dict[str, Any] | None,
    at: datetime | None,
    written: str | None,
) -> dict[str, Any]:
    # A rollout dates its own reads. Otherwise retain both SDK times.
    if best is not selected:
        field = "observedAt" if at else "sdkWriteAt"
        best = {**best, field: _write_observation(candidates, best)}
    if native and at and native["cacheWriteInputTokens"]:
        best = {**best, "writeFloor": _write_floor(native, written or at.isoformat())}
    return best
