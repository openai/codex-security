"""Track worker token counts and the times that confirmed them across retries."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from workbench_target_state import _timestamp_ns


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
        if not snapshot["cacheWriteInputTokens"]:
            if snapshot.get(flag) is False:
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
        # An explicit cumulative zero can fill a previous turn's omission
        # only when these snapshots accounted for all the missing inputs.
        flag = "cacheWriteInputTokensReported"
        if responses is not None:
            self.partial_response |= responses.get(flag) is False
        elif (
            not self.partial_response
            and self.zero_inputs == self.tokens["inputTokens"]
            and not self.tokens["cacheWriteInputTokens"]
        ):
            self.tokens.pop(flag, None)
        self.zero_inputs = None
        self.response_writes_at = self.snapshot_writes_at = None


@dataclass(frozen=True)
class RolloutEvent:
    """A thread's final count can include writes reported before its latest reads."""

    at: str | None
    counts: dict[str, int]
    writes_at: str | None = None
    sdk_at: str | None = None

    def confirmed(self, at: str | None, saved_write: str | None) -> RolloutEvent:
        """Keep the last actual write report when equal counts confirm a read."""
        if (
            not self.counts["cacheWriteInputTokens"]
            and self.counts.get("cacheWriteInputTokensReported") is False
        ):
            return RolloutEvent(at, self.counts, sdk_at=self.sdk_at)
        reported = self.writes_at or self.at
        if saved_write is not None and (
            reported is None or _timestamp_ns(saved_write) > _timestamp_ns(reported)
        ):
            reported = saved_write
        if at is None or reported is None or _timestamp_ns(reported) >= _timestamp_ns(at):
            reported = None
        return RolloutEvent(at, self.counts, reported, self.sdk_at)

    def supplies_writes(self, saved: Mapping[str, int], writes_at: str | None) -> bool:
        """A replay can fill missing writes or correct an earlier write report."""
        if self.at is None or self.counts.get("cacheWriteInputTokensReported") is False:
            return False
        if _breakdown(self.counts) != _breakdown(saved):
            return False
        if writes_at is not None:
            return _timestamp_ns(self.writes_at or self.at) > _timestamp_ns(writes_at)
        # An older saved count may have known writes without a separate timestamp.
        return (
            saved.get("cacheWriteInputTokensReported") is False
            and not saved["cacheWriteInputTokens"]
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
    write_times: Mapping[str, str],
    parents: set[str],
) -> bool:
    """Retain confirmed writes and report any stale reductions to the caller."""
    restored = False
    stale = False
    workers = usage["byRole"]["workers"]
    for key, event in events.items():
        previous = saved.get(key)
        if key in parents or previous is None or _breakdown(event.counts) != _breakdown(previous):
            continue
        at = write_times.get(key, times.get(key))
        partial = event.counts.get("cacheWriteInputTokensReported") is False
        reported = event.writes_at or event.at
        if previous == event.counts and event.writes_at is not None:
            events[key] = event.confirmed(event.at, at)
            continue
        difference = previous["cacheWriteInputTokens"] - event.counts["cacheWriteInputTokens"]
        if difference:
            if difference < 0 or at is None or event.at is None:
                continue
            # A partial zero omits writes. Only a later explicit report
            # can lower the saved count for the same input and output.
            if not partial or event.counts["cacheWriteInputTokens"]:
                if _timestamp_ns(reported) > _timestamp_ns(at):
                    continue
                stale = True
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
        events[key] = RolloutEvent(event.at, previous, at)
        restored = True
    if restored:
        flag = "cacheWriteInputTokensReported"
        if any(e.counts.get(flag) is False for k, e in events.items() if k not in parents):
            workers[flag] = usage[flag] = False
        else:
            workers.pop(flag, None)
            if usage["byRole"]["parent"].get(flag) is not False:
                usage.pop(flag, None)
    return stale


def _confirmed_write_times(
    write_times: Mapping[str, str],
    times: Mapping[str, str],
    events: RolloutEvents,
    counts: Mapping[str, dict[str, int]],
) -> dict[str, str]:
    """A rejected retry can confirm reads and writes at different times."""
    updated = dict(write_times)
    for key, event in events.items():
        if key not in times or event.counts != counts.get(key):
            continue
        if event.writes_at is not None:
            updated[key] = event.writes_at
        elif event.at == times[key]:
            updated.pop(key, None)
    return updated


def _token_quality(usage: Mapping[str, Any]) -> tuple[int, bool]:
    return usage.get("totalTokens", -1), usage.get("cacheWriteInputTokensReported") is not False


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
        merged["rolloutWriteTimes"] = source["rolloutWriteTimes"]
    counts = source.get("rolloutCounts")
    if not counts:
        return
    merged["rolloutCounts"] = counts
    # An SDK observation orders receipts for one worker. It never dates
    # the rollout or advances another worker's cutoff.
    observed = {}
    for prior in observations:
        for key, at in prior.get("sdkObservedAt", {}).items():
            if key in counts and counts[key] == prior.get("rolloutCounts", {}).get(key):
                if key not in observed or _timestamp_ns(at) > _timestamp_ns(observed[key]):
                    observed[key] = at
    if observed:
        merged["sdkObservedAt"] = observed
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
