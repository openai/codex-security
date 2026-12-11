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

    def record_snapshot(
        self,
        timestamp: datetime,
        snapshot: dict[str, int],
        legacy: dict[str, int],
        delta: dict[str, int],
    ) -> None:
        # A cumulative zero covers earlier omissions only if it accounts for
        # every input in this turn. A reset can leave earlier inputs unreported.
        flag = "cacheWriteInputTokensReported"
        reported = bool(snapshot["cacheWriteInputTokens"])
        if (
            not reported
            and snapshot.get(flag) is not False
            and not legacy["cacheWriteInputTokens"]
            and snapshot["inputTokens"] == legacy["inputTokens"] + delta["inputTokens"]
        ):
            legacy.pop(flag, None)
            delta.pop(flag, None)
            reported = True
        self.record_time(timestamp, reported)

    def record_time(self, timestamp: datetime, reported_writes: bool) -> None:
        self.tokens_updated_at = max(self.tokens_updated_at or timestamp, timestamp)
        if reported_writes:
            self.writes_updated_at = max(self.writes_updated_at or timestamp, timestamp)


@dataclass(frozen=True)
class RolloutEvent:
    """A thread's final count can include writes reported before its latest reads."""

    at: str | None
    counts: dict[str, int]
    writes_at: str | None = None

    def confirmed(self, at: str | None) -> RolloutEvent:
        """A matching read confirms only the writes reported alongside it."""
        writes_at = self.writes_at
        if at is None or writes_at is None or _timestamp_ns(writes_at) >= _timestamp_ns(at):
            writes_at = None
        return RolloutEvent(at, self.counts, writes_at)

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


def _adds_worker_writes(
    events: RolloutEvents, saved: Mapping[str, dict[str, int]], retired: set[str]
) -> bool:
    # During a replay, changing only a reporting flag must not retire the
    # cutoff for another worker. Accept new writes if all counts survive.
    return all(
        key in events and _preserves_sdk_count(events[key].counts, previous)
        for key, previous in saved.items()
    ) and any(
        key in saved
        and events[key].counts["cacheWriteInputTokens"] > saved[key]["cacheWriteInputTokens"]
        for key in retired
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
        difference = previous["cacheWriteInputTokens"] - event.counts["cacheWriteInputTokens"]
        if difference:
            if difference < 0 or key not in times or event.at is None:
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
