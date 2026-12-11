"""Track worker token counts and the times that confirmed them across retries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from workbench_target_state import _timestamp_ns


@dataclass(frozen=True)
class RolloutEvent:
    """A thread's final count can include writes reported before its latest reads."""

    at: str | None
    counts: dict[str, int]
    writes_at: str | None = None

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
) -> None:
    """Reconcile each worker's writes without discarding other workers' input."""
    restored = False
    workers = usage["byRole"]["workers"]
    for key, event in events.items():
        previous = saved.get(key)
        if key in parents or previous is None or _breakdown(event.counts) != _breakdown(previous):
            continue
        at = write_times.get(key, times.get(key))
        reported = event.writes_at or event.at
        difference = previous["cacheWriteInputTokens"] - event.counts["cacheWriteInputTokens"]
        if difference:
            # Keep a partial subtotal and its clocks when an older report
            # omits known writes. Full counts with a single clock still go
            # through the normal checks for stale replacements.
            if (
                difference < 0
                or (
                    key not in write_times
                    and previous.get("cacheWriteInputTokensReported") is not False
                )
                or key not in times
                or reported is None
                or _timestamp_ns(reported) > _timestamp_ns(at)
            ):
                continue
            usage["cacheWriteInputTokens"] += difference
            workers["cacheWriteInputTokens"] += difference
            events[key] = RolloutEvent(times[key], previous, write_times.get(key))
        else:
            if (
                event.counts.get("cacheWriteInputTokensReported") is not False
                or previous.get("cacheWriteInputTokensReported") is False
            ):
                continue
            # An unchanged positive subtotal can confirm writes separately
            # from reads. Omitting the write field cannot confirm a zero.
            if event.counts["cacheWriteInputTokens"] and reported is not None:
                if at is None or _timestamp_ns(reported) > _timestamp_ns(at):
                    at = reported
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
