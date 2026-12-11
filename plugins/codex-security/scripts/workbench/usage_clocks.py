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
