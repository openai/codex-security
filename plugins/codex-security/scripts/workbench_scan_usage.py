"""Measure scan-owned Codex token usage from the live thread graph."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))
from snapshot_sqlite import readonly_sqlite_uri
from workbench.storage import archive_source_directory, worker_usage_directory
from workbench_target_state import _timestamp_ns

TOKEN_FIELDS = {
    "input_tokens": "inputTokens",
    "cached_input_tokens": "cachedInputTokens",
    "cache_write_input_tokens": "cacheWriteInputTokens",
    "output_tokens": "outputTokens",
    "reasoning_output_tokens": "reasoningOutputTokens",
    "total_tokens": "totalTokens",
}
STATE_DATABASE_NAME = re.compile(r"state_(\d+)\.sqlite")
STATE_DATABASE_TIMEOUT_SECONDS = 1.0


# Each thread contributes its final counts, including any SDK supplement,
# and the time of its contributing rollout, if one exists.
RolloutEvents = dict[str, tuple[str | None, dict[str, int]]]


@dataclass(frozen=True)
class RolloutSession:
    """Associate a thread and its optional parent with the path of the rollout used for usage accounting."""

    thread_id: str
    parent_thread_id: str | None
    path: Path


@dataclass
class RolloutUsage:
    """Collect token counts, their update time, warnings, and account rate-limit observations for a rollout."""

    tokens: dict[str, int]
    warnings: set[str]
    tokens_updated_at: datetime | None
    rate_limits: dict[str, dict[str, Any]]


def stored_scan_cost_fields(value: str | None, *, for_merge: bool = False) -> dict[str, Any]:
    """Project measured usage without changing the existing legacy cost contract."""

    if value is None:
        return {}
    stored = json.loads(value, parse_constant=_reject_nonstandard_json_number)
    if not isinstance(stored, dict):
        return {}
    if "usage" not in stored:
        return {"cost": stored}
    fields = {"usage": stored["usage"]}
    if for_merge:
        for key, expected in (
            ("alternateUsage", dict),
            ("multiThreadAt", (str, type(None))),
            ("tokenThreadCount", int),
            ("tokenTimeMissing", bool),
            ("rolloutTokenTime", bool),
            ("rolloutTimes", dict),
            ("rolloutCounts", dict),
            ("sdkCutoffs", dict),
            ("sdkConfirmations", dict),
            ("tokenScope", list),
            ("tokenAttempts", list),
            ("tokenWrites", int),
            ("tokenRoles", dict),
            ("coverageRoles", dict),
            ("partialWrites", list),
            ("partialPrices", list),
        ):
            if key in stored and isinstance(stored[key], expected):
                fields[key] = stored[key]
    if isinstance(stored.get("cost"), dict):
        fields["cost"] = stored["cost"]
        if for_merge:
            # Older records lack a price timestamp. Their usage can be newer than the price.
            fields["costObservedAt"] = stored.get("costObservedAt")
    return fields


def reconcile_completed_scan_cost(
    connection: sqlite3.Connection,
    scan: sqlite3.Row,
    cost_json: str,
) -> None:
    """Persist authoritative SDK cost without discarding measured worker usage."""

    stored = stored_scan_cost_fields(scan["cost_json"], for_merge=True)
    completion = stored.get("usage", {}).get("completion")
    rollout_events = {}
    stored, native, coverage_only = collect_retry_usage(
        connection,
        scan,
        stored,
        rollout_events=rollout_events,
        thread_id=completion["threadId"] if completion else None,
        completed_turn_id=completion["turnId"] if completion and completion["finalized"] else None,
    )
    fields = merge_scan_usage_fields(
        stored,
        stored_scan_cost_fields(cost_json),
        collected=native,
        rollout_events=rollout_events,
        coverage_only=coverage_only,
    )
    if completion:
        usage = {**fields["usage"], "completion": completion}
        if not completion["finalized"]:
            if usage["coverage"] == "complete":
                usage["coverage"] = "partial"
            usage["warnings"] = sorted({*usage.get("warnings", []), "turn_in_progress"})
        fields["usage"] = usage
    cost_json = json.dumps(
        fields if "usage" in fields else fields["cost"],
        separators=(",", ":"),
        allow_nan=False,
    )
    connection.execute("BEGIN IMMEDIATE")
    with connection:
        connection.execute(
            "UPDATE scans SET cost_json = ? WHERE id = ? AND status = 'complete'",
            (cost_json, scan["id"]),
        )


def _retain_rate_limit(limits: dict[str, dict[str, Any]], snapshot: dict[str, Any] | None) -> None:
    if not snapshot or not (snapshot.get("primary") or snapshot.get("secondary")):
        return
    key = snapshot["limitId"]
    if key not in limits or _timestamp_ns(snapshot["observedAt"]) >= _timestamp_ns(
        limits[key]["observedAt"]
    ):
        limits[key] = snapshot


def merge_scan_usage_fields(
    *observations: Mapping[str, Any],
    collected: dict[str, Any] | None = None,
    coverage_only: bool = False,
    rollout_events: RolloutEvents | None = None,
) -> dict[str, Any]:
    """Reconcile overlapping measurements without summing the same execution twice."""

    # Current collectors take event times only from contributing rollouts.
    # Earlier runtime records could use an SDK observation for the same field.
    if collected is not None:
        source = {"usage": collected, "rolloutTokenTime": True}
        if rollout_events:
            # Failed and losing attempts belong in coverage only.
            source["tokenScope"] = sorted(rollout_events)
            source["rolloutTimes"] = {
                key: at for key, (at, _) in rollout_events.items() if at is not None
            }
            # A first rollout can confirm or correct a saved SDK reading.
            # Keep the counts even for threads that have no rollout time yet.
            source["rolloutCounts"] = {key: counts for key, (_, counts) in rollout_events.items()}
        observations = (*observations, source)
    sources = []
    merged: dict[str, Any] = {}
    latest_coverage: dict[str, Any] | None = None
    rate_limits: dict[str, dict[str, Any]] = {}
    estimates = []
    saved = []
    restrictions = []
    readings = []
    for observation in observations:
        usage = observation.get("usage")
        # An unpriced retry can change which estimate fits. Replay the
        # original order, including the price that was displayed last time.
        prices = observation.get("partialPrices", [])
        estimates.extend((row["cost"], row.get("costObservedAt")) for row in prices)
        if isinstance(observation.get("cost"), dict) and not any(
            row["cost"] == observation["cost"] for row in prices
        ):
            # Older records kept the displayed price separate.
            observed = usage.get("observedAt") if isinstance(usage, dict) else None
            estimates.append((observation["cost"], observation.get("costObservedAt", observed)))
        if not isinstance(usage, dict):
            continue
        saved.extend(observation.get("partialWrites", []))
        for snapshot in usage.get("accountRateLimits", []):
            _retain_rate_limit(rate_limits, snapshot)
        if "multiThreadAt" in observation:
            restrictions.append((usage["totalTokens"], observation["multiThreadAt"]))
        # The saved alternative contributes counts only, never coverage or price.
        if isinstance(observation.get("alternateUsage"), dict):
            readings.append(observation["alternateUsage"])
        # The latest coverage can describe a different set of threads.
        reading = usage
        if (
            "tokensObservedAt" in usage
            or "tokenThreadCount" in observation
            or "tokenTimeMissing" in observation
            or "tokenWrites" in observation
            or "tokenRoles" in observation
        ):
            reading = usage.copy()
            if "tokensObservedAt" in usage:
                reading["observedAt"] = reading.pop("tokensObservedAt")
            elif observation.get("tokenTimeMissing"):
                reading.pop("observedAt", None)
            if "tokenThreadCount" in observation:
                reading["threadCount"] = observation["tokenThreadCount"]
                reading.pop("byRole", None)
            if "tokenWrites" in observation:
                reading["cacheWriteInputTokens"] = observation["tokenWrites"]
                reading.pop("byRole", None)
            if "tokenRoles" in observation:
                reading["byRole"] = observation["tokenRoles"]
        # A rejected retry still reports coverage and rate limits. It cannot
        # win on observation time or return later as an untimed alternative.
        if not (coverage_only and usage is collected):
            readings.append(reading)
            sources.append((reading, observation))
        if "coverageRoles" in observation:
            usage = {**usage, "byRole": observation["coverageRoles"]}
        if usage.get("coverage") not in ("complete", "partial"):
            continue
        latest_coverage = (
            usage if latest_coverage is None else _merge_usage_coverage(latest_coverage, usage)
        )
    usage = None
    if readings:
        usage, retained, selected = _best_usage(readings, saved, restrictions)
        merged.update(retained)
        # Preserve the evidence for the winning count independently of the
        # latest coverage. A partial retry can add attempts or lose workers.
        source = next((item for reading, item in sources if reading is selected), {})
        token_scope = source.get("tokenScope", selected.get("coverageScope", []))
        if "tokensUpdatedAt" in usage:
            if source.get("rolloutTimes"):
                merged["rolloutTimes"] = source["rolloutTimes"]
                if source.get("rolloutCounts"):
                    counts = source["rolloutCounts"]
                    merged["rolloutCounts"] = counts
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
                            if key in confirmed and (
                                key not in times or times[key] == confirmed[key]
                            ):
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
            if usage.get("source") == "codex_runtime":
                if source.get("rolloutTokenTime"):
                    merged["rolloutTokenTime"] = True
                else:
                    # Older collectors used SDK observation times. Retain
                    # the attempts needed to reconstruct their chosen time.
                    attempts = source.get("tokenAttempts") or [
                        key
                        for key in selected.get("coverageScope", [])
                        if key.startswith("worker-attempt:")
                    ]
                    if attempts:
                        merged["tokenAttempts"] = attempts
                        token_scope = sorted(set(token_scope).union(attempts))
        # Older records kept a single price alongside the write subtotal.
        estimates[:0] = [(row["cost"], row.get("costObservedAt")) for row in saved if "cost" in row]
    if usage is not None and latest_coverage is not None and latest_coverage is not usage:
        token_time = usage.get("observedAt")
        token_roles = usage.get("byRole")
        token_threads = usage.get("threadCount")
        usage = usage.copy()
        usage.pop("tokensObservedAt", None)
        if token_time is not None and token_time != latest_coverage.get("observedAt"):
            usage["tokensObservedAt"] = token_time
        elif token_time is None and "observedAt" in latest_coverage:
            # Undated readings must not inherit a later coverage timestamp.
            merged["tokenTimeMissing"] = True
        for field in (
            "coverage",
            "coverageScope",
            "threadCount",
            "missingThreadCount",
            "warnings",
            "observedAt",
            "completion",
            "byRole",
        ):
            if field in latest_coverage:
                usage[field] = latest_coverage[field]
            else:
                usage.pop(field, None)
        # A borrowed subtotal can temporarily hide the coverage split.
        # Restore it only when the role counts add up to the displayed tokens.
        partial = usage.get("cacheWriteInputTokensReported") is False
        roles = usage.get("byRole")
        if roles is not None and any(
            sum(role[field] for role in roles.values()) != usage[field]
            for field in TOKEN_FIELDS.values()
        ):
            usage.pop("byRole")
            if (
                partial
                and sum(role["totalTokens"] for role in roles.values()) == usage["totalTokens"]
            ):
                merged["coverageRoles"] = roles
        # A retry may see only the parent. Keep the original worker split
        # until we can verify the source of an older runtime timestamp.
        legacy_runtime = (
            usage.get("source") == "codex_runtime"
            and "tokensUpdatedAt" in usage
            and "rolloutTokenTime" not in merged
            and token_roles is not None
        )
        if partial or legacy_runtime or "rolloutTimes" in merged:
            # Even with the same thread count, coverage alone can have roles.
            # On reload the token reading must still have none in that case.
            if token_threads is not None and (
                token_threads != usage.get("threadCount")
                or (token_roles is None and "byRole" in usage)
            ):
                merged["tokenThreadCount"] = token_threads
            if token_roles is not None and token_roles != usage.get("byRole"):
                merged["tokenRoles"] = token_roles
    priced_usage = usage
    if usage is not None:
        merged["usage"] = usage
        # Coverage may omit a worker or include a missing worker that
        # contributed no tokens. Retry only against the winning count's IDs.
        if ("rolloutTimes" in merged or "tokenAttempts" in merged) and set(
            usage.get("coverageScope", [])
        ) != set(token_scope):
            merged["tokenScope"] = token_scope
        # A newer, smaller coverage report cannot relax the workers' write limit.
        if "tokenRoles" in merged and "tokenWrites" not in merged:
            priced_usage = {**usage, "byRole": merged["tokenRoles"]}
    cost, cost_observed_at = _select_cost(estimates, priced_usage)
    if cost is not None and usage is not None and type(usage.get("totalTokens")) is int:
        extra = _retained_prices(estimates, usage["totalTokens"], cost)
        if extra:
            merged["partialPrices"] = extra
    if cost is not None:
        merged["cost"] = cost
        if cost_observed_at is not None:
            merged["costObservedAt"] = cost_observed_at
    cost_warning = "cost_estimate_covers_earlier_usage"
    if (
        cost is not None
        and usage is not None
        and usage.get("coverage") in ("complete", "partial")
        and type(usage.get("totalTokens")) is int
    ):
        warnings = set(usage.get("warnings", []))
        warnings.discard(cost_warning)
        if not _cost_matches_usage(cost, priced_usage):
            warnings.add(cost_warning)
        if warnings != set(usage.get("warnings", [])):
            updated = {**usage}
            updated["coverage"] = (
                "partial"
                if warnings - {cost_warning} or usage.get("missingThreadCount", 0)
                else "complete"
            )
            if warnings:
                updated["warnings"] = sorted(warnings)
            else:
                updated.pop("warnings", None)
            merged["usage"] = updated
    if rate_limits:
        merged["usage"] = {
            **merged["usage"],
            "accountRateLimits": list(rate_limits.values()),
        }
    return merged


def _retained_prices(
    estimates: list[tuple[dict[str, Any], str | None]], total: int, selected: Mapping[str, Any]
) -> list[dict[str, Any]]:
    # The last arrival decides whether timestamps break a tie. If it is
    # timed, a correction with a newer timestamp can win from an earlier row.
    # Keep both positions for each set of counts a worker may report later.
    last = {}
    newest = {}
    for index, (cost, observed) in enumerate(estimates):
        # Corrections can change a complete breakdown. A price may also
        # arrive before the corresponding usage. Only smaller totals expire.
        if cost["inputTokens"] + cost["outputTokens"] < total:
            continue
        key = (
            cost["inputTokens"],
            cost["outputTokens"],
            cost["cachedInputTokens"],
            cost["cacheWriteInputTokens"],
        )
        last[key] = index
        timestamp = _timestamp_ns(observed)
        if timestamp is not None and (key not in newest or timestamp >= newest[key][0]):
            newest[key] = (timestamp, index)

    keep = set(last.values()) | {index for _, index in newest.values()}
    if len(keep) == 1 and estimates[next(iter(keep))][0] == selected:
        return []
    prices = []
    for index in sorted(keep):
        cost, observed = estimates[index]
        row = {"cost": cost}
        if observed is not None:
            row["costObservedAt"] = observed
        prices.append(row)
    return prices


def _select_cost(
    estimates: list[tuple[dict[str, Any], str | None]],
    usage: Mapping[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    # Match complete usage first. For partial readings keep the fullest estimate.
    # Compare equally applicable prices by observation time. For legacy
    # corrections missing a timestamp, prefer the last receipt.
    cost = None
    quality = None
    cost_time = None
    cost_observed_at = None
    for estimate, timestamp in reversed(estimates):
        candidate = _cost_quality(estimate, usage)
        observed = _timestamp_ns(timestamp)
        if quality is not None and candidate < quality:
            continue
        if candidate == quality and (
            observed is None or cost_time is None or observed <= cost_time
        ):
            continue
        cost, quality, cost_time = estimate, candidate, observed
        cost_observed_at = timestamp
    return cost, cost_observed_at if cost_time is not None else None


def _cost_matches_usage(cost: Mapping[str, Any], usage: Mapping[str, Any]) -> bool:
    if usage.get("totalTokens") != cost["inputTokens"] + cost["outputTokens"]:
        return False
    # A late cache breakdown can change the price without adding tokens.
    fields = ["inputTokens", "outputTokens", "cachedInputTokens"]
    if usage.get("cacheWriteInputTokensReported") is not False:
        fields.append("cacheWriteInputTokens")
    elif cost["cacheWriteInputTokens"] < usage["cacheWriteInputTokens"]:
        return False
    elif "byRole" in usage:
        # Unreported writes can only fill uncached input in roles that
        # have not reported a complete write count.
        maximum = sum(
            role["inputTokens"] - role["cachedInputTokens"]
            if role.get("cacheWriteInputTokensReported") is False
            else role["cacheWriteInputTokens"]
            for role in usage["byRole"].values()
        )
        if cost["cacheWriteInputTokens"] > maximum:
            return False
    return all(usage.get(field) == cost[field] for field in fields)


def _merge_usage_coverage(previous: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
    if previous == observed:
        return observed
    previous_at = _timestamp_ns(previous.get("observedAt"))
    observed_at = _timestamp_ns(observed.get("observedAt"))
    if previous_at is not None and observed_at is not None and previous_at > observed_at:
        previous, observed = observed, previous
    previous_scope = previous.get("coverageScope")
    observed_scope = observed.get("coverageScope")
    covers_previous = (
        previous_scope is not None
        and observed_scope is not None
        and set(previous_scope).issubset(observed_scope)
    )
    scope_gap = previous_scope is not None and observed_scope is not None and not covers_previous
    unresolved_previous = (previous["coverage"] == "partial" and not covers_previous) or scope_gap
    merged = {**observed}
    if unresolved_previous:
        merged["coverage"] = "partial"
        merged["missingThreadCount"] = max(
            previous.get("missingThreadCount", 0), observed.get("missingThreadCount", 0)
        )
        warnings = set(previous.get("warnings", [])) | set(observed.get("warnings", []))
        if scope_gap:
            # A newer subset can grow while still staying below the older
            # aggregate. Neither subtotal proves complete usage for the union.
            warnings.add("usage_scope_incomplete")
        if warnings:
            merged["warnings"] = sorted(warnings)
        if previous.get("completion", {}).get("finalized") is False:
            merged["completion"] = previous["completion"]
    if previous_scope is not None and observed_scope is not None:
        merged["coverageScope"] = sorted(set(previous_scope) | set(observed_scope))
    elif previous_scope is not None and observed["coverage"] == "complete":
        merged["coverageScope"] = previous_scope
    elif unresolved_previous:
        # An older subtotal without scope cannot prove which gaps a later
        # collector has resolved. Retain that uncertainty across future merges.
        merged.pop("coverageScope", None)
    return merged


def _cost_quality(
    cost: Mapping[str, Any], usage: Mapping[str, Any] | None
) -> tuple[bool, int, bool]:
    matches = usage is not None and _cost_matches_usage(cost, usage)
    complete = usage is not None and usage.get("coverage") == "complete"
    return complete and matches, cost["inputTokens"] + cost["outputTokens"], matches


def _token_quality(usage: Mapping[str, Any]) -> tuple[int, bool]:
    return usage.get("totalTokens", -1), usage.get("cacheWriteInputTokensReported") is not False


def _breakdown(usage: Mapping[str, Any]) -> tuple[int, ...]:
    return tuple(
        usage[key]
        for key in ("inputTokens", "cachedInputTokens", "outputTokens", "reasoningOutputTokens")
    )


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

    # Reconcile workers per thread in _worker_usage_receipts. Equal scan
    # totals cannot tell us whether the same workers performed the writes.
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


def collect_scan_usage_safely(
    connection: sqlite3.Connection, scan: sqlite3.Row, **options: Any
) -> dict[str, Any]:
    try:
        return collect_scan_usage(connection, scan, **options)
    except (Exception, SystemExit) as exc:
        try:
            print(f"Could not collect scan token usage: {exc}", file=sys.stderr)
        except OSError:
            # A closed diagnostic stream must not replace the unavailable-usage result.
            pass
        return _unavailable_usage("usage_collection_failed")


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
    if min(remainder.values()) < 0 or _uncached_input(remainder) < 0:
        return counts
    if workers.get("cacheWriteInputTokensReported") is False and all(
        row.get("cacheWriteInputTokensReported") is not False for row in known
    ):
        remainder["cacheWriteInputTokensReported"] = False
    return {**counts, missing.pop(): remainder}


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


def _corrects_count(current: Mapping[str, Any], saved: Mapping[str, Any]) -> bool:
    # Completing a partial count only describes this worker. It cannot
    # date a change in another worker's receipt.
    return not (_same_sdk_count(current, saved) or _preserves_sdk_count(current, saved))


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


def collect_retry_usage(
    connection: sqlite3.Connection,
    scan: sqlite3.Row,
    stored: dict[str, Any],
    **options: Any,
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Return saved usage, the retry and whether it contributes only coverage and limits."""
    previous = stored.get("usage", {})
    roles = stored.get("tokenRoles", previous.get("byRole"))
    if "tokensUpdatedAt" not in previous or roles is None:
        return stored, collect_scan_usage_safely(connection, scan, **options), False

    legacy = previous.get("source") == "codex_runtime" and not stored.get("rolloutTokenTime")
    receipts: dict[str, tuple[str, dict[str, Any]]] = {}
    replaced: dict[str, str] = {}
    events = options.setdefault("rollout_events", {})
    parents: set[str] = set()
    current = collect_scan_usage_safely(
        connection,
        scan,
        receipts_by_attempt=receipts if legacy else None,
        replaced_rollouts=replaced,
        parent_threads=parents,
        **options,
    )
    scope = set(stored.get("tokenScope", previous.get("coverageScope", [])))
    parent = current.get("byRole", {}).get("parent")
    # Losing an empty parent changes coverage but leaves the worker
    # counts comparable. Still check their timestamps on this retry.
    same_parent = roles["parent"] == parent or (
        parent is not None and roles["parent"]["totalTokens"] == parent["totalTokens"] == 0
    )
    if (
        not scope.issubset(current.get("coverageScope", []))
        or not same_parent
        or _token_quality(current) < _token_quality(previous)
    ):
        return stored, current, False

    # A different worker can report the same time. Remove only the
    # superseded thread's event from the original set of rollout clocks.
    times = stored.get("rolloutTimes", {})
    # A repeated snapshot can advance the same worker's clock. An older
    # replay cannot displace a later event from the saved count.
    surviving = {
        key: at
        for key, at in times.items()
        if key not in replaced or _timestamp_ns(replaced[key]) < _timestamp_ns(at)
    }
    counts = _saved_rollout_counts(stored, scope, roles["workers"], parents)
    originals = _sdk_clocks(stored, counts, times)
    cutoffs = _sdk_cutoffs(originals, times, surviving)
    # A worker can confirm a count before a different worker's cutoff.
    # Store that one time separately so workers can share the original clocks.
    confirmations = _sdk_confirmations(stored)
    # Once a confirmation becomes the worker's own rollout time, an older
    # replay still affects only this worker, not a sibling's correction.
    for key, at in confirmations.items():
        if key in surviving and (
            key not in replaced or (key in events and events[key][1] == counts[key])
        ):
            cutoffs[key] = at
    if cutoffs or "sdkCutoffs" in stored:
        stored = {
            **stored,
            "rolloutCounts": counts,
            "sdkCutoffs": originals,
            "sdkConfirmations": confirmations,
        }

    # A fresh correction for one worker cannot authorize another worker's
    # stale rollout. Keep that worker's SDK counts in both totals.
    newer_event = False
    replayed = False
    for key, cutoff in cutoffs.items():
        if key not in events or key in parents:
            continue
        at, reading = events[key]
        # Both an SDK fallback and a partial write can hide the original time.
        original = replaced.get(key, at)
        if (
            key in surviving
            and original is not None
            and _timestamp_ns(original) < _timestamp_ns(surviving[key])
        ):
            replayed = True
        confirmed_at = confirmations.get(key)
        if (
            _same_sdk_count(reading, counts[key])
            and at is not None
            and (confirmed_at is None or _timestamp_ns(at) > _timestamp_ns(confirmed_at))
        ):
            # The confirmation survives even if we reject a sibling's replacement.
            confirmations[key] = confirmed_at = at
        if cutoff is not None and (
            confirmed_at is None or _timestamp_ns(confirmed_at) < _timestamp_ns(cutoff)
        ):
            confirmed_at = None
        if reading == counts[key]:
            # An exact SDK fallback can reuse the worker's confirmation once
            # every later contributor has been replaced.
            events[key] = (confirmed_at, reading)
            continue
        if at is None:
            continue
        cutoff = confirmed_at or cutoff
        if cutoff is None or _timestamp_ns(at) > _timestamp_ns(cutoff):
            if _corrects_count(reading, counts[key]):
                newer_event = True
        elif _token_quality(reading) == _token_quality(counts[key]):
            # Matching partial counts can still supply known writes.
            # Retain the larger subtotal without dating it with an old event.
            best = reading if _prefer_usage(reading, counts[key]) else counts[key]
            for field in TOKEN_FIELDS.values():
                delta = best[field] - reading[field]
                current[field] += delta
                current["byRole"]["workers"][field] += delta
            # A compatible write increase keeps the breakdown's original
            # confirmation. The supplement cannot advance that time.
            events[key] = (confirmed_at, best)
            if best != reading:
                current["source"] = "codex_runtime"

    # Check every worker even when another one is stale. A more complete
    # reading can still win on quality and needs the verified clocks.
    stale = False
    for key, at in surviving.items():
        if key not in events:
            stale = True
            continue
        observed, reading = events[key]
        if observed is None or _timestamp_ns(observed) < _timestamp_ns(at):
            # A replay can fill in missing writes at the saved time, even
            # if the first observation came from a native rollout.
            if (
                key in replaced
                or key not in counts
                or not _preserves_sdk_count(reading, counts[key])
            ):
                stale = True
                continue
            events[key] = (at, reading)
            if observed is not None:
                replayed = True
        elif _timestamp_ns(observed) > _timestamp_ns(at) and (
            key not in counts or _corrects_count(reading, counts[key])
        ):
            newer_event = True
    # A repeated subtotal cannot date an untimed change. A replacement
    # matters only when it displaced a rollout used for the saved counts.
    if replayed and not newer_event and len(surviving) == len(times):
        # An idle worker can add coverage without changing the count.
        if any(
            not _preserves_sdk_count(reading, counts[key])
            if key in counts
            else reading["totalTokens"] != 0
            for key, (_, reading) in events.items()
        ):
            stale = True
    if stale and _token_quality(current) == _token_quality(previous):
        # Rejecting a replacement also restores the clock it would retire.
        if len(surviving) != len(times):
            cutoffs = _sdk_cutoffs(originals, times, times)
        # Even a rejected retry can confirm the saved counts for one worker.
        # Advance only that clock so an older correction cannot win next time.
        confirmed = {
            key: at
            for key, (at, reading) in events.items()
            if at is not None
            and key in counts
            and _same_sdk_count(reading, counts[key])
            and (
                key in cutoffs
                and cutoffs[key] is None
                or _timestamp_ns(at) > _timestamp_ns(times.get(key) or cutoffs[key])
            )
        }
        if confirmed:
            times = {**times, **confirmed}
            previous = {**previous, "tokensUpdatedAt": max(times.values(), key=_timestamp_ns)}
            stored = {**stored, "usage": previous, "rolloutTimes": times}
        return stored, current, True
    # A worker's confirmation can outlive every original contributor.
    if times:
        latest = max(
            (at for at, _ in events.values() if at is not None), key=_timestamp_ns, default=None
        )
        if latest is not None:
            current["tokensUpdatedAt"] = latest
    if len(surviving) != len(times):
        previous = previous.copy()
        stored = {**stored, "usage": previous, "rolloutTimes": surviving}
        if surviving:
            previous["tokensUpdatedAt"] = max(surviving.values(), key=_timestamp_ns)
        else:
            previous.pop("tokensUpdatedAt")
        return stored, current, False

    attempts = set(
        stored.get(
            "tokenAttempts",
            [key for key in previous.get("coverageScope", []) if key.startswith("worker-attempt:")],
        )
    )
    if not legacy or not attempts or not attempts.issubset(receipts):
        return stored, current, False

    # Reconstruct just the saved workers. A smaller attempt can share the
    # parent's timestamp even though it contributed nothing to the count.
    workers: dict[str, list[dict[str, Any]]] = {}
    for key in sorted(attempts):
        thread, reading = receipts[key]
        workers.setdefault(thread, []).append(reading)
    subtotal = {**_empty_token_usage(), "threadCount": len(workers)}
    observed = []
    for readings in workers.values():
        # The old collector compared microseconds and kept the first
        # sorted attempt on ties. It never borrowed another attempt's writes.
        best = max(readings, key=lambda row: (*_token_quality(row), _timestamp(row["observedAt"])))
        _add_token_usage(subtotal, best)
        observed.append(_timestamp(best["observedAt"]))
    # The old collector stored its latest contributing time at microsecond
    # precision. Keep the saved event if either the totals or the time differ.
    if subtotal == roles["workers"] and _timestamp_ns(max(observed).isoformat()) == _timestamp_ns(
        previous["tokensUpdatedAt"]
    ):
        previous = previous.copy()
        previous.pop("tokensUpdatedAt")
        stored = {**stored, "usage": previous}
    return stored, current, False


def collect_scan_usage(
    connection: sqlite3.Connection,
    scan: sqlite3.Row,
    *,
    thread_id: str | None = None,
    validation_thread_id: str | None = None,
    completed_at: str | None = None,
    completed_turn_id: str | None = None,
    receipts_by_attempt: dict[str, tuple[str, dict[str, Any]]] | None = None,
    replaced_rollouts: dict[str, str] | None = None,
    parent_threads: set[str] | None = None,
    rollout_events: RolloutEvents | None = None,
) -> dict[str, Any]:
    """Count attributable session receipts during the scan window and report missing coverage.

    The optional thread and completion arguments identify the finishing turn when
    the scan record alone is insufficient. Return an unavailable usage record when
    the window, Codex state, or relevant threads cannot be established.
    """

    owners, workers = _scan_threads(connection, scan)
    parents = _thread_ids(thread_id, *owners)
    roots = _thread_ids(*parents, *workers)
    parent_ids = set(parents)
    if validation_thread_id:
        roots.append(validation_thread_id)
        parent_ids.add(validation_thread_id)
    if parent_threads is not None:
        parent_threads.update(f"thread:{key}" for key in parent_ids)
    warnings: set[str] = set()
    worker_directories = _scan_worker_directories(connection, scan, warnings)
    started_at = _timestamp(scan["started_at"])
    observed_at = datetime.now(timezone.utc)
    stopped_at = _timestamp(completed_at or scan["completed_at"]) or observed_at
    if started_at is None:
        return _unavailable_usage("scan_window_unavailable")

    receipts, missing_receipts, receipt_scope = _worker_usage_receipts(
        scan, started_at, stopped_at, warnings, receipts_by_attempt
    )
    state_database = _codex_state_database()
    sessions: list[RolloutSession] = []
    missing_thread_ids: set[str] = set()
    if state_database is None:
        if not receipts:
            return _unavailable_usage("codex_state_unavailable", warnings=warnings)
        warnings.add("codex_state_unavailable")
        missing_thread_ids.update(roots)
    else:
        try:
            sessions, missing_thread_ids = _discover_rollout_sessions(
                state_database,
                roots,
                warnings,
                worker_directories=worker_directories,
                scan_directory=Path(scan["scan_dir"]) if worker_directories else None,
                started_at=started_at,
                completed_at=stopped_at,
            )
        except (OSError, sqlite3.Error, ValueError):
            if not receipts:
                return _unavailable_usage("codex_state_unavailable", warnings=warnings)
            warnings.add("codex_state_unavailable")
            missing_thread_ids.update(roots)

    if not sessions and not receipts:
        return _unavailable_usage("scan_thread_unavailable", warnings=warnings)

    rate_limits: dict[str, dict[str, Any]] = {}
    rollout_times: dict[str, datetime] = {}
    accepted_thread_ids: set[str] = set()
    measured_threads: dict[str, dict[str, int]] = {}
    complete_native_thread_ids: set[str] = set()
    excluded_thread_ids: set[str] = set()
    for session in sessions:
        if session.parent_thread_id in excluded_thread_ids:
            excluded_thread_ids.add(session.thread_id)
            continue
        if (
            session.parent_thread_id is not None
            and session.parent_thread_id not in accepted_thread_ids
        ):
            missing_thread_ids.add(session.thread_id)
            warnings.add("thread_lineage_incomplete")
            continue
        try:
            usage = _read_rollout_usage(
                session,
                started_at=started_at,
                completed_at=stopped_at,
                completed_turn_id=completed_turn_id if session.thread_id == thread_id else None,
                resume_owner=(
                    scan["mode"] == "standard"
                    and "recipe_json" in scan.keys()
                    and scan["recipe_json"] is not None
                    and session.thread_id == scan["continuation_thread_id"]
                ),
                is_scan_owner=(
                    scan["mode"] == "deep"
                    and session.thread_id == scan["deep_scan_owner_thread_id"]
                ),
            )
        except (OSError, UnicodeError, ValueError):
            missing_thread_ids.add(session.thread_id)
            warnings.add("rollout_unavailable")
            continue
        if "thread_outside_scan_window" in usage.warnings:
            excluded_thread_ids.add(session.thread_id)
            continue
        warnings.update(usage.warnings)
        if "thread_identity_mismatch" in usage.warnings or (
            "thread_ownership_unavailable" in usage.warnings
        ):
            missing_thread_ids.add(session.thread_id)
            continue
        accepted_thread_ids.add(session.thread_id)
        for key, snapshot in usage.rate_limits.items():
            if key not in rate_limits or snapshot["observedAt"] > rate_limits[key]["observedAt"]:
                rate_limits[key] = snapshot
        if usage.warnings & {"token_usage_unavailable", "token_breakdown_unavailable"}:
            missing_thread_ids.add(session.thread_id)
            continue
        measured_threads[session.thread_id] = usage.tokens
        if not usage.warnings:
            complete_native_thread_ids.add(session.thread_id)
        if usage.tokens_updated_at is not None:
            rollout_times[session.thread_id] = usage.tokens_updated_at

    runtime_receipts_used = False
    for receipt_thread_id, candidates in receipts.items():
        native = measured_threads.get(receipt_thread_id)
        if native is not None:
            # If the rollout wins a tie, an older receipt for that same
            # breakdown can still supply writes that the rollout omitted.
            candidates = [
                row
                for row in candidates
                if _token_quality(row) > _token_quality(native)
                or _breakdown(row) == _breakdown(native)
            ]
            if not candidates:
                continue
        best, _, _ = _best_usage(candidates, [], [])
        observed = _timestamp(best["observedAt"])
        extends_native = native is None or best["totalTokens"] > native["totalTokens"]
        if native is None or _prefer_usage(best, native):
            measured_threads[receipt_thread_id] = best
            accepted_thread_ids.add(receipt_thread_id)
            runtime_receipts_used = True
            if native is not None and _token_quality(best) > _token_quality(native):
                # A complete receipt replaces a partial rollout even if the
                # counts match. A partial write supplement keeps the event.
                replaced_at = rollout_times.pop(receipt_thread_id, None)
                if replaced_at is not None and replaced_rollouts is not None:
                    replaced_rollouts[f"thread:{receipt_thread_id}"] = replaced_at.isoformat()
            if extends_native:
                complete_native_thread_ids.discard(receipt_thread_id)
                # Numeric SDK subtotals cannot establish that descendants and
                # compaction requests are present when their rollouts are absent.
                missing_thread_ids.add(receipt_thread_id)
                warnings.add("worker_rollout_usage_incomplete")
            # An SDK receipt can extend the collection window. Its observation
            # time is not a rollout event, even when it reports all writes.
            # Otherwise one worker can hide a correction from another on retry.
            if observed is not None:
                stopped_at = max(stopped_at, observed)
    unresolved_receipts = missing_receipts - complete_native_thread_ids
    if unresolved_receipts:
        missing_thread_ids.update(unresolved_receipts)
        warnings.add("worker_usage_unavailable")
    if not accepted_thread_ids:
        return _unavailable_usage("scan_thread_unavailable", warnings=warnings)
    if not measured_threads:
        reason = (
            "token_breakdown_unavailable"
            if "token_breakdown_unavailable" in warnings
            else "token_usage_unavailable"
        )
        return _unavailable_usage(reason, warnings=warnings, rate_limits=rate_limits)

    by_role = {role: {**_empty_token_usage(), "threadCount": 0} for role in ("parent", "workers")}
    for measured_id, tokens in measured_threads.items():
        role = by_role["parent" if measured_id in parent_ids else "workers"]
        _add_token_usage(role, tokens)
        role["threadCount"] += 1
    if any(
        _uncached_input(usage) < 0
        or usage["totalTokens"] != usage["inputTokens"] + usage["outputTokens"]
        for usage in by_role.values()
    ):
        return _unavailable_usage(
            "token_breakdown_unavailable", warnings=warnings, rate_limits=rate_limits
        )

    # A retry can lose an empty parent and still need the surviving
    # worker's event to distinguish a correction from a replay.
    if rollout_events is not None:
        for identity, reading in measured_threads.items():
            at = rollout_times.get(identity)
            counts = {key: reading[key] for key in TOKEN_FIELDS.values()}
            if reading.get("cacheWriteInputTokensReported") is False:
                counts["cacheWriteInputTokensReported"] = False
            rollout_events[f"thread:{identity}"] = (at.isoformat() if at else None, counts)
    tokens_updated_at = max(rollout_times.values(), default=None)
    if (completed_turn_id is not None or runtime_receipts_used) and tokens_updated_at is not None:
        stopped_at = max(stopped_at, tokens_updated_at)
    result: dict[str, Any] = {
        "coverage": "partial" if missing_thread_ids or warnings else "complete",
        "source": "codex_runtime" if runtime_receipts_used else "codex_rollout",
        **_empty_token_usage(),
        "threadCount": len(measured_threads),
        "coverageScope": sorted(
            receipt_scope
            | {f"thread:{identity}" for identity in measured_threads}
            | {
                identity if identity.startswith("worker-attempt:") else f"thread:{identity}"
                for identity in missing_thread_ids
            }
        ),
        "byRole": by_role,
        "window": {"startedAt": started_at.isoformat(), "endedAt": stopped_at.isoformat()},
        "observedAt": observed_at.isoformat(),
        "accountRateLimits": [rate_limits[key] for key in sorted(rate_limits)],
    }
    for role in by_role.values():
        _add_token_usage(result, role)
    if tokens_updated_at is not None:
        result["tokensUpdatedAt"] = tokens_updated_at.isoformat()
    if missing_thread_ids:
        result["missingThreadCount"] = len(missing_thread_ids)
    if warnings:
        result["warnings"] = sorted(warnings)
    return result


def _worker_usage_receipts(
    scan: Mapping[str, Any],
    started_at: datetime,
    completed_at: datetime,
    warnings: set[str],
    receipts_by_attempt: dict[str, tuple[str, dict[str, Any]]] | None,
) -> tuple[dict[str, list[dict[str, Any]]], set[str], set[str]]:
    if scan["mode"] != "deep":
        return {}, set(), set()
    directory = worker_usage_directory(scan["id"])
    try:
        if directory.resolve(strict=True) != directory:
            raise ValueError("Worker usage directory is not a canonical protected directory.")
    except FileNotFoundError:
        return {}, set(), set()
    except (OSError, RuntimeError, ValueError):
        warnings.add("worker_usage_receipt_unavailable")
        return {}, {"worker-receipts"}, {"worker-receipts"}
    readings: dict[str, list[dict[str, Any]]] = {}
    missing: set[str] = set()
    attempts: set[str] = set()
    scope: set[str] = set()
    for path in sorted(directory.glob("*.json")):
        try:
            if _rollout_path(str(path)) is None:
                raise ValueError("Worker usage receipt path is unavailable.")
            receipt = json.loads(path.read_text(encoding="utf-8"))
            if (
                not isinstance(receipt, dict)
                or receipt.get("schemaVersion") != 1
                or receipt.get("source") != "codex_sdk"
                or receipt.get("usageScope") != "thread_cumulative"
                or receipt.get("scanId") != scan["id"]
                or receipt.get("kind") not in ("discovery", "dedup", "compare")
                or receipt.get("attemptId") != path.stem
            ):
                raise ValueError("Worker usage receipt identity is invalid.")
            attempt_id = receipt["attemptId"]
            begin = _timestamp(receipt.get("startedAt"))
            observed = _timestamp(receipt.get("observedAt"))
            if begin is None or observed is None:
                raise ValueError("Worker usage receipt timestamps are invalid.")
            if begin < started_at or begin > completed_at or attempt_id in attempts:
                continue
            attempts.add(attempt_id)
            scope.add(f"worker-attempt:{attempt_id}")
            thread_id = receipt.get("threadId")
            if not isinstance(thread_id, str) or not thread_id:
                missing.add(f"worker-attempt:{attempt_id}")
                continue
            scope.add(f"thread:{thread_id}")
            tokens = _usage_counts(receipt.get("usage"))
            if tokens is None:
                missing.add(thread_id)
                continue
            reading = {**tokens, "observedAt": receipt["observedAt"]}
            if receipts_by_attempt is not None:
                receipts_by_attempt[f"worker-attempt:{attempt_id}"] = thread_id, reading
            readings.setdefault(thread_id, []).append(reading)
        except (OSError, UnicodeError, ValueError) as exc:
            warnings.add("worker_usage_receipt_unavailable")
            missing.add(f"worker-attempt:{path.stem}")
            scope.add(f"worker-attempt:{path.stem}")
            try:
                print(f"Could not read worker token usage: {exc}", file=sys.stderr)
            except OSError:
                # The receipt warning and missing-attempt scope are already retained.
                pass
    return readings, missing, scope


def _thread_ids(*ids: str | None) -> list[str]:
    return list(dict.fromkeys(value for value in ids if isinstance(value, str) and value.strip()))


def _scan_threads(
    connection: sqlite3.Connection, scan: sqlite3.Row
) -> tuple[list[str | None], list[str | None]]:
    owner_fields = ("continuation_thread_id", "deep_scan_owner_thread_id")
    owners = [scan[key] for key in owner_fields if key in scan.keys()]
    workspace = connection.execute(
        "SELECT thread_id FROM workspaces WHERE id = ?", (scan["workspace_id"],)
    ).fetchone()
    if workspace is not None:
        owners.append(workspace["thread_id"])
    workers = []
    if scan["mode"] == "deep":
        workers = [
            row["sdk_thread_id"]
            for row in connection.execute(
                """
                SELECT DISTINCT sdk_thread_id
                FROM deep_scan_worker_threads
                WHERE scan_id = ?
                ORDER BY sdk_thread_id
                """,
                (scan["id"],),
            )
        ]
    return owners, workers


def scan_thread_fields(connection: sqlite3.Connection, scan: sqlite3.Row) -> dict[str, list[str]]:
    owners, workers = _scan_threads(connection, scan)
    # CLI recipes identify dedicated executions; Desktop continuations can be shared.
    execution = scan["continuation_thread_id"] if scan["recipe_json"] is not None else None
    return {
        "threadIds": _thread_ids(*owners, *workers),
        "executionThreadIds": _thread_ids(execution, *workers),
    }


def _scan_worker_directories(
    connection: sqlite3.Connection, scan: sqlite3.Row, warnings: set[str]
) -> dict[str, bool]:
    if scan["mode"] != "deep":
        return {}
    if connection.execute(
        "SELECT 1 FROM deep_scan_runs WHERE scan_id = ? AND worker_usage_gap = 1", (scan["id"],)
    ).fetchone():
        warnings.add("worker_thread_unavailable")
    artifacts = Path(scan["scan_dir"]) / "artifacts"
    # Comparison turns run in this directory without a discovery worker row.
    directories = {str(artifacts / "deep_discovery"): False}
    for row in connection.execute(
        "SELECT kind, artifact_dir, started_at, sdk_thread_id, attempt FROM deep_scan_workers "
        "WHERE scan_id = ? AND kind IN ('discovery', 'dedup')",
        (scan["id"],),
    ):
        if row["kind"] == "discovery":
            if row["sdk_thread_id"] and row["attempt"] == 1:
                continue  # The first attempt already has an exact thread identity.
            # An attempt that started without a saved ID must be found by its assigned cwd.
            missing_thread = bool(row["started_at"] and not row["sdk_thread_id"])
            directories[row["artifact_dir"]] = missing_thread
        else:
            directories[str(artifacts)] = False
        if row["attempt"] > 1 and row["started_at"] and not row["sdk_thread_id"]:
            # Retries share a cwd. A rollout from an older attempt cannot prove the new one.
            warnings.add("worker_thread_unavailable")
    return directories


def _codex_state_database() -> Path | None:
    configured_database = os.environ.get("CODEX_STATE_DB", "")
    if configured_database.strip():
        path = Path(os.path.expanduser(configured_database))
        return path.resolve() if path.is_file() and os.access(path, os.R_OK) else None

    configured_home = os.environ.get("CODEX_HOME", "")
    codex_home = Path(configured_home) if configured_home.strip() else Path.home() / ".codex"
    configured_sqlite_home = os.environ.get("CODEX_SQLITE_HOME", "")
    search_roots = [
        *([Path(configured_sqlite_home)] if configured_sqlite_home.strip() else []),
        codex_home,
        codex_home / "sqlite",
    ]
    seen: set[Path] = set()
    for search_root in search_roots:
        try:
            if search_root.parts[:1] == ("~",):
                search_root = search_root.expanduser()
            resolved_root = search_root.resolve()
            if resolved_root in seen:
                continue
            seen.add(resolved_root)
            candidates = [
                (int(match.group(1)), path)
                for path in resolved_root.glob("state_*.sqlite")
                if (match := STATE_DATABASE_NAME.fullmatch(path.name)) is not None
                and path.is_file()
                and os.access(path, os.R_OK)
            ]
        except (OSError, RuntimeError, ValueError):
            continue
        if candidates:
            return max(candidates, key=lambda item: item[0])[1].resolve()
    return None


def _discover_rollout_sessions(
    state_database: Path,
    roots: list[str],
    warnings: set[str],
    *,
    worker_directories: dict[str, bool],
    scan_directory: Path | None = None,
    started_at: datetime,
    completed_at: datetime | None,
) -> tuple[list[RolloutSession], set[str]]:
    database = sqlite3.connect(
        readonly_sqlite_uri(state_database),
        uri=True,
        timeout=STATE_DATABASE_TIMEOUT_SECONDS,
    )
    try:
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA query_only = ON")
        for table, required in (
            ("threads", {"id", "rollout_path"}),
            ("thread_spawn_edges", {"parent_thread_id", "child_thread_id"}),
        ):
            columns = {str(row["name"]) for row in database.execute(f"PRAGMA table_info({table})")}
            if not required.issubset(columns):
                raise ValueError("Codex state graph does not expose the required thread columns.")
            if table == "threads" and worker_directories and not {"cwd", "created_at"} <= columns:
                worker_directories = {}
                warnings.add("worker_directories_unavailable")
        sessions: dict[str, RolloutSession] = {}
        missing_thread_ids: set[str] = set()
        root_ids: dict[str, str | None] = dict.fromkeys(roots)
        started_millisecond = started_at.replace(microsecond=started_at.microsecond // 1000 * 1000)
        completed_timestamp = int(completed_at.timestamp()) if completed_at is not None else None
        directory_expression = "cwd"
        if worker_directories and os.name == "nt":
            from windows_scan_local_files import _normalized_windows_path

            database.create_function(
                "codex_security_path_key", 1, _normalized_windows_path, deterministic=True
            )
            directory_expression = "codex_security_path_key(cwd)"
            worker_directories = {
                _normalized_windows_path(path): required
                for path, required in worker_directories.items()
            }
            if scan_directory is not None:
                scan_directory = Path(_normalized_windows_path(scan_directory))
        unmatched = {path for path, required in worker_directories.items() if required}
        directory_sources = {path: {path} for path in worker_directories}
        if worker_directories and scan_directory and ".previous-" in scan_directory.name:
            # Archived files move, but session working directories describe where execution ran.
            # Confirm the original output with an already-bound session before including peers.
            bound_directories = {
                Path(row[0])
                for row in database.execute(
                    f"SELECT DISTINCT {directory_expression} FROM threads WHERE cwd IS NOT NULL "
                    "AND id IN (SELECT value FROM json_each(?))",
                    (json.dumps(roots),),
                )
            }
            relatives = {
                Path(path).relative_to(scan_directory): path
                for path in worker_directories
                if Path(path).is_relative_to(scan_directory)
            }
            originals = {
                original
                for path in bound_directories | {Path(path) for path in worker_directories}
                if (original := archive_source_directory(scan_directory, path)) is not None
            }
            for original in originals:
                candidates = {original / relative: path for relative, path in relatives.items()}
                # Older archives kept absolute discovery paths in their original directory.
                if (
                    original in bound_directories
                    or candidates.keys() & bound_directories
                    or any(Path(path).is_relative_to(original) for path in worker_directories)
                ):
                    for candidate, path in candidates.items():
                        directory_sources.setdefault(str(candidate), set()).add(path)
        for directory in sorted(directory_sources):
            for row in database.execute(
                "SELECT id FROM threads WHERE cwd IS NOT NULL "
                f"AND {directory_expression} = ? AND created_at >= ? "
                "AND (? IS NULL OR created_at <= ?) ORDER BY id",
                (directory, int(started_at.timestamp()), completed_timestamp, completed_timestamp),
            ):
                root_ids[row["id"]] = directory
        for root, directory in root_ids.items():
            row = database.execute(
                "SELECT id, rollout_path FROM threads WHERE id = ?",
                (root,),
            ).fetchone()
            if row is None:
                missing_thread_ids.add(root)
                warnings.add("scan_root_unavailable")
                continue
            path = _rollout_path(row["rollout_path"])
            if path is None:
                missing_thread_ids.add(root)
                warnings.add("rollout_unavailable")
                continue
            if root not in roots:
                try:
                    with _rollout_lines(path) as source:
                        metadata = json.loads(next(source, b""))
                except (OSError, ValueError):
                    missing_thread_ids.add(root)
                    warnings.add("rollout_unavailable")
                    continue
                if (
                    isinstance(metadata, dict)
                    and metadata.get("type") == "session_meta"
                    and isinstance(payload := metadata.get("payload"), dict)
                    and (payload.get("id") or payload.get("session_id")) == root
                    and (created_at := _timestamp(payload.get("timestamp"))) is not None
                    and (
                        created_at < started_millisecond
                        or completed_at is not None
                        and created_at > completed_at
                    )
                ):
                    continue
            if directory is not None:
                unmatched.difference_update(directory_sources[directory])
            sessions[root] = RolloutSession(root, None, path)
            descendants = database.execute(
                """
                WITH RECURSIVE descendants(
                    depth, parent_thread_id, child_thread_id, ancestry, cycle
                ) AS (
                    SELECT
                        1,
                        edges.parent_thread_id,
                        edges.child_thread_id,
                        '|' || edges.parent_thread_id || '|' || edges.child_thread_id || '|',
                        edges.parent_thread_id = edges.child_thread_id
                    FROM thread_spawn_edges AS edges
                    WHERE edges.parent_thread_id = ?

                    UNION ALL

                    SELECT
                        descendants.depth + 1,
                        edges.parent_thread_id,
                        edges.child_thread_id,
                        descendants.ancestry || edges.child_thread_id || '|',
                        instr(descendants.ancestry, '|' || edges.child_thread_id || '|') > 0
                    FROM thread_spawn_edges AS edges
                    JOIN descendants ON edges.parent_thread_id = descendants.child_thread_id
                    WHERE descendants.cycle = 0
                )
                SELECT
                    descendants.depth,
                    descendants.parent_thread_id,
                    descendants.child_thread_id,
                    descendants.cycle,
                    threads.rollout_path
                FROM descendants
                LEFT JOIN threads ON threads.id = descendants.child_thread_id
                ORDER BY descendants.depth, descendants.child_thread_id
                """,
                (root,),
            )
            for descendant in descendants:
                child_id = descendant["child_thread_id"]
                parent_id = descendant["parent_thread_id"]
                if not isinstance(child_id, str) or not isinstance(parent_id, str):
                    warnings.add("thread_lineage_incomplete")
                    continue
                if descendant["cycle"]:
                    missing_thread_ids.add(child_id)
                    warnings.add("thread_lineage_cycle")
                    continue
                if child_id in sessions:
                    continue
                path = _rollout_path(descendant["rollout_path"])
                if path is None:
                    missing_thread_ids.add(child_id)
                    warnings.add("rollout_unavailable")
                    continue
                sessions[child_id] = RolloutSession(child_id, parent_id, path)
        if unmatched:
            warnings.add("worker_thread_unavailable")
        return list(sessions.values()), missing_thread_ids
    finally:
        database.close()


def _rollout_path(value: object) -> Path | None:
    if not isinstance(value, str) or not value:
        return None
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        return None
    try:
        try:
            candidate.lstat()
        except FileNotFoundError:
            # Native cold storage may compress an indexed JSONL file in place.
            if candidate.suffix != ".jsonl":
                return None
            candidate = candidate.with_suffix(".jsonl.zst")
        resolved = candidate.resolve(strict=True)
        if not resolved.is_file():
            return None

        if resolved == candidate:
            return resolved

        if sys.platform == "darwin" and candidate.parts[1] in {"var", "tmp"}:
            expected = Path("/private", *candidate.parts[1:])
            if resolved == expected:
                return resolved
    except (OSError, RuntimeError):
        return None
    return None


@contextmanager
def _rollout_lines(path: Path, *, verify_end: bool = False):
    if path.suffix != ".zst":
        with path.open("rb") as source:
            yield source
        return
    try:
        from compression import zstd  # Python 3.14+
    except ImportError:
        try:
            from backports import zstd
        except ImportError:
            zstd = None
    if zstd is not None:
        try:
            with zstd.open(path, "rb") as source:
                yield source
                # A requested completion turn may stop parsing before the frame checksum.
                if verify_end:
                    while source.read(64 * 1024):
                        pass
        except (zstd.ZstdError, EOFError) as error:
            raise ValueError("Invalid compressed Codex rollout.") from error
        return
    with tempfile.TemporaryFile() as errors:
        with subprocess.Popen(
            [
                os.environ.get("CODEX_MCP_NODE_PATH") or "node",
                str(Path(__file__).with_name("read_codex_session.mjs")),
                str(path),
            ],
            stdout=subprocess.PIPE,
            stderr=errors,
        ) as child:
            exhausted = False

            def lines():
                nonlocal exhausted
                yield from child.stdout
                exhausted = True

            try:
                iterator = lines()
                yield iterator
                if verify_end:
                    for _ in iterator:
                        pass
            finally:
                if not exhausted and child.poll() is None:
                    child.terminate()
                child.stdout.close()
                status = child.wait()
                if exhausted and status != 0:
                    errors.seek(0)
                    raise OSError(errors.read().decode("utf-8", errors="replace"))


def _read_rollout_usage(
    session: RolloutSession,
    *,
    started_at: datetime,
    completed_at: datetime | None,
    completed_turn_id: str | None = None,
    is_scan_owner: bool = False,
    resume_owner: bool = False,
) -> RolloutUsage:
    result = RolloutUsage(_empty_token_usage(), set(), None, {})
    total = result.tokens
    warnings = result.warnings
    previous = _empty_token_usage()
    previous_cache_writes_reported = True
    prefix_unclassified = 0
    prefix_missing_cache: set[str] = set()
    ambiguous_legacy_cache = False
    boundary_reached = False
    first_replay_counter = True
    legacy_usage = _empty_token_usage()
    completed_legacy_usage = _empty_token_usage()
    response_usage: dict[str, int] | None = None
    observed_response_usage = _empty_token_usage()
    response_ids: set[str] = set()
    current_turn_id: str | None = None
    completed_turn_measured = False
    direct_control_session = False
    started_turns: set[str] = set()
    open_turns: set[str] = set()
    closed_turns: set[str] = set()
    failed_turns: set[str] = set()
    measured_turns: set[str] = set()

    def past_scan_end(timestamp: datetime, turn_id: object) -> bool:
        # The requested completion turn may finish after the scan was marked complete.
        return (
            completed_at is not None
            and timestamp > completed_at
            and (completed_turn_id is None or turn_id != completed_turn_id)
        )

    with _rollout_lines(session.path, verify_end=True) as source:
        for line_number, raw_line in enumerate(source, start=1):
            if not raw_line.endswith(b"\n"):
                warnings.add("rollout_record_incomplete")
                continue
            try:
                event = json.loads(raw_line)
            except (UnicodeError, ValueError):
                if line_number == 1:
                    raise ValueError("The rollout session metadata is unreadable.") from None
                if boundary_reached:
                    warnings.add("rollout_record_invalid")
                continue
            if not isinstance(event, dict):
                if boundary_reached:
                    warnings.add("rollout_record_invalid")
                continue
            payload = event.get("payload")
            if line_number == 1:
                if event.get("type") != "session_meta" or not isinstance(payload, dict):
                    warnings.add("thread_identity_mismatch")
                    return result
                recorded_id = payload.get("id") or payload.get("session_id")
                if recorded_id != session.thread_id:
                    warnings.add("thread_identity_mismatch")
                    return result
                recorded_parent = _session_parent_thread_id(payload)
                if session.parent_thread_id is not None:
                    if recorded_parent != session.parent_thread_id:
                        warnings.add("thread_identity_mismatch")
                        return result
                boundary_reached = (
                    session.parent_thread_id is None
                    and not recorded_parent
                    and not payload.get("forked_from_id")
                )
                # prepareCliDeepScanSession creates this owner through app-server
                # without a model turn, so its initial token usage is known zero.
                direct_control_session = (
                    boundary_reached
                    and is_scan_owner
                    and payload.get("originator") == "codex_security_deep_scan"
                )
                continue

            if not isinstance(payload, dict):
                continue
            if not boundary_reached:
                if _is_owned_task_start(session.thread_id, event, payload):
                    task_started_at = _timestamp(event.get("timestamp"))
                    if task_started_at is None:
                        warnings.add("thread_ownership_unavailable")
                        return result
                    if task_started_at < started_at or past_scan_end(
                        task_started_at, payload.get("turn_id")
                    ):
                        warnings.add("thread_outside_scan_window")
                        return result
                    boundary_reached = True
                elif event.get("type") == "session_meta":
                    first_replay_counter = True
                elif event.get("type") == "event_msg" and payload.get("type") == "token_count":
                    inherited_usage = _token_snapshot(payload)
                    if inherited_usage is not None:
                        # Copied snapshots may arrive out of order. A different
                        # replay can start from a smaller parent total.
                        if first_replay_counter:
                            previous = _empty_token_usage()
                            first_replay_counter = False
                        elif inherited_usage["totalTokens"] < previous["totalTokens"]:
                            continue
                        missing_cache = _missing_cache_fields(payload)
                        baseline = _retain_cache_baseline(previous, inherited_usage, missing_cache)
                        if baseline is None:
                            warnings.add("token_breakdown_unavailable")
                        else:
                            previous = baseline
                            prefix_unclassified = _uncached_input(baseline)
                            prefix_missing_cache = missing_cache
                if not boundary_reached:
                    continue
            if event.get("type") == "event_msg" and payload.get("type") == "task_started":
                # The same owner can resume as a model-backed coordinator. Only
                # a provably post-scan turn leaves the original control zero intact.
                timestamp = _timestamp(event.get("timestamp"))
                if timestamp is None or not past_scan_end(timestamp, payload.get("turn_id")):
                    direct_control_session = False
                if (
                    completed_turn_id is not None
                    and current_turn_id == completed_turn_id
                    and payload.get("turn_id") != completed_turn_id
                ):
                    break
                _add_token_usage(
                    total, response_usage if response_usage is not None else legacy_usage
                )
                if response_usage is None:
                    _add_token_usage(completed_legacy_usage, legacy_usage)
                    if ambiguous_legacy_cache:
                        warnings.add("token_breakdown_unavailable")
                ambiguous_legacy_cache = False
                legacy_usage = _empty_token_usage()
                response_usage = None
                if payload.get("turn_id") != current_turn_id:
                    observed_response_usage = _empty_token_usage()
                current_turn_id = payload.get("turn_id")
                if not isinstance(current_turn_id, str) or not current_turn_id or timestamp is None:
                    warnings.add("turn_record_invalid")
                elif not past_scan_end(timestamp, current_turn_id):
                    started_turns.add(current_turn_id)
                    open_turns.add(current_turn_id)
                continue
            if event.get("type") == "event_msg" and payload.get("type") in {
                "task_complete",
                "turn_aborted",
            }:
                timestamp = _timestamp(event.get("timestamp"))
                terminal_turn_id = payload.get("turn_id") or current_turn_id
                if (
                    not isinstance(terminal_turn_id, str)
                    or not terminal_turn_id
                    or timestamp is None
                ):
                    warnings.add("turn_record_invalid")
                elif not past_scan_end(timestamp, terminal_turn_id):
                    open_turns.discard(terminal_turn_id)
                    if timestamp >= started_at:
                        if terminal_turn_id in started_turns:
                            closed_turns.add(terminal_turn_id)
                            if payload.get("type") == "task_complete" and payload.get("error"):
                                failed_turns.add(terminal_turn_id)
                        if payload.get("type") == "turn_aborted":
                            # Later successful work does not recover interrupted request usage.
                            warnings.add("turn_interrupted")
            if (
                completed_turn_id is not None
                and event.get("type") == "event_msg"
                and payload.get("type") == "task_complete"
                and payload.get("turn_id") == completed_turn_id
            ):
                break
            if event.get("type") == "compacted":
                timestamp = _timestamp(event.get("timestamp"))
                if (
                    timestamp is not None
                    and timestamp >= started_at
                    and not past_scan_end(timestamp, current_turn_id)
                    and "compaction_response_id" not in payload
                    and response_usage is None
                ):
                    warnings.add("compaction_usage_unavailable")
                continue
            if event.get("type") == "token_usage_record":
                if not isinstance(payload.get("thread_id"), str):
                    warnings.add("token_record_invalid")
                    continue
                if payload.get("thread_id") != session.thread_id:
                    continue
                timestamp = _timestamp(event.get("timestamp"))
                usage = _usage_counts(payload.get("usage"))
                response_id = payload.get("response_id")
                if (
                    timestamp is None
                    or usage is None
                    or not isinstance(response_id, str)
                    or not response_id
                ):
                    warnings.add("token_record_invalid")
                    continue
                receipt_turn_id = payload.get("turn_id")
                if past_scan_end(timestamp, receipt_turn_id):
                    continue
                if response_usage is None:
                    response_usage = _empty_token_usage()
                if current_turn_id is None:
                    current_turn_id = receipt_turn_id
                    if isinstance(current_turn_id, str):
                        open_turns.add(current_turn_id)
                if response_id in response_ids:
                    continue
                response_ids.add(response_id)
                _add_token_usage(observed_response_usage, usage)
                turn_usage = _usage_counts(payload.get("turn_token_usage"))
                if isinstance(receipt_turn_id, str):
                    measured_turns.add(receipt_turn_id)
                if timestamp < started_at:
                    if turn_usage is not None:
                        observed_response_usage = turn_usage
                    continue
                if completed_turn_id is not None and receipt_turn_id == completed_turn_id:
                    completed_turn_measured = True
                if turn_usage is not None and any(
                    turn_usage[key] > observed_response_usage[key] for key in TOKEN_FIELDS.values()
                ):
                    warnings.add("token_record_incomplete")
                result.tokens_updated_at = max(result.tokens_updated_at or timestamp, timestamp)
                _add_token_usage(response_usage, usage)
                if (
                    resume_owner
                    and receipt_turn_id == current_turn_id
                    and current_turn_id in started_turns
                    and (open_turns - {current_turn_id} or failed_turns)
                ):
                    # Matching thread totals account for turns left open or failed before resume.
                    cumulative = _usage_counts(payload.get("thread_token_usage"))
                    if cumulative is not None and all(
                        cumulative[key] == total[key] + response_usage[key]
                        for key in TOKEN_FIELDS.values()
                    ):
                        open_turns.intersection_update({current_turn_id})
                        closed_turns.difference_update(failed_turns - {current_turn_id})
                continue
            if event.get("type") != "event_msg" or payload.get("type") != "token_count":
                continue
            timestamp = _timestamp(event.get("timestamp"))
            in_window = (
                timestamp is not None
                and timestamp >= started_at
                and not past_scan_end(timestamp, current_turn_id)
            )
            if in_window:
                limit = _rate_limit_snapshot(payload.get("rate_limits"), timestamp)
                _retain_rate_limit(result.rate_limits, limit)
            if "info" in payload and payload["info"] is None:
                continue
            snapshot = _token_snapshot(payload)
            if timestamp is None or snapshot is None:
                warnings.add("token_record_invalid")
                continue
            reset = snapshot["totalTokens"] < previous["totalTokens"]
            if reset:
                prefix_unclassified = 0
            missing_cache = _missing_cache_fields(payload)
            cache_writes_reported = "cacheWriteInputTokens" not in missing_cache
            baseline = _retain_cache_baseline(previous, snapshot, missing_cache)
            if baseline is None:
                if not past_scan_end(timestamp, current_turn_id):
                    warnings.add("token_breakdown_unavailable")
                continue
            if baseline is previous:
                cache_writes_reported = previous_cache_writes_reported and cache_writes_reported
            refines_classification = (
                baseline["inputTokens"] >= previous["inputTokens"]
                and baseline["outputTokens"] >= previous["outputTokens"]
                and baseline["cachedInputTokens"] >= previous["cachedInputTokens"]
                and baseline["cacheWriteInputTokens"] >= previous["cacheWriteInputTokens"]
                and (
                    (not previous_cache_writes_reported and cache_writes_reported)
                    or baseline["cachedInputTokens"] > previous["cachedInputTokens"]
                    or baseline["cacheWriteInputTokens"] > previous["cacheWriteInputTokens"]
                )
            )
            previous_cache_writes_reported = cache_writes_reported
            delta = {
                key: snapshot[key] - previous[key]
                if not reset and snapshot[key] >= previous[key]
                else snapshot[key]
                for key in TOKEN_FIELDS.values()
            }
            if (
                snapshot.get("cacheWriteInputTokensReported") is False
                or previous.get("cacheWriteInputTokensReported") is False
            ):
                delta["cacheWriteInputTokensReported"] = False
            previous = baseline
            if past_scan_end(timestamp, current_turn_id):
                continue
            if isinstance(current_turn_id, str):
                measured_turns.add(current_turn_id)
            if timestamp < started_at:
                prefix_unclassified = _uncached_input(baseline)
                prefix_missing_cache = missing_cache
                continue
            if completed_turn_id is not None and current_turn_id == completed_turn_id:
                completed_turn_measured = True
            result.tokens_updated_at = max(result.tokens_updated_at or timestamp, timestamp)
            delta["totalTokens"] = delta["inputTokens"] + delta["outputTokens"]
            if delta["totalTokens"] <= 0 and not refines_classification:
                continue
            cache_write_capacity = (
                _uncached_input(legacy_usage) + delta["inputTokens"]
                if refines_classification
                else delta["inputTokens"]
            )
            # Late cumulative cache details can classify an earlier legacy turn.
            completed_capacity = (
                _uncached_input(completed_legacy_usage)
                if refines_classification and response_usage is None
                else 0
            )
            if (
                prefix_unclassified > 0
                and refines_classification
                and (
                    any(delta[key] > 0 for key in prefix_missing_cache)
                    # Even explicit counters can revise earlier input when the
                    # newly classified tokens exceed all in-scan capacity.
                    or delta["cachedInputTokens"] + delta["cacheWriteInputTokens"]
                    > cache_write_capacity + completed_capacity
                )
            ):
                # The newly classified tokens could have occurred before this scan.
                ambiguous_legacy_cache = True
            for key in ("cacheWriteInputTokens", "cachedInputTokens"):
                current = min(delta[key], cache_write_capacity)
                completed = min(delta[key] - current, completed_capacity)
                if completed and ambiguous_legacy_cache:
                    warnings.add("token_breakdown_unavailable")
                delta[key] = current
                cache_write_capacity -= current
                completed_capacity -= completed
                completed_legacy_usage[key] += completed
                total[key] += completed
            delta["reasoningOutputTokens"] = min(
                delta["reasoningOutputTokens"], delta["outputTokens"]
            )
            _add_token_usage(legacy_usage, delta)

    _add_token_usage(total, response_usage if response_usage is not None else legacy_usage)
    if response_usage is None and ambiguous_legacy_cache:
        warnings.add("token_breakdown_unavailable")
    if not boundary_reached:
        warnings.add("thread_ownership_unavailable")
    elif result.tokens_updated_at is None and not direct_control_session:
        warnings.add("token_usage_unavailable")
    if completed_turn_id is not None:
        open_turns.discard(completed_turn_id)
    if open_turns:
        warnings.add("turn_in_progress")
    if boundary_reached and result.tokens_updated_at is None and not direct_control_session:
        warnings.add("token_record_missing")
    if closed_turns - measured_turns:
        warnings.add("token_record_missing")
    if completed_turn_id is not None and not completed_turn_measured:
        warnings.add("completion_turn_unavailable")
    return result


def _rate_limit_snapshot(value: object, timestamp: datetime) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    result: dict[str, Any] = {
        "limitId": value.get("limit_id") or "codex",
        "observedAt": timestamp.isoformat(),
    }
    for name in ("primary", "secondary"):
        window = value.get(name)
        if window is None:
            result[name] = None
            continue
        if not isinstance(window, dict):
            return None
        result[name] = {
            "usedPercent": window.get("used_percent"),
            "windowMinutes": window.get("window_minutes"),
            "resetsAt": window.get("resets_at"),
        }
    return result if valid_account_rate_limit(result) else None


def valid_account_rate_limit(value: object) -> bool:
    if not isinstance(value, dict) or set(value) != {
        "limitId",
        "observedAt",
        "primary",
        "secondary",
    }:
        return False
    if not isinstance(value["limitId"], str) or _timestamp(value["observedAt"]) is None:
        return False
    for name in ("primary", "secondary"):
        window = value[name]
        if window is None:
            continue
        if not isinstance(window, dict) or set(window) != {
            "usedPercent",
            "windowMinutes",
            "resetsAt",
        }:
            return False
        percent = window["usedPercent"]
        if type(percent) not in (int, float) or not math.isfinite(percent):
            return False
        if any(
            window[key] is not None and type(window[key]) is not int
            for key in ("windowMinutes", "resetsAt")
        ):
            return False
    return True


def _missing_cache_fields(payload: Mapping[str, Any]) -> set[str]:
    usage = payload["info"]["total_token_usage"]
    missing: set[str] = set()
    if "cached_input_tokens" not in usage:
        missing.add("cachedInputTokens")
    if "cache_write_input_tokens" not in usage and "cache_write_tokens" not in usage:
        missing.add("cacheWriteInputTokens")
    return missing


def _uncached_input(usage: dict[str, int]) -> int:
    return usage["inputTokens"] - usage["cachedInputTokens"] - usage["cacheWriteInputTokens"]


def _retain_cache_baseline(
    previous: dict[str, int], snapshot: dict[str, int], missing: set[str]
) -> dict[str, int] | None:
    baseline = snapshot
    if (
        missing
        and snapshot["inputTokens"] >= previous["inputTokens"]
        and snapshot["outputTokens"] >= previous["outputTokens"]
    ):
        baseline = {**snapshot, **{key: previous[key] for key in missing}}
        if _uncached_input(baseline) < 0:
            return None
    if (
        baseline["inputTokens"] == previous["inputTokens"]
        and baseline["outputTokens"] == previous["outputTokens"]
        and (
            baseline["cachedInputTokens"] < previous["cachedInputTokens"]
            or baseline["cacheWriteInputTokens"] < previous["cacheWriteInputTokens"]
        )
    ):
        return previous
    return baseline


def _session_parent_thread_id(payload: Mapping[str, Any]) -> str | None:
    source = payload.get("source")
    if isinstance(source, dict):
        subagent = source.get("subagent")
        if isinstance(subagent, dict):
            thread_spawn = subagent.get("thread_spawn")
            if isinstance(thread_spawn, dict):
                parent = thread_spawn.get("parent_thread_id")
                if isinstance(parent, str) and parent:
                    return parent
    for key in ("parent_thread_id", "forked_from_id"):
        parent = payload.get(key)
        if isinstance(parent, str) and parent:
            return parent
    return None


def _is_owned_task_start(
    thread_id: str,
    event: Mapping[str, Any],
    payload: Mapping[str, Any],
) -> bool:
    if event.get("type") != "event_msg" or payload.get("type") != "task_started":
        return False
    turn_id = payload.get("turn_id")
    if not isinstance(turn_id, str) or not turn_id:
        return False
    # Fresh Codex worker thread/turn IDs use a same-process monotonic UUIDv7 generator.
    thread_order = _uuid7_order(thread_id)
    turn_order = _uuid7_order(turn_id)
    if thread_order is None:
        return True
    return turn_order is not None and turn_order >= thread_order


def _uuid7_order(value: str) -> int | None:
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return None
    return parsed.int if parsed.version == 7 else None


def _token_snapshot(payload: Mapping[str, Any]) -> dict[str, int] | None:
    info = payload.get("info")
    if not isinstance(info, dict):
        return None
    return _usage_counts(info.get("total_token_usage"))


def _usage_counts(usage: object) -> dict[str, int] | None:
    required = {"input_tokens", "output_tokens", "total_tokens"}
    if not isinstance(usage, dict) or not required <= usage.keys():
        return None
    result = {name: usage.get(key, 0) for key, name in TOKEN_FIELDS.items()}
    legacy_writes = usage.get("cache_write_tokens", 0)
    if "cache_write_input_tokens" not in usage:
        result["cacheWriteInputTokens"] = legacy_writes
    if any(type(value) is not int or value < 0 for value in result.values()):
        return None
    uncached = _uncached_input(result)
    if uncached < 0:
        return None
    # Some receipts put the actual count beside an explicit zero placeholder.
    if (
        result["cacheWriteInputTokens"] == 0
        and type(legacy_writes) is int
        and 0 < legacy_writes <= uncached
    ):
        result["cacheWriteInputTokens"] = legacy_writes
    result["totalTokens"] = result["inputTokens"] + result["outputTokens"]
    if (
        usage.get("cache_write_input_tokens_reported") is False
        or usage.get("cache_write_input_tokens") is None
        and usage.get("cache_write_tokens") is None
    ):
        result["cacheWriteInputTokensReported"] = False
    return result


def _empty_token_usage() -> dict[str, int]:
    return {field: 0 for field in TOKEN_FIELDS.values()}


def _add_token_usage(target: dict[str, int], addition: Mapping[str, int]) -> None:
    for key in TOKEN_FIELDS.values():
        target[key] += addition[key]
    if addition.get("cacheWriteInputTokensReported") is False:
        target["cacheWriteInputTokensReported"] = False


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = (
            datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
            if value.endswith("Z")
            else datetime.fromisoformat(value)
        )
        return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _unavailable_usage(
    reason: str,
    *,
    warnings: set[str] | None = None,
    rate_limits: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "coverage": "unavailable",
        "source": "codex_rollout",
        "threadCount": 0,
        "warnings": sorted({reason, *(warnings or set())}),
    }
    if rate_limits:
        result["accountRateLimits"] = [rate_limits[key] for key in sorted(rate_limits)]
    return result


def _reject_nonstandard_json_number(value: str) -> None:
    raise ValueError(f"invalid JSON number {value}")


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
