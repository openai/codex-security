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
from collections import deque
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))
from snapshot_sqlite import readonly_sqlite_uri
from workbench.receipt_snapshots import (
    _CacheLimits,
    _LateResponses,
    _match_reset_snapshot,
    _match_thread_snapshot,
    _missing_cache_fields,
    _missing_snapshot_fields,
    _missing_thread_fields,
    _record_reset_snapshot,
    _refines_classification,
    _repeat_worker_snapshot,
    _replayed_reset,
    _reported_thread,
    _reset_thread_usage,
    _retain_cache_baseline,
    _same_token_totals,
    _uncached_input,
    _updated_reset,
    _with_receipt_details,
    _worker_receipt,
)
from workbench.storage import archive_source_directory, state_dir, worker_usage_directory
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


@dataclass
class UsageReceipts:
    """Independent SDK sessions are scan roots. Deep workers also identify attempts."""

    by_thread: dict[str, RolloutUsage] = field(default_factory=dict)
    session_ids: set[str] = field(default_factory=set)
    attempts: set[str] = field(default_factory=set)
    missing: set[str] = field(default_factory=set)


def stored_scan_cost_fields(value: str | None, *, for_merge: bool = False) -> dict[str, Any]:
    """Project measured usage without changing the existing legacy cost contract."""

    if value is None:
        return {}
    stored = json.loads(value, parse_constant=_reject_nonstandard_json_number)
    if not isinstance(stored, dict):
        return {}
    if "usage" not in stored:
        return {"cost": stored}
    usage = stored["usage"]
    scope = usage.get("coverageScope") if isinstance(usage, dict) else None
    # Older measurements also reported the receipt directory as a missing thread.
    if isinstance(scope, list) and "worker-receipts" in scope and "thread:worker-receipts" in scope:
        scope.remove("thread:worker-receipts")
    fields = {"usage": usage}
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
    native = collect_scan_usage_safely(
        connection,
        scan,
        thread_id=completion["threadId"] if completion else None,
        completed_turn_id=completion["turnId"] if completion and completion["finalized"] else None,
    )
    fields = merge_scan_usage_fields(stored, stored_scan_cost_fields(cost_json), {"usage": native})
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


def merge_scan_usage_fields(*observations: Mapping[str, Any]) -> dict[str, Any]:
    """Reconcile overlapping measurements without summing the same execution twice."""

    merged: dict[str, Any] = {}
    latest_coverage: dict[str, Any] | None = None
    rate_limits: dict[str, dict[str, Any]] = {}
    estimates = []
    readings = []
    for observation in observations:
        usage = observation.get("usage")
        if isinstance(observation.get("cost"), dict):
            # Only a fresh receipt derives the price time from its own usage.
            observed = usage.get("observedAt") if isinstance(usage, dict) else None
            estimates.append((observation["cost"], observation.get("costObservedAt", observed)))
        if not isinstance(usage, dict):
            continue
        for snapshot in usage.get("accountRateLimits", []):
            _retain_rate_limit(rate_limits, snapshot)
        # Rank the token counts by their own observation time, separately from coverage.
        readings.append(
            {**usage, "observedAt": usage["tokensObservedAt"]}
            if "tokensObservedAt" in usage
            else usage
        )
        if usage.get("coverage") not in ("complete", "partial"):
            continue
        latest_coverage = (
            usage if latest_coverage is None else _merge_usage_coverage(latest_coverage, usage)
        )
    usage = _best_usage(readings) if readings else None
    if usage is not None and latest_coverage is not None and latest_coverage is not usage:
        # A later coverage check can measure fewer tokens.
        token_time = usage.get("observedAt")
        usage = {**usage}
        if token_time is not None and token_time != latest_coverage.get("observedAt"):
            usage["tokensObservedAt"] = token_time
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
        # Counts describe the coverage observation, even when its scope narrows.
        # Its whole role breakdown must still sum to the retained token subtotal.
        if "byRole" in usage and any(
            usage.get(field) != latest_coverage.get(field) for field in TOKEN_FIELDS.values()
        ):
            usage.pop("byRole")
    if usage is not None:
        merged["usage"] = usage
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
    if cost is not None:
        merged["cost"] = cost
        if cost_time is not None:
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
        if not _cost_matches_usage(cost, usage):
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


def _cost_matches_usage(cost: Mapping[str, Any], usage: Mapping[str, Any]) -> bool:
    if usage.get("totalTokens") != cost["inputTokens"] + cost["outputTokens"]:
        return False
    # A late cache breakdown can change the price without adding tokens.
    fields = ["inputTokens", "outputTokens", "cachedInputTokens"]
    if usage.get("cacheWriteInputTokensReported") is not False:
        fields.append("cacheWriteInputTokens")
    elif cost["cacheWriteInputTokens"] < usage["cacheWriteInputTokens"]:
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
    both_scoped = previous_scope is not None and observed_scope is not None
    # Without an index, the workbench can only replay SDK receipts. A replay
    # adds no coverage evidence to a full SDK read of the same session logs.
    if (
        previous["coverage"] == "complete"
        and both_scoped
        and previous_scope == observed_scope
        and observed["totalTokens"] <= previous["totalTokens"]
        and set(observed.get("warnings", ()))
        == {"codex_state_unavailable", "session_rollout_usage_incomplete"}
    ):
        return previous
    scope_gap = set(previous_scope).difference(observed_scope) if both_scoped else set()
    # A discovered worker attempt replaces the gap left by a failed directory listing.
    if "worker-receipts" in scope_gap and any(
        label.startswith("worker-attempt:") for label in observed_scope
    ):
        scope_gap.remove("worker-receipts")
    unresolved_previous = bool(scope_gap) or (not both_scoped and previous["coverage"] == "partial")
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
    if both_scoped:
        merged["coverageScope"] = sorted(scope_gap.union(observed_scope))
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


def _best_usage(readings: list[dict[str, Any]]) -> dict[str, Any]:
    quality = max(map(_token_quality, readings))
    tied = [item for item in reversed(readings) if _token_quality(item) == quality]
    # A fresh read of an old rollout can undo a newer token correction.
    # Eliminate stale events before comparing observation times. Runtime
    # readings without event timestamps still compete by observation time.
    updates = [_timestamp_ns(item.get("tokensUpdatedAt")) for item in tied]
    latest = max((update for update in updates if update is not None), default=None)
    tied = [item for item, update in zip(tied, updates, strict=True) if update in (None, latest)]

    # Persisted receipts can distinguish instants within the same microsecond.
    def observation_order(reading):
        observed = _timestamp_ns(reading.get("observedAt"))
        return observed is not None, observed

    return max(tied, key=observation_order)


def _usage_quality(
    usage: Mapping[str, Any], *, observed_at: datetime | None
) -> tuple[int, bool, datetime]:
    return (*_token_quality(usage), observed_at or datetime.min.replace(tzinfo=timezone.utc))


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


def collect_scan_usage(
    connection: sqlite3.Connection,
    scan: sqlite3.Row,
    *,
    thread_id: str | None = None,
    additional_thread_ids: Sequence[str] = (),
    completed_at: str | None = None,
    completed_turn_id: str | None = None,
) -> dict[str, Any]:
    """Count attributable session receipts during the scan window and report missing coverage.

    The optional thread and completion arguments identify the finishing turn when
    the scan record alone is insufficient. Return an unavailable usage record when
    the window, Codex state, or relevant threads cannot be established.
    """

    owners, workers = _scan_threads(connection, scan)
    # Require every observed independent session, even if its cwd has not
    # appeared in the native index yet.
    parents = _thread_ids(thread_id, *owners, *additional_thread_ids)
    roots = _thread_ids(*parents, *workers)
    parent_ids = set(parents)
    warnings: set[str] = set()
    worker_directories = _scan_worker_directories(connection, scan, warnings)
    started_at = _timestamp(scan["started_at"])
    observed_at = datetime.now(timezone.utc)
    stopped_at = _timestamp(completed_at or scan["completed_at"]) or observed_at
    if started_at is None:
        return _unavailable_usage("scan_window_unavailable")

    receipts = _usage_receipts(scan, started_at, stopped_at, warnings)
    roots = _thread_ids(*roots, *sorted(receipts.session_ids))
    parent_ids.update(receipts.session_ids)
    state_database = _codex_state_database()
    sessions: list[RolloutSession] = []
    missing_thread_ids: set[str] = set()
    if state_database is None:
        if not receipts.by_thread:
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
            if not receipts.by_thread:
                return _unavailable_usage("codex_state_unavailable", warnings=warnings)
            warnings.add("codex_state_unavailable")
            missing_thread_ids.update(roots)

    if not sessions and not receipts.by_thread:
        return _unavailable_usage("scan_thread_unavailable", warnings=warnings)

    rate_limits: dict[str, dict[str, Any]] = {}
    tokens_updated_at = None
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
            tokens_updated_at = max(
                tokens_updated_at or usage.tokens_updated_at, usage.tokens_updated_at
            )

    runtime_receipts_used = False
    for receipt_thread_id, receipt in receipts.by_thread.items():
        native = measured_threads.get(receipt_thread_id)
        extends_native = native is None or receipt.tokens["totalTokens"] > native["totalTokens"]
        if native is None or _token_quality(receipt.tokens) > _token_quality(native):
            measured_threads[receipt_thread_id] = receipt.tokens
            accepted_thread_ids.add(receipt_thread_id)
            runtime_receipts_used = True
            # A direct session's completion can be ahead of its indexed rollout.
            # Still require native evidence of that session and its descendants.
            if receipt_thread_id in receipts.session_ids:
                if native is None:
                    missing_thread_ids.add(receipt_thread_id)
                    warnings.add("session_rollout_usage_incomplete")
            elif extends_native:
                complete_native_thread_ids.discard(receipt_thread_id)
                # Numeric SDK subtotals cannot establish that descendants and
                # compaction requests are present when their rollouts are absent.
                missing_thread_ids.add(receipt_thread_id)
                warnings.add("worker_rollout_usage_incomplete")
            if receipt.tokens_updated_at is not None:
                tokens_updated_at = max(
                    tokens_updated_at or receipt.tokens_updated_at, receipt.tokens_updated_at
                )
    missing = receipts.missing - _thread_scope(complete_native_thread_ids)
    if missing:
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

    if (completed_turn_id is not None or runtime_receipts_used) and tokens_updated_at is not None:
        stopped_at = max(stopped_at, tokens_updated_at)
    missing.update(_thread_scope(missing_thread_ids))
    result: dict[str, Any] = {
        "coverage": "partial" if missing or warnings else "complete",
        "source": "codex_runtime" if runtime_receipts_used else "codex_rollout",
        **_empty_token_usage(),
        "threadCount": len(measured_threads),
        "coverageScope": sorted(receipts.attempts | missing | _thread_scope(measured_threads)),
        "byRole": by_role,
        "window": {"startedAt": started_at.isoformat(), "endedAt": stopped_at.isoformat()},
        "observedAt": observed_at.isoformat(),
        "accountRateLimits": [rate_limits[key] for key in sorted(rate_limits)],
    }
    for role in by_role.values():
        _add_token_usage(result, role)
    if tokens_updated_at is not None:
        result["tokensUpdatedAt"] = tokens_updated_at.isoformat()
    if missing:
        result["missingThreadCount"] = len(missing)
    if warnings:
        result["warnings"] = sorted(warnings)
    return result


def _thread_scope(threads: Iterable[str]) -> set[str]:
    return {f"thread:{identity}" for identity in threads}


def _usage_receipts(
    scan: Mapping[str, Any],
    started_at: datetime,
    completed_at: datetime,
    warnings: set[str],
    *,
    sessions_only: bool = False,
) -> UsageReceipts:
    receipts = UsageReceipts()
    directory = worker_usage_directory(scan["id"])
    pattern = "session-*.json" if sessions_only or scan["mode"] != "deep" else "*.json"
    try:
        if directory.resolve() != directory:
            raise ValueError("Worker usage directory is not a canonical protected directory.")
        paths = sorted(path for path in directory.iterdir() if path.match(pattern))
    except FileNotFoundError:
        return receipts
    except (OSError, RuntimeError, ValueError):
        if scan["mode"] == "deep":
            warnings.add("worker_usage_receipt_unavailable")
            receipts.missing.add("worker-receipts")
        else:
            warnings.add("session_usage_receipt_unavailable")
        return receipts
    for path in paths:
        session = path.stem.startswith("session-")
        kinds = ("scan", "validation", "review") if session else ("discovery", "dedup", "compare")
        attempt = f"worker-attempt:{path.stem}"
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
                or receipt.get("kind") not in kinds
                or receipt.get("attemptId") != path.stem
            ):
                raise ValueError("Worker usage receipt identity is invalid.")
            begin = _timestamp(receipt.get("startedAt"))
            observed = _timestamp(receipt.get("observedAt"))
            if begin is None or observed is None:
                raise ValueError("Worker usage receipt timestamps are invalid.")
            if begin < started_at or begin > completed_at:
                continue
            if not session:
                receipts.attempts.add(attempt)
            thread_id = receipt.get("threadId")
            if not isinstance(thread_id, str) or not thread_id:
                if session:
                    raise ValueError("Session receipt has no thread ID.")
                receipts.missing.add(attempt)
                continue
            if session:
                receipts.session_ids.add(thread_id)
            tokens = _usage_counts(receipt.get("usage"))
            if tokens is None:
                if not session:
                    receipts.missing.add(f"thread:{thread_id}")
                continue
            previous = receipts.by_thread.get(thread_id)
            if previous is None or _usage_quality(tokens, observed_at=observed) > _usage_quality(
                previous.tokens, observed_at=previous.tokens_updated_at
            ):
                receipts.by_thread[thread_id] = RolloutUsage(tokens, set(), observed, {})
        except (OSError, ValueError, RecursionError) as exc:
            if session:
                warnings.add("session_usage_receipt_unavailable")
            else:
                warnings.add("worker_usage_receipt_unavailable")
                receipts.missing.add(attempt)
            try:
                print(f"Could not read token usage: {exc}", file=sys.stderr)
            except OSError:
                # The receipt warning and missing-attempt scope are already retained.
                pass
    return receipts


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
    started_at = _timestamp(scan["started_at"])
    if started_at:
        end = _timestamp(scan["log_completed_at"] or scan["completed_at"]) or datetime.now(
            timezone.utc
        )
        sessions = _usage_receipts(scan, started_at, end, set(), sessions_only=True)
        workers.extend(sorted(sessions.session_ids))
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
        saved = scan["recipe_json"] if "recipe_json" in scan.keys() else None
        if not saved or '"leadSources"' not in saved:
            return {}
        recipe = json.loads(saved)
        if not recipe.get("leadSources"):
            return {}
        # Independent turns have no spawn edge. Their cwd also identifies earlier attempts.
        directories = {str(state_dir() / f"lead-review-{scan['id']}"): False}
        if recipe.get("validationMode") == "custom":
            directories[str(Path(scan["scan_dir"]) / "artifacts")] = False
        return directories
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
    native_baseline = previous.copy()
    continued_baseline = None
    pending_conflicts: deque[tuple[dict[str, int], set[str]]] = deque()
    requires_reset = False
    unmatched_snapshot = None
    last_thread_usage = reported_thread = None
    confirmed_cache: dict[str, tuple[int, int]] = {}
    pre_scan_baseline = False
    has_inherited_prefix = False
    previous_missing: set[str] = set()
    prefix_unclassified = 0
    prefix_missing_cache: set[str] = set()
    ambiguous_legacy_cache = False
    boundary_reached = False
    first_replay_counter = True
    legacy_usage = _empty_token_usage()
    completed_legacy_usage = _empty_token_usage()
    response_usage: dict[str, int] | None = None
    period_receipts = _empty_token_usage()
    period_reads_missing = False
    reset_receipts = None
    raw_reset = _empty_token_usage()
    reset_snapshots: dict[tuple[int, int], list[dict[str, int]]] = {}
    tentative_writes = False
    leading_snapshots: dict[tuple[int, int], tuple[dict[str, int], set[str]]] = {}
    worker_totals: dict[tuple[int, int], dict[str, int]] = {}
    worker_adjustments: dict[str, tuple[dict[str, int], int]] = {}
    missing_since: dict[str, int] = {}
    cache_limits: _CacheLimits | None = None
    turn_limits = _CacheLimits()
    parent_report = reset_report = None
    delayed = _LateResponses()
    unmatched_parent = False
    reset_limits = _CacheLimits()
    snapshot_missing: set[str] = set()
    worker_reports: dict[str, list[tuple[dict[str, int], set[str]]]] = {}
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

    def drop_inherited_prefix(*, keep_pending: bool = False) -> None:
        nonlocal has_inherited_prefix, prefix_unclassified, prefix_missing_cache
        if has_inherited_prefix:
            has_inherited_prefix = False
            prefix_unclassified = 0
            prefix_missing_cache = set()
            if not keep_pending:
                leading_snapshots.clear()
            if not (requires_reset and missing_since):
                worker_totals.clear()
            worker_adjustments.clear()
            worker_reports.clear()

    def tracking_worker() -> bool:
        return has_inherited_prefix or requires_reset or bool(worker_reports)

    def parent_match(snapshot: dict[str, int]) -> dict[str, int] | None:
        # Subtract the parent to look up the earlier worker subtotal.
        # Equal token totals can have different input and output counts.
        inputs = (
            snapshot["inputTokens"]
            - native_baseline["inputTokens"]
            + period_receipts["inputTokens"]
        )
        outputs = (
            snapshot["outputTokens"]
            - native_baseline["outputTokens"]
            + period_receipts["outputTokens"]
        )
        if inputs == outputs == 0:
            return _empty_token_usage()
        return worker_totals.get((inputs, outputs))

    def uncovered(key: str, total: int, count: int) -> bool:
        # A later thread subtotal can include this snapshot, even when
        # intervening receipts omitted the field.
        covered, confirmed = confirmed_cache.get(key, (0, 0))
        return total >= covered or count > confirmed

    def remember_adjustments(
        worker: dict[str, int], report: dict[str, int], missing: set[str]
    ) -> None:
        # Only missing fields can come from an ambiguous parent snapshot.
        # Keep the original worker subtotal so a later backfill of the
        # other field can rule out the adjustment.
        for key in missing_since.keys() - missing:
            worker_adjustments[key] = (worker, report[key])

    def worker_counter(receipts: dict[str, int]) -> dict[str, int]:
        counter = receipts.copy()
        for key, (worker, count) in worker_adjustments.items():
            if worker["totalTokens"] > receipts["totalTokens"]:
                continue
            correction = count - worker[key]
            if 0 <= correction <= _uncached_input(worker) and uncovered(
                key, worker["totalTokens"], count
            ):
                counter[key] += correction
        # Discard tentative counts from the parent if they conflict
        # with an earlier worker receipt.
        return counter if fits_worker_inputs(counter, receipts) else receipts.copy()

    def fits_worker_inputs(counter: dict[str, int], receipts: dict[str, int]) -> bool:
        # A repeated parent snapshot can match a worker's input and output
        # totals even when its cache counts cannot fit the earlier gap.
        gaps = [
            (start, counter[key] - receipts[key])
            for key, start in missing_since.items()
            if counter[key] > receipts[key]
        ]
        if not gaps:
            return True
        for worker in worker_totals.values():
            total = worker["totalTokens"]
            if total >= receipts["totalTokens"]:
                break
            extra = sum(count for start, count in gaps if start < total)
            if extra > _uncached_input(worker):
                return False
        return True

    def confirm_worker_counts() -> None:
        # A leading snapshot can fill a gap after the parent is ruled out.
        # Its explicit counts must still fit the retained worker subtotals.
        if not fits_worker_inputs(native_baseline, period_receipts):
            warnings.add("token_breakdown_unavailable")
        for key, start in missing_since.items():
            if key == "cacheWriteInputTokens" and tentative_writes:
                continue
            extra = native_baseline[key] - period_receipts[key]
            if extra <= 0:
                continue
            period_receipts[key] += extra
            if has_inherited_prefix:
                continue
            # Later responses cannot lend space to an earlier missing count.
            for report, missing in worker_reports.get(key, ()):
                if start < report["totalTokens"] < period_receipts["totalTokens"]:
                    if key not in missing:
                        break
                    if _uncached_input(report) < extra:
                        warnings.add("token_breakdown_unavailable")
                        break
                    # Reads and writes draw on the same remaining input.
                    report[key] += extra

    def remember_report(report: dict[str, int], missing: set[str]) -> None:
        for key in missing_since:
            worker_reports.setdefault(key, []).append((report, missing))

    def correct_counter(
        counter: dict[str, int], key: str, start: int, extra: int, checked: dict[int, bool]
    ) -> bool:
        # Only a snapshot that actually reported this field covers the gap.
        # A carry across a restart, or a later sparse snapshot, cannot tell us.
        prefix = counter["totalTokens"] - period_receipts["totalTokens"]
        for report, missing in worker_reports.get(key, ()):
            if not prefix + start < report["totalTokens"] <= counter["totalTokens"]:
                continue
            if key not in missing:
                return True
            # The reset and continuing counters can share a snapshot.
            # Check its original capacity and apply each correction once.
            if id(report) in checked:
                if not checked[id(report)]:
                    return False
                continue
            checked[id(report)] = _uncached_input(report) >= extra
            if not checked[id(report)]:
                pending_conflicts.append((report, missing))
                return False
            report[key] += extra
        counter[key] += extra
        return True

    def correct_worker_totals(key: str, start: int, extra: int) -> None:
        # Later subtotals include the same gap. A second snapshot must not
        # apply the correction again when it matches one of those totals.
        if extra:
            for subtotal in reversed(worker_totals.values()):
                if subtotal["totalTokens"] < start:
                    break
                subtotal[key] += extra

    def backfill_worker_counts(
        receipt: dict[str, int], comparison: dict[str, int], thread: dict[str, int]
    ) -> None:
        # An explicit receipt splits a delayed thread total into the current
        # response and a correction to an earlier, incomplete response.
        nonlocal native_baseline, continued_baseline
        for key, start in list(missing_since.items()):
            if start == period_receipts["totalTokens"]:
                continue
            extra = comparison[key] - receipt[key]
            if extra <= 0:
                continue
            # A partial subtotal only sets a lower bound. Keep checking
            # snapshots until the thread reports all writes.
            if (
                key != "cacheWriteInputTokens"
                or thread.get("cacheWriteInputTokensReported") is not False
            ):
                del missing_since[key]
            comparison[key] = receipt[key]
            period_receipts[key] += extra
            worker_adjustments.pop(key, None)
            correct_worker_totals(key, start + 1, extra)
            checked = {}
            if not correct_counter(native_baseline, key, start, extra, checked):
                native_baseline = period_receipts.copy()
            if continued_baseline is not None and not correct_counter(
                continued_baseline, key, start, extra, checked
            ):
                continued_baseline = None
            if key not in missing_since:
                worker_reports.pop(key, None)
        # The correction can explain a snapshot at the old worker total.
        # Check it before the current receipt advances beyond that total.
        if pending_conflicts and _same_token_totals(native_baseline, period_receipts):
            check_pending_conflicts(native_baseline)

    def check_pending_conflicts(
        counter: dict[str, int] | None = None, *, reset: dict[str, int] | None = None
    ) -> None:
        # A snapshot that conflicts with the continuing counter must fit
        # the reset counter at that exact input and output total.
        nonlocal requires_reset, previous, previous_missing
        while pending_conflicts:
            snapshot, missing = pending_conflicts[0]
            if reset is not None and _same_token_totals(snapshot, reset):
                # The reset matcher checks these fields against the thread.
                pending_conflicts.popleft()
                continue
            if counter is not None:
                if _same_token_totals(snapshot, counter):
                    matched, remaining = _with_receipt_details(snapshot, missing, counter)
                    if matched is not None:
                        pending_conflicts.popleft()
                        counter.clear()
                        counter.update(matched)
                        if snapshot is previous:
                            previous, previous_missing = matched, remaining
                        requires_reset = True
                        drop_inherited_prefix()
                        remember_report(matched, missing)
                        continue
                # Equal totals can still fail the cache check. Wait if the
                # receipts since a possible reset can still reach this report.
                if counter["totalTokens"] < snapshot["totalTokens"] or (
                    reset_receipts is not None
                    and snapshot["inputTokens"] >= reset_receipts["inputTokens"]
                    and snapshot["outputTokens"] >= reset_receipts["outputTokens"]
                ):
                    return
            pending_conflicts.popleft()
            warnings.add("token_breakdown_unavailable")

    def reconcile_resumed_snapshot(
        receipts: dict[str, int],
        *,
        thread: dict[str, int] | None = None,
        defer_conflict: bool = False,
    ) -> None:
        # Both totals have matched. Use the snapshot's explicit values as
        # the starting point for later receipts, even when a value is zero.
        nonlocal previous, previous_missing, native_baseline, continued_baseline, unmatched_snapshot
        matched, missing = _match_thread_snapshot(
            previous, previous_missing, receipts, thread, cache_limits
        )
        if defer_conflict:
            if matched is None:
                pending_conflicts.append((previous, previous_missing))
            if pending_conflicts or requires_reset:
                return
        # Matching the latest snapshot does not settle earlier worker totals.
        leading_snapshots.pop((previous["inputTokens"], previous["outputTokens"]), None)
        unmatched_snapshot = None
        previous_missing = missing
        if matched is None:
            warnings.add("token_breakdown_unavailable")
            previous = receipts.copy()
        else:
            previous = matched
            if tracking_worker():
                remember_report(previous, snapshot_missing)
        if receipts is continued_baseline:
            if pending_conflicts or requires_reset:
                warnings.add("token_breakdown_unavailable")
            continued_baseline = None
        native_baseline = previous.copy()

    def finish_segment() -> None:
        nonlocal continued_baseline
        check_pending_conflicts()
        # No later receipt in this segment claimed the snapshot.
        if continued_baseline is not None and _same_token_totals(previous, continued_baseline):
            reconcile_resumed_snapshot(continued_baseline)
        if requires_reset:
            # A restart of the same turn must not reuse the rejected counter.
            continued_baseline = None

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
                            parent_report = inherited_usage, _missing_snapshot_fields(payload)
                            previous = baseline
                            has_inherited_prefix = baseline["totalTokens"] > 0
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
                if (
                    reset_receipts is not None
                    and response_usage is None
                    and timestamp is not None
                    and payload.get("turn_id") == current_turn_id
                    and current_turn_id in open_turns
                ):
                    # Another start before the next receipt does not make a
                    # leading snapshot a separate legacy turn.
                    continue
                _add_token_usage(
                    total, response_usage if response_usage is not None else legacy_usage
                )
                if response_usage is None:
                    _add_token_usage(completed_legacy_usage, legacy_usage)
                    if ambiguous_legacy_cache:
                        warnings.add("token_breakdown_unavailable")
                new_turn = payload.get("turn_id") != current_turn_id
                finish_segment()
                thread_matches_period = (
                    last_thread_usage is not None
                    and period_receipts["totalTokens"] > 0
                    and _same_token_totals(last_thread_usage, period_receipts)
                )
                carry = None
                replay = _replayed_reset(
                    reset_report,
                    unmatched_snapshot is not None and unmatched_parent,
                    period_receipts,
                )
                if new_turn and thread_matches_period and replay:
                    carry, _ = _match_thread_snapshot(
                        *replay, period_receipts, reported_thread, cache_limits
                    )
                elif new_turn and pre_scan_baseline and thread_matches_period:
                    # The thread excludes the pre-scan counters even without a reset snapshot.
                    prefix_unclassified = 0
                    carry = period_receipts
                elif (
                    response_usage is not None
                    and native_baseline["totalTokens"] > previous["totalTokens"]
                ):
                    if (
                        unmatched_snapshot
                        and thread_matches_period
                        and _same_token_totals(previous, period_receipts)
                    ):
                        # An early snapshot may have matched the continuing counter
                        # by coincidence. The final snapshot confirms the reset.
                        reconcile_resumed_snapshot(period_receipts)
                        drop_inherited_prefix()
                    else:
                        # Include newer receipts and any inherited worker prefix.
                        carry = native_baseline
                if carry is not None:
                    previous = carry
                    previous_missing = set()
                elif (
                    not new_turn
                    and response_usage is not None
                    and previous_missing
                    and _same_token_totals(previous, native_baseline)
                ):
                    # A same-turn resume inherits the receipt's known counts.
                    # A different legacy turn can still refine the snapshot.
                    reconcile_resumed_snapshot(native_baseline)
                native_baseline = previous.copy()
                reset_report = None
                unmatched_snapshot = None
                leading_snapshots.clear()
                ambiguous_legacy_cache = False
                legacy_usage = _empty_token_usage()
                if new_turn:
                    delayed = _LateResponses(cache_limits)
                    turn_limits = _CacheLimits()
                    if period_receipts["totalTokens"]:
                        pre_scan_baseline = False
                    reset_receipts = None
                    reset_snapshots.clear()
                    tentative_writes = False
                    # The thread counter can drop across turn boundaries.
                    continued_baseline = None
                    observed_response_usage = _empty_token_usage()
                    worker_totals.clear()
                    worker_adjustments.clear()
                    period_receipts = _empty_token_usage()
                response_usage = None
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
                # A replay can suppress duplicate legacy counts on a resumed turn,
                # but it says nothing about usage on a different turn.
                if response_usage is None and (
                    response_id not in response_ids or receipt_turn_id == current_turn_id
                ):
                    response_usage = _empty_token_usage()
                if current_turn_id is None:
                    current_turn_id = receipt_turn_id
                    if isinstance(current_turn_id, str):
                        open_turns.add(current_turn_id)
                if response_id in response_ids:
                    continue
                response_ids.add(response_id)
                # Bill a completed turn's late response below without advancing
                # the active worker's thread counter or cache limits.
                late = (
                    session.parent_thread_id is not None
                    and isinstance(receipt_turn_id, str)
                    and receipt_turn_id != current_turn_id
                    and receipt_turn_id in closed_turns
                )
                thread_usage = None if late else _usage_counts(payload.get("thread_token_usage"))
                if late:
                    delayed.add(usage, payload)
                    native_baseline = delayed.reconcile(
                        native_baseline, cache_limits, turn_limits, (previous, previous_missing)
                    )
                else:
                    reported_thread = _reported_thread(thread_usage, payload)
                reads_missing = "cached_input_tokens" not in payload["usage"]
                reasoning_missing = "reasoning_output_tokens" not in payload["usage"]
                same_turn = receipt_turn_id == current_turn_id
                first_after_resume = (
                    same_turn
                    and response_usage["totalTokens"] == 0
                    and period_receipts["totalTokens"] > 0
                )
                covers_thread = thread_usage is not None and _same_token_totals(thread_usage, usage)
                extends_period = thread_usage is not None and all(
                    thread_usage[key] == period_receipts[key] + usage[key]
                    for key in ("inputTokens", "outputTokens")
                )
                if session.parent_thread_id is not None and not late:
                    limits = turn_limits if same_turn else _CacheLimits()
                    cache_limits = limits.for_receipt(
                        cache_limits,
                        reported_thread,
                        usage,
                        reads_missing,
                        reasoning_missing,
                        warnings,
                        previous,
                    )
                # A leading snapshot can be a restart or the same worker
                # dropping its parent. Count subsequent receipts separately
                # until the thread total distinguishes those two histories.
                delayed_reset = None
                if reset_receipts is not None and not late:
                    reset_limits.add(usage, reads_missing, reasoning_missing)
                    _add_token_usage(raw_reset, usage)
                    _add_token_usage(reset_receipts, usage)
                    reset_details = _match_reset_snapshot(
                        reset_receipts, reset_snapshots, reset_limits, reported_thread
                    )
                    if thread_usage is not None and not extends_period:
                        if not covers_thread and _same_token_totals(thread_usage, reset_receipts):
                            delayed_reset = reset_receipts
                        else:
                            native_baseline = _empty_token_usage()
                    if thread_usage is not None:
                        reset_receipts = None
                        reset_snapshots.clear()
                snapshot_ahead = previous["totalTokens"] > native_baseline["totalTokens"]
                # A resumed response can exceed the old counter even when
                # the thread restarted. Both counters must match the receipt.
                thread_reset = thread_usage is not None and (
                    delayed_reset is not None
                    or (first_after_resume and covers_thread)
                    or (
                        last_thread_usage is not None
                        and thread_usage["totalTokens"] < last_thread_usage["totalTokens"]
                    )
                )
                ambiguous = None
                comparison = usage
                thread_reads = (
                    reported_thread.get("cachedInputTokens")
                    if reported_thread is not None
                    else None
                )
                if not late and (thread_reset or not period_receipts["totalTokens"]):
                    tentative_writes = False
                    period_receipts = _empty_token_usage()
                    period_reads_missing = False
                    worker_totals.clear()
                    worker_adjustments.clear()
                    confirmed_cache.clear()
                    missing_since.clear()
                    worker_reports.clear()
                # A fully classified input cannot account for a delayed read
                # or write. Keep the evidence for earlier gaps in that case.
                if not late and _uncached_input(usage):
                    if "cached_input_tokens" not in payload["usage"]:
                        period_reads_missing = True
                        missing_since["cachedInputTokens"] = period_receipts["totalTokens"]
                        worker_reports.pop("cachedInputTokens", None)
                    if usage.get("cacheWriteInputTokensReported") is False:
                        missing_since["cacheWriteInputTokens"] = period_receipts["totalTokens"]
                        worker_reports.pop("cacheWriteInputTokens", None)
                if thread_reset:
                    delayed = _LateResponses()
                    leading_snapshots.clear()
                    check_pending_conflicts(reset=delayed_reset)
                    # When receipts cover the reset period, fill only omitted
                    # counters. An explicit zero is authoritative.
                    if covers_thread or delayed_reset is not None:
                        reset_usage = delayed_reset or usage
                        missing = _missing_thread_fields(reported_thread)
                        if delayed_reset is None:
                            thread_usage, _ = _with_receipt_details(thread_usage, missing, usage)
                        else:
                            cache_limits = reset_limits
                            thread_usage = _reset_thread_usage(
                                thread_usage,
                                missing,
                                delayed_reset,
                                raw_reset,
                                reset_limits,
                                reset_details,
                            )
                        if thread_usage is None:
                            warnings.add("token_breakdown_unavailable")
                            thread_usage = reset_usage.copy()
                        elif delayed_reset is not None:
                            # The reset adopted a different receipt history.
                            # Confirm only fields the thread actually reported.
                            cache_limits.confirm(reported_thread)
                        # The comparison period starts with the same counts
                        # as the reset thread. Only the receipt is billed.
                        comparison = thread_usage
                    # A worker's legacy snapshot may keep the parent prefix
                    # after a native reset. Accept it only if both counters
                    # advance by exactly the receipts, in either event order.
                    if covers_thread and native_baseline["totalTokens"] > 0:
                        # A second resume can continue either the worker's
                        # reset counter or the one with the inherited prefix.
                        resumed = native_baseline.copy()
                        _add_token_usage(resumed, thread_usage)
                        if (
                            first_after_resume
                            and has_inherited_prefix
                            and continued_baseline is not None
                            and not _same_token_totals(previous, resumed)
                        ):
                            _add_token_usage(continued_baseline, thread_usage)
                        else:
                            continued_baseline = resumed
                        requires_reset = False
                    else:
                        continued_baseline = None
                    if continued_baseline is not None and _same_token_totals(
                        previous, continued_baseline
                    ):
                        # A conflicting breakdown may fit the reset counter once
                        # the next receipt arrives. Keep both until then.
                        native_baseline = thread_usage.copy()
                        reconcile_resumed_snapshot(continued_baseline, defer_conflict=True)
                    elif snapshot_ahead and _same_token_totals(previous, thread_usage):
                        drop_inherited_prefix()
                        continued_baseline = None
                        if delayed_reset is None:
                            reconcile_resumed_snapshot(thread_usage)
                        else:
                            # The reset matcher already checked every pending
                            # report. Reapplying the last one can undo that check.
                            previous = thread_usage
                            previous_missing = set()
                            native_baseline = thread_usage.copy()
                            unmatched_snapshot = None
                    else:
                        native_baseline = thread_usage.copy()
                        # A leading snapshot can include more than one receipt.
                        # Keep it while the continuing counter can still catch up.
                        if continued_baseline is None or any(
                            previous[key] < continued_baseline[key]
                            for key in ("inputTokens", "outputTokens")
                        ):
                            previous = thread_usage
                            previous_missing = set()
                    prefix_unclassified = 0
                    pre_scan_baseline = False
                elif not late:
                    if (
                        extends_period
                        and tentative_writes
                        and (
                            thread_usage.get("cacheWriteInputTokensReported") is not False
                            or thread_usage["cacheWriteInputTokens"]
                            > period_receipts["cacheWriteInputTokens"]
                            + usage["cacheWriteInputTokens"]
                        )
                    ):
                        native_baseline["cacheWriteInputTokens"] = period_receipts[
                            "cacheWriteInputTokens"
                        ]
                        tentative_writes = False
                    # A partial count can belong entirely to this receipt.
                    # Keep an earlier snapshot when its reads are known and
                    # the new report adds no writes to that earlier response.
                    if (
                        extends_period
                        and thread_usage["cacheWriteInputTokens"]
                        and (
                            period_reads_missing
                            or thread_usage.get("cacheWriteInputTokensReported") is not False
                            or thread_usage["cacheWriteInputTokens"]
                            > period_receipts["cacheWriteInputTokens"]
                            + usage["cacheWriteInputTokens"]
                        )
                    ):
                        worker_adjustments.pop("cacheWriteInputTokens", None)
                    # Several snapshots can precede the responses they cover.
                    # An earlier worker total can rule out the parent even
                    # when the latest snapshot fits both explanations.
                    leading = None
                    if extends_period and leading_snapshots:
                        pair = thread_usage["inputTokens"], thread_usage["outputTokens"]
                        leading = leading_snapshots.pop(pair, None)
                    if leading is not None and has_inherited_prefix:
                        if parent_match(thread_usage) is not None:
                            ambiguous = leading
                            leading = None
                        else:
                            native_baseline = worker_counter(period_receipts)
                            # An explicit thread count already includes the current
                            # response. Only keep tentative counts for missing fields.
                            if thread_reads is not None:
                                native_baseline["cachedInputTokens"] = period_receipts[
                                    "cachedInputTokens"
                                ]
                            # A partial report can confirm writes missing from an
                            # earlier response. A delayed read count can also rule
                            # out tentative writes copied from the parent.
                            if thread_usage.get("cacheWriteInputTokensReported") is not False or (
                                thread_reads is not None
                                and thread_reads
                                - usage["cachedInputTokens"]
                                + native_baseline["cacheWriteInputTokens"]
                                > period_receipts["inputTokens"]
                            ):
                                native_baseline["cacheWriteInputTokens"] = period_receipts[
                                    "cacheWriteInputTokens"
                                ]
                            # Keep possible parent writes out of the confirmed
                            # subtotal until the thread supplies a complete count.
                            tentative_writes = (
                                "cacheWriteInputTokens" in leading[1]
                                and native_baseline["cacheWriteInputTokens"]
                                > period_receipts["cacheWriteInputTokens"]
                            )
                            requires_reset = True
                            # Pending snapshots still belong to this worker.
                            # Discard any cache fields borrowed from the parent.
                            drop_inherited_prefix(keep_pending=True)
                            if unmatched_snapshot is not None:
                                previous, previous_missing = unmatched_snapshot, snapshot_missing
                    if leading is not None and _same_token_totals(previous, thread_usage):
                        previous, previous_missing = leading
                        snapshot_ahead = True
                        leading = None
                    # A reset snapshot can include the response that confirms it.
                    after_gap = (
                        session.parent_thread_id is not None
                        and last_thread_usage is None
                        and _same_token_totals(previous, native_baseline)
                    )
                    restore = (
                        extends_period
                        and period_receipts["totalTokens"] > 0
                        and (
                            (snapshot_ahead or after_gap)
                            and _same_token_totals(previous, thread_usage)
                            or (
                                first_after_resume
                                and native_baseline["totalTokens"] == 0
                                and _same_token_totals(previous, period_receipts)
                            )
                        )
                    )
                    if restore:
                        # A worker snapshot can fill gaps in the receipts.
                        # Keep those fields when the next snapshot omits them.
                        if not (
                            (requires_reset or worker_reports)
                            and _same_token_totals(native_baseline, period_receipts)
                        ):
                            native_baseline = period_receipts.copy()
                    elif continued_baseline is not None and _same_token_totals(
                        previous, continued_baseline
                    ):
                        # Several receipts can arrive after the snapshot they explain.
                        next_total = native_baseline["totalTokens"] + usage["totalTokens"]
                        if (
                            not (pending_conflicts or requires_reset)
                            or next_total > previous["totalTokens"]
                        ):
                            reconcile_resumed_snapshot(continued_baseline)
                    elif native_baseline["totalTokens"] == 0:
                        period_receipts = _empty_token_usage()
                        extends_period = covers_thread
                    if tracking_worker() and extends_period:
                        comparison = _worker_receipt(
                            usage,
                            period_receipts,
                            thread_usage,
                            thread_reads if period_reads_missing else None,
                        )
                        if missing_since:
                            backfill_worker_counts(usage, comparison, thread_usage)
                    _add_token_usage(native_baseline, comparison)
                    if continued_baseline is not None:
                        _add_token_usage(continued_baseline, comparison)
                    if same_turn:
                        native_baseline = delayed.advance(
                            native_baseline,
                            reported_thread,
                            comparison,
                            cache_limits,
                            turn_limits,
                            restore or bool(pending_conflicts),
                            period_reads_missing,
                            payload["usage"],
                        )
                    if pending_conflicts:
                        check_pending_conflicts(native_baseline)
                    if leading is not None:
                        report, missing = leading
                        matched, _ = _with_receipt_details(report, missing, native_baseline)
                        if matched is None:
                            warnings.add("token_breakdown_unavailable")
                        else:
                            native_baseline = matched.copy()
                            remember_report(matched, missing)
                    if continued_baseline is not None and _same_token_totals(
                        previous, continued_baseline
                    ):
                        # A second snapshot may have advanced before this receipt.
                        reconcile_resumed_snapshot(continued_baseline, defer_conflict=True)
                    elif (
                        has_inherited_prefix
                        and snapshot_ahead
                        and period_receipts["totalTokens"] == 0
                        and _same_token_totals(previous, native_baseline)
                    ):
                        # The first match includes the parent. If its cache counts
                        # conflict, a later receipt can confirm a worker-only reset.
                        continued_baseline = native_baseline
                        native_baseline = usage.copy()
                        reconcile_resumed_snapshot(continued_baseline, defer_conflict=True)
                    elif (
                        first_after_resume
                        or (
                            (snapshot_ahead or (restore and after_gap))
                            and (requires_reset or period_receipts["totalTokens"] > 0)
                        )
                    ) and _same_token_totals(previous, native_baseline):
                        # Once a reset rules out the parent, a conflicting
                        # worker snapshot must still trigger a warning.
                        reconcile_resumed_snapshot(
                            native_baseline, thread=None if requires_reset else reported_thread
                        )
                if not late:
                    last_thread_usage = thread_usage
                if thread_usage is not None:
                    # A later receipt can omit a count that the thread already
                    # confirmed. Remember how far each reported subtotal extends.
                    covered = thread_usage["totalTokens"]
                    if thread_reads is not None:
                        confirmed_cache["cachedInputTokens"] = covered, thread_reads
                    if thread_usage.get("cacheWriteInputTokensReported") is not False:
                        confirmed_cache["cacheWriteInputTokens"] = (
                            covered,
                            thread_usage["cacheWriteInputTokens"],
                        )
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
                if same_turn:
                    _add_token_usage(period_receipts, comparison)
                    if requires_reset and _same_token_totals(native_baseline, period_receipts):
                        confirm_worker_counts()
                    if (
                        has_inherited_prefix
                        and native_baseline["totalTokens"] > period_receipts["totalTokens"]
                    ) or (requires_reset and missing_since):
                        pair = period_receipts["inputTokens"], period_receipts["outputTokens"]
                        worker_totals[pair] = period_receipts.copy()
                        if ambiguous is not None:
                            # A leading snapshot can match the parent and the
                            # worker. Retain its explicit counts for open gaps.
                            report, missing = ambiguous
                            matched, _ = _with_receipt_details(
                                report, missing, worker_counter(period_receipts)
                            )
                            if matched is not None:
                                remember_adjustments(worker_totals[pair], matched, missing)
                if (
                    resume_owner
                    and same_turn
                    and current_turn_id in started_turns
                    and (open_turns - {current_turn_id} or failed_turns)
                ):
                    # Matching thread totals account for turns left open or failed before resume.
                    if last_thread_usage is not None and all(
                        last_thread_usage[key] == total[key] + response_usage[key]
                        for key in TOKEN_FIELDS.values()
                    ):
                        open_turns.intersection_update({current_turn_id})
                        closed_turns.difference_update(failed_turns - {current_turn_id})
                continue
            if event.get("type") != "event_msg" or payload.get("type") != "token_count":
                continue
            timestamp = _timestamp(event.get("timestamp"))
            if timestamp is not None and past_scan_end(timestamp, current_turn_id):
                continue
            if timestamp is not None and timestamp >= started_at:
                limit = _rate_limit_snapshot(payload.get("rate_limits"), timestamp)
                _retain_rate_limit(result.rate_limits, limit)
            if "info" in payload and payload["info"] is None:
                continue
            snapshot = _token_snapshot(payload)
            if timestamp is None or snapshot is None:
                warnings.add("token_record_invalid")
                continue
            missing = _missing_snapshot_fields(payload)
            # Compare before filling omissions. An explicit zero can be a correction.
            parent_replay = (snapshot, missing) == parent_report
            # A snapshot can rule out the parent before the thread fills
            # a gap. Keep later reports until that correction arrives.
            track_worker = tracking_worker()
            if track_worker and unmatched_snapshot is not None:
                _repeat_worker_snapshot(snapshot, missing, unmatched_snapshot, snapshot_missing)
            snapshot_missing = missing.copy()
            reset = snapshot["totalTokens"] < previous["totalTokens"]
            if (
                reset
                and has_inherited_prefix
                and leading_snapshots
                and (
                    not period_receipts["totalTokens"]
                    or _same_token_totals(snapshot, period_receipts)
                )
                and parent_match(snapshot) is not None
                and any(parent_match(report) is None for report, _ in leading_snapshots.values())
            ):
                # Only a pending worker total can explain the drop as a
                # repeated parent. Earlier totals may already include it.
                reset = False
            if reset:
                check_pending_conflicts()
                # A drop from the last snapshot can still exceed the native counter.
                continued_baseline = None
            elif continued_baseline is not None:
                # The old counter plus this receipt can also match the new
                # counter plus the next receipt. Keep the alternatives separate
                # until a receipt or the end of the segment resolves the match.
                if _same_token_totals(snapshot, native_baseline):
                    drop_inherited_prefix()
                    continued_baseline = None
                elif has_inherited_prefix and _same_token_totals(snapshot, continued_baseline):
                    native_baseline = continued_baseline
                    continued_baseline = None
                elif snapshot["totalTokens"] > native_baseline["totalTokens"]:
                    if _same_token_totals(snapshot, continued_baseline):
                        # Keep explicit counts on this candidate even if a newer
                        # snapshot arrives first. Report conflicts only if chosen.
                        candidate, _ = _with_receipt_details(snapshot, missing, continued_baseline)
                        if candidate is None:
                            pending_conflicts.append((snapshot, missing))
                        else:
                            continued_baseline = candidate
                    previous = snapshot
                    previous_missing = missing
                    continue
                else:
                    continued_baseline = None
            matches_receipts = period_receipts["totalTokens"] > 0 and _same_token_totals(
                snapshot, native_baseline
            )
            matched_earlier = False
            if matches_receipts:
                replay = _replayed_reset(reset_report, parent_replay, native_baseline)
                if replay:
                    snapshot, missing = replay
                    snapshot_missing = missing
                baseline, filled = _match_thread_snapshot(
                    snapshot, missing, native_baseline, reported_thread, cache_limits, previous
                )
                if baseline is None and has_inherited_prefix and not reset:
                    # As with a leading snapshot, the worker alone may still
                    # reach this total on a later receipt.
                    continued_baseline = native_baseline
                    native_baseline = period_receipts.copy()
                    pending_conflicts.append((snapshot, missing))
                    previous, previous_missing = snapshot, missing
                    continue
                snapshot, missing = baseline, filled
            elif (
                (has_inherited_prefix or (requires_reset and missing_since))
                and not reset
                and last_thread_usage is not None
                and _same_token_totals(last_thread_usage, period_receipts)
                and (snapshot["inputTokens"], snapshot["outputTokens"]) in worker_totals
            ):
                # Either explanation may fit. Keep the worker's own cache
                # counts until a later snapshot distinguishes the two.
                worker = worker_totals[snapshot["inputTokens"], snapshot["outputTokens"]]
                worker_match, worker_missing = _with_receipt_details(
                    snapshot, missing, worker_counter(worker)
                )
                earlier = parent_match(snapshot) if has_inherited_prefix else None
                baseline = None
                if earlier is not None:
                    candidate = native_baseline.copy()
                    for key in TOKEN_FIELDS.values():
                        candidate[key] -= period_receipts[key] - earlier[key]
                    baseline, filled = _with_receipt_details(snapshot, missing, candidate)
                cache_fields = (
                    "cachedInputTokens",
                    "cacheWriteInputTokens",
                    "reasoningOutputTokens",
                )
                if baseline is not None:
                    matched_earlier = True
                    for key in cache_fields:
                        native_baseline[key] += baseline[key] - candidate[key]
                    if worker_match is not None:
                        remember_adjustments(worker, worker_match, missing)
                else:
                    baseline, filled = worker_match, worker_missing
                    if baseline is not None:
                        # Keep responses that arrived after this worker total.
                        native_baseline = period_receipts.copy()
                        corrections = {}
                        for key in cache_fields:
                            if not uncovered(key, worker["totalTokens"], baseline[key]):
                                continue
                            corrections[key] = baseline[key] - worker[key]
                            native_baseline[key] += corrections[key]
                        # A sparse worker snapshot can inherit a tentative
                        # parent count just as a leading snapshot can.
                        tentative_writes = (
                            "cacheWriteInputTokens" in missing
                            and corrections.get("cacheWriteInputTokens", 0) > 0
                        )
                        if tentative_writes:
                            del corrections["cacheWriteInputTokens"]
                        # Check capacity before applying the same correction to
                        # the worker subtotals used in that check.
                        confirm_worker_counts()
                        for key, correction in corrections.items():
                            correct_worker_totals(key, worker["totalTokens"], correction)
                        matches_receipts = _same_token_totals(snapshot, period_receipts)
                        matched_earlier = not matches_receipts
                        requires_reset = True
                        drop_inherited_prefix()
                        continued_baseline = None
                snapshot, missing = baseline, filled
            else:
                baseline = _retain_cache_baseline(
                    previous, snapshot, missing - {"reasoningOutputTokens"}
                )
                if baseline is None and reset_receipts is not None and not reset:
                    # The next receipt may supply different reads for this total.
                    pending_conflicts.append((snapshot, missing))
                    baseline = snapshot
                if (
                    baseline is None
                    and has_inherited_prefix
                    and not reset
                    and not period_receipts["totalTokens"]
                    and snapshot["totalTokens"] > native_baseline["totalTokens"]
                ):
                    # Even the parent alone conflicts. Wait for the worker's
                    # receipts before rejecting a leading snapshot.
                    pending_conflicts.append((snapshot, missing))
                    native_baseline = period_receipts.copy()
                    previous, previous_missing = snapshot, missing
                    continue
            if snapshot is None or baseline is None:
                warnings.add("token_breakdown_unavailable")
                continue
            if matches_receipts:
                if "cacheWriteInputTokens" not in snapshot_missing:
                    tentative_writes = False
                native_baseline = baseline.copy()
                if (
                    requires_reset
                    and missing_since
                    and _same_token_totals(period_receipts, baseline)
                ):
                    # A repeat may arrive after another receipt. Keep its
                    # lookup subtotal in sync with the current worker count.
                    confirm_worker_counts()
                    pair = baseline["inputTokens"], baseline["outputTokens"]
                    worker_totals[pair] = period_receipts.copy()
            if reset:
                delayed = _LateResponses()
                # A worker can drop the parent from a counter that already
                # matches the preceding snapshot. Its receipts still count.
                worker_reset = (
                    has_inherited_prefix
                    and response_usage is not None
                    and response_usage["totalTokens"] > 0
                    and last_thread_usage is not None
                    and _same_token_totals(snapshot, period_receipts)
                )
                drop_inherited_prefix()
                # A pre-resume receipt can match the reset by coincidence.
                # Require a new receipt since the last snapshot or resume.
                received = native_baseline["totalTokens"] > previous["totalTokens"]
                # A receipt without its own snapshot can make either
                # counter larger even when the next receipt restarts.
                # After a resume the provisional counter can exceed a
                # snapshot that still extends the pending reset.
                if (
                    reset_receipts is None
                    or (response_usage is not None and response_usage["totalTokens"] > 0)
                    or snapshot["inputTokens"] < reset_receipts["inputTokens"]
                    or snapshot["outputTokens"] < reset_receipts["outputTokens"]
                ):
                    reset_snapshots.clear()
                    reset_limits = _CacheLimits()
                    raw_reset = _empty_token_usage()
                    reset_receipts = raw_reset.copy() if worker_reset else None
                received = received or worker_reset
                if received and last_thread_usage is not None:
                    received = _same_token_totals(last_thread_usage, snapshot)
                native_baseline = snapshot.copy() if received else _empty_token_usage()
                prefix_unclassified = 0
            if reset_receipts is not None:
                _record_reset_snapshot(
                    snapshot,
                    snapshot_missing,
                    reset_receipts,
                    reset_snapshots,
                    repeated=baseline is previous,
                    raw=raw_reset,
                    limits=reset_limits,
                )
            if baseline is previous:
                missing = previous_missing | missing
            refines_classification = _refines_classification(
                baseline, previous, missing, previous_missing
            )
            previous_missing = missing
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
            reset_report = _updated_reset(
                reset_report, reset, parent_replay, snapshot, snapshot_missing
            )
            previous = baseline
            if track_worker and (matched_earlier or matches_receipts):
                leading_snapshots.pop((snapshot["inputTokens"], snapshot["outputTokens"]), None)
                remember_report(baseline, snapshot_missing)
            unmatched_snapshot = None if matches_receipts or matched_earlier or reset else snapshot
            unmatched_parent = parent_replay
            if track_worker and unmatched_snapshot is not None:
                pair = snapshot["inputTokens"], snapshot["outputTokens"]
                leading_snapshots[pair] = snapshot, snapshot_missing
            pre_scan_baseline = timestamp < started_at
            if isinstance(current_turn_id, str):
                measured_turns.add(current_turn_id)
            if pre_scan_baseline:
                prefix_unclassified = _uncached_input(baseline)
                prefix_missing_cache = missing - {"reasoningOutputTokens"}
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

    finish_segment()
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
    if result["inputTokens"] != result["cachedInputTokens"] and (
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
