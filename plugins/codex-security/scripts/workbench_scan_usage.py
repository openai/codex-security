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


@dataclass(frozen=True)
class RolloutSession:
    """Associate a thread and its optional parent with the path of the rollout used for usage accounting."""

    thread_id: str
    parent_thread_id: str | None
    path: Path


@dataclass
class _ResponseCounterRecord:
    start: int
    end: int
    timestamp: datetime
    kind: str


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
    validation_thread_id: str | None = None,
    completed_at: str | None = None,
    completed_turn_id: str | None = None,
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
    completion_thread_id = thread_id
    run = _usage_run(connection, scan)
    attribution = _execution_attribution(scan, run, _thread_fields(scan, owners, workers))
    home = attribution.get("workerCodexHome") if attribution else None
    if attribution and attribution.get("legacy"):
        attribution = None
    execution_roots = set(attribution["executionThreadIds"]) if attribution else None
    if attribution:
        roots = _thread_ids(
            attribution["owner"].get("threadId"), *attribution["executionThreadIds"]
        )
    if validation_thread_id:
        roots.append(validation_thread_id)
        parent_ids.add(validation_thread_id)
    warnings: set[str] = set()
    worker_directories = _scan_worker_directories(connection, scan, warnings)
    current_database = _codex_state_database()
    worker_codex_home = Path(home) if home is not None else None
    groups = [(current_database, roots)]
    worker_roots: set[str] = set()
    recorded_roots: set[str] = set()
    if worker_codex_home is not None:
        worker_roots = set(_thread_ids(*workers))
        recorded_roots = worker_roots | (
            {attribution["owner"]["threadId"]}
            if attribution and attribution["owner"].get("threadId")
            else set()
        )
        # Workers retain their Codex home, but inherit an explicit current
        # SQLite home. Their earlier and resumed sessions can be in either index.
        worker_database = _codex_state_database(worker_codex_home)
        if worker_database != current_database:
            groups.append((worker_database, [root for root in roots if root in recorded_roots]))
    started_at = _timestamp(scan["started_at"])
    observed_at = datetime.now(timezone.utc)
    stopped_at = _timestamp(completed_at or scan["completed_at"]) or observed_at
    if started_at is None:
        return _unavailable_usage("scan_window_unavailable")

    receipts, missing_receipts, receipt_scope = _worker_usage_receipts(
        scan, started_at, stopped_at, warnings
    )
    execution_thread_ids = set(attribution["executionThreadIds"]) if attribution else set()
    if validation_thread_id and (
        not attribution or validation_thread_id != attribution["owner"].get("threadId")
    ):
        execution_thread_ids.add(validation_thread_id)
    sessions: dict[str, list[RolloutSession]] = {}
    missing_thread_ids: set[str] = set()
    seen_thread_ids: set[str] = set()
    for state_database, group_roots in groups:
        if not group_roots and not worker_directories:
            continue
        try:
            if state_database is None:
                raise FileNotFoundError("Codex state is unavailable")
            discovered, missing = _discover_rollout_sessions(
                state_database,
                group_roots,
                warnings,
                descendant_roots=execution_thread_ids if attribution else None,
                worker_directories=worker_directories,
                scan_directory=Path(scan["scan_dir"]) if worker_directories else None,
                started_at=started_at,
                completed_at=stopped_at,
            )
        except (OSError, sqlite3.Error, ValueError):
            warnings.add("codex_state_unavailable")
            missing_thread_ids.update(group_roots)
            continue
        missing_thread_ids.update(missing)
        for session in discovered:
            if session.parent_thread_id is None and session.thread_id not in roots:
                execution_thread_ids.add(session.thread_id)
            copies = sessions.setdefault(session.thread_id, [])
            if session not in copies:
                copies.append(session)
            seen_thread_ids.add(session.thread_id)

    if worker_codex_home is not None and recorded_roots:
        # An external SQLite location can change on recovery. Native rollouts
        # still live in the recorded worker home; they retain their lineage.
        for session in _discover_recorded_worker_sessions(
            worker_codex_home,
            recorded_roots,
            descendant_roots=execution_roots,
        ):
            copies = sessions.setdefault(session.thread_id, [])
            if session not in copies:
                copies.append(session)
            seen_thread_ids.add(session.thread_id)

    # Absence from one known index is not missing usage when another has it.
    missing_thread_ids.difference_update(seen_thread_ids)
    if seen_thread_ids and not missing_thread_ids:
        warnings.difference_update(
            {"scan_root_unavailable", "codex_state_unavailable", "rollout_unavailable"}
        )

    if not sessions and not receipts:
        return _unavailable_usage(
            "codex_state_unavailable"
            if "codex_state_unavailable" in warnings
            else "scan_thread_unavailable",
            warnings=warnings,
        )

    rate_limits: dict[str, dict[str, Any]] = {}
    tokens_updated_at = None
    accepted_thread_ids: set[str] = set()
    measured_threads: dict[str, dict[str, int]] = {}
    complete_native_thread_ids: set[str] = set()
    excluded_thread_ids: set[str] = set()
    thread_models: dict[str, dict[str | None, dict[str, int]]] = {}
    children: dict[str | None, list[str]] = {}
    for thread_id, copies in sessions.items():
        children.setdefault(copies[0].parent_thread_id, []).append(thread_id)
    pending = deque(
        thread_id
        for thread_id, copies in sessions.items()
        if copies[0].parent_thread_id not in sessions
    )
    ordered_thread_ids: list[str] = []
    while pending:
        thread_id = pending.popleft()
        ordered_thread_ids.append(thread_id)
        pending.extend(children.get(thread_id, []))
    # Keep unresolved lineage in the existing accounting checks as well.
    ordered = set(ordered_thread_ids)
    ordered_thread_ids.extend(thread_id for thread_id in sessions if thread_id not in ordered)
    for thread_id in ordered_thread_ids:
        copies = sessions[thread_id]
        session = copies[0]
        owner_turn_id = None
        if (
            attribution
            and session.thread_id not in execution_thread_ids
            and session.parent_thread_id is None
        ):
            owner = attribution["owner"]
            if session.thread_id != owner.get("threadId") or not owner.get("turnId"):
                missing_thread_ids.add(session.thread_id)
                warnings.add("scan_owner_turn_unavailable")
                continue
            owner_turn_id = owner["turnId"]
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
        models: dict[str | None, dict[str, int]] = {}
        try:
            usage = _read_rollout_copies_usage(
                copies,
                started_at=started_at,
                completed_at=stopped_at,
                owner_turn_id=owner_turn_id,
                completed_turn_id=(
                    completed_turn_id if session.thread_id == completion_thread_id else None
                ),
                model_usage=models,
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
        thread_models[session.thread_id] = models
        if not usage.warnings:
            complete_native_thread_ids.add(session.thread_id)
        if usage.tokens_updated_at is not None:
            tokens_updated_at = max(
                tokens_updated_at or usage.tokens_updated_at, usage.tokens_updated_at
            )

    runtime_receipts_used = False
    for receipt_thread_id, receipt in receipts.items():
        native = measured_threads.get(receipt_thread_id)
        extends_native = native is None or receipt.tokens["totalTokens"] > native["totalTokens"]
        if native is None or _token_quality(receipt.tokens) > _token_quality(native):
            measured_threads[receipt_thread_id] = receipt.tokens
            thread_models.pop(receipt_thread_id, None)
            accepted_thread_ids.add(receipt_thread_id)
            runtime_receipts_used = True
            if extends_native:
                complete_native_thread_ids.discard(receipt_thread_id)
                # Numeric SDK subtotals cannot establish that descendants and
                # compaction requests are present when their rollouts are absent.
                missing_thread_ids.add(receipt_thread_id)
                warnings.add("worker_rollout_usage_incomplete")
            if receipt.tokens_updated_at is not None:
                tokens_updated_at = max(
                    tokens_updated_at or receipt.tokens_updated_at, receipt.tokens_updated_at
                )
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
    model_usage: dict[str | None, dict[str, int]] = {}
    for measured_id, tokens in measured_threads.items():
        models = thread_models.get(measured_id, {})
        # A cumulative worker receipt or a late cache refinement may lack a
        # model breakdown. Keep that thread's total once as unpriced usage.
        if any(
            sum(part[k] for part in models.values()) != tokens[k] for k in TOKEN_FIELDS.values()
        ):
            models = {None: tokens}
        for model, part in models.items():
            _add_token_usage(model_usage.setdefault(model, _empty_token_usage()), part)
    if model_usage and (attribution or any(model is not None for model in model_usage)):
        result["modelUsage"] = [{"model": model, **counts} for model, counts in model_usage.items()]
    return result


def _read_rollout_copies_usage(
    copies: list[RolloutSession],
    *,
    started_at: datetime,
    completed_at: datetime | None,
    owner_turn_id: str | None,
    completed_turn_id: str | None = None,
    model_usage: dict[str | None, dict[str, int]],
    is_scan_owner: bool = False,
    resume_owner: bool = False,
) -> RolloutUsage:
    readings = []
    for session in copies:
        local_models: dict[str | None, dict[str, int]] = {}
        try:
            usage, parsed_events = _read_rollout_usage_with_extent(
                session,
                started_at=started_at,
                completed_at=completed_at,
                owner_turn_id=owner_turn_id,
                completed_turn_id=completed_turn_id,
                model_usage=local_models,
                is_scan_owner=is_scan_owner,
                resume_owner=resume_owner,
            )
        except (OSError, UnicodeError, ValueError):
            continue
        readings.append((usage, local_models, parsed_events))
    if not readings:
        raise ValueError("No readable rollout copy.")
    attributable = [
        reading
        for reading in readings
        if not reading[0].warnings.intersection(
            {
                "thread_identity_mismatch",
                "thread_ownership_unavailable",
                "thread_outside_scan_window",
                "token_usage_unavailable",
            }
        )
    ]
    # Restored indexes can reference a prefix and its complete continuation.
    # Equal totals can precede later cache corrections or model receipts. Prefer
    # the parsed continuation, keeping all accounting from that one copy.
    usage, selected_models, _ = max(
        attributable or readings,
        key=lambda reading: (
            reading[0].tokens["totalTokens"],
            reading[2],
            "rollout_record_incomplete" not in reading[0].warnings,
        ),
    )
    for model, tokens in selected_models.items():
        _add_token_usage(model_usage.setdefault(model, _empty_token_usage()), tokens)
    return usage


def _worker_usage_receipts(
    scan: Mapping[str, Any],
    started_at: datetime,
    completed_at: datetime,
    warnings: set[str],
) -> tuple[dict[str, RolloutUsage], set[str], set[str]]:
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
    receipts: dict[str, RolloutUsage] = {}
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
            previous = receipts.get(thread_id)
            if previous is None or _usage_quality(tokens, observed_at=observed) > _usage_quality(
                previous.tokens, observed_at=previous.tokens_updated_at
            ):
                receipts[thread_id] = RolloutUsage(tokens, set(), observed, {})
        except (OSError, UnicodeError, ValueError) as exc:
            warnings.add("worker_usage_receipt_unavailable")
            missing.add(f"worker-attempt:{path.stem}")
            scope.add(f"worker-attempt:{path.stem}")
            try:
                print(f"Could not read worker token usage: {exc}", file=sys.stderr)
            except OSError:
                # The receipt warning and missing-attempt scope are already retained.
                pass
    return receipts, missing, scope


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
                SELECT sdk_thread_id FROM deep_scan_attempt_sessions WHERE scan_id = ?
                UNION
                SELECT sdk_thread_id FROM deep_scan_workers
                WHERE scan_id = ? AND sdk_thread_id IS NOT NULL
                UNION
                SELECT sdk_thread_id FROM deep_scan_worker_threads WHERE scan_id = ?
                ORDER BY sdk_thread_id
                """,
                (scan["id"], scan["id"], scan["id"]),
            )
        ]
    return owners, workers


def _thread_fields(
    scan: sqlite3.Row, owners: list[str | None], workers: list[str | None]
) -> dict[str, list[str]]:
    # CLI recipes identify dedicated executions; Desktop continuations can be shared.
    execution = scan["continuation_thread_id"] if scan["recipe_json"] is not None else None
    return {
        "threadIds": _thread_ids(*owners, *workers),
        "executionThreadIds": _thread_ids(execution, *workers),
    }


def _initial_usage_owner(scan: sqlite3.Row, roots: list[str]) -> dict[str, Any]:
    return {
        "threadId": roots[0] if roots else None,
        "turnId": None,
        "startedAt": scan["started_at"],
        "dedicated": scan["recipe_json"] is not None,
    }


def capture_scan_usage_owner(connection: sqlite3.Connection, scan: sqlite3.Row) -> dict[str, Any]:
    roots = _thread_fields(scan, *_scan_threads(connection, scan))["threadIds"]
    result = _initial_usage_owner(scan, roots)
    owner = result["threadId"]
    database = _codex_state_database()
    if owner is None or database is None:
        return result
    try:
        sessions, _ = _discover_rollout_sessions(database, [owner], set(), descendant_roots=set())
        if not sessions:
            return result
        with _rollout_lines(sessions[0].path) as source:
            for line in source:
                if not line.endswith(b"\n"):
                    continue
                event = json.loads(line)
                payload = event.get("payload")
                if not isinstance(payload, dict):
                    continue
                if event.get("type") == "turn_context" or (
                    event.get("type") == "event_msg" and payload.get("type") == "task_started"
                ):
                    turn_id = payload.get("turn_id")
                    if isinstance(turn_id, str):
                        result["turnId"] = turn_id
                elif event.get("type") == "event_msg" and payload.get("type") == "task_complete":
                    result["turnId"] = None
    except (OSError, ValueError, sqlite3.Error):
        # Accounting availability must not prevent a scan from starting.
        pass
    return result


def _usage_run(connection: sqlite3.Connection, scan: sqlite3.Row) -> sqlite3.Row | None:
    if scan["mode"] != "deep":
        return None
    return connection.execute(
        "SELECT * FROM deep_scan_runs WHERE scan_id = ?", (scan["id"],)
    ).fetchone()


def _execution_attribution(
    scan: sqlite3.Row, run: sqlite3.Row | None, fields: dict[str, list[str]]
) -> dict[str, Any] | None:
    if run is None:
        return None
    owner_json = run["usage_owner_json"] if "usage_owner_json" in run.keys() else None
    legacy = owner_json is None
    owner = _initial_usage_owner(scan, fields["threadIds"]) if legacy else json.loads(owner_json)
    executions = fields["executionThreadIds"].copy()
    if owner.get("dedicated") and owner.get("threadId") not in executions:
        executions.append(owner["threadId"])
    from deep_scan_workbench import (
        DEEP_SCAN_WORKFLOW_VERSION,
        recorded_deep_scan_execution_settings,
        validate_deep_scan_execution_settings,
    )

    saved_settings = recorded_deep_scan_execution_settings(run)
    worker_home = {}
    if saved_settings is not None:
        worker_home["workerCodexHome"] = validate_deep_scan_execution_settings(saved_settings)[
            "codexHome"
        ]
    elif run["workflow_version"] == DEEP_SCAN_WORKFLOW_VERSION:
        worker_home["workerCodexHome"] = None
    return {
        "formatVersion": 1,
        **({"legacy": True} if legacy else {}),
        "executionThreadIds": executions,
        "owner": owner,
        "startedAt": scan["started_at"],
        "completedAt": scan["completed_at"],
        **worker_home,
    }


def scan_execution_fields(connection: sqlite3.Connection, scan: sqlite3.Row) -> dict[str, Any]:
    fields = _thread_fields(scan, *_scan_threads(connection, scan))
    return {
        **fields,
        "executionAttribution": _execution_attribution(scan, _usage_run(connection, scan), fields),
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


def _codex_state_database(worker_codex_home: Path | None = None) -> Path | None:
    configured_home = os.environ.get("CODEX_HOME", "")
    current_home = Path(configured_home) if configured_home.strip() else Path.home() / ".codex"
    codex_home = worker_codex_home if worker_codex_home is not None else current_home
    same_home = worker_codex_home is None or codex_home.resolve() == current_home.resolve()
    configured_database = os.environ.get("CODEX_STATE_DB", "") if same_home else ""
    if configured_database.strip():
        path = Path(os.path.expanduser(configured_database))
        return path.resolve() if path.is_file() and os.access(path, os.R_OK) else None

    configured_sqlite_home = os.environ.get("CODEX_SQLITE_HOME", "") if same_home else ""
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
    descendant_roots: set[str] | None = None,
    worker_directories: dict[str, bool] | None = None,
    scan_directory: Path | None = None,
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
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
        worker_directories = worker_directories or {}
        started_millisecond = (
            started_at.replace(microsecond=started_at.microsecond // 1000 * 1000)
            if started_at is not None
            else None
        )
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
            if descendant_roots is not None and root in roots and root not in descendant_roots:
                continue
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


def _discover_recorded_worker_sessions(
    codex_home: Path, roots: set[str], *, descendant_roots: set[str] | None = None
) -> list[RolloutSession]:
    codex_home = codex_home.resolve()
    recorded: dict[str, list[RolloutSession]] = {}
    children: dict[str, set[str]] = {}
    for candidate in sorted(
        path
        for directory in ("sessions", "archived_sessions")
        for path in (codex_home / directory).rglob("*.jsonl*")
        if path.name.endswith((".jsonl", ".jsonl.zst"))
    ):
        path = _rollout_path(str(candidate))
        if path is None:
            continue
        try:
            with _rollout_lines(path) as stream:
                metadata = json.loads(next(stream, b""))
        except (OSError, UnicodeError, ValueError):
            continue
        if not isinstance(metadata, dict) or metadata.get("type") != "session_meta":
            continue
        payload = metadata.get("payload")
        if not isinstance(payload, dict):
            continue
        thread_id = payload.get("id") or payload.get("session_id")
        if not isinstance(thread_id, str):
            continue
        parent_id = _session_parent_thread_id(payload)
        recorded.setdefault(thread_id, []).append(RolloutSession(thread_id, parent_id, path))
        if parent_id is not None:
            children.setdefault(parent_id, set()).add(thread_id)

    sessions: list[RolloutSession] = []
    included = set(roots)
    pending = deque(sorted(roots))
    while pending:
        thread_id = pending.popleft()
        for session in recorded.get(thread_id, []):
            sessions.append(
                RolloutSession(
                    thread_id,
                    None if thread_id in roots else session.parent_thread_id,
                    session.path,
                )
            )
        if (
            descendant_roots is not None
            and thread_id in roots
            and thread_id not in descendant_roots
        ):
            continue
        for child_id in sorted(children.get(thread_id, set()) - included):
            included.add(child_id)
            pending.append(child_id)
    return sessions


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
    owner_turn_id: str | None = None,
    model_usage: dict[str | None, dict[str, int]] | None = None,
    completed_turn_id: str | None = None,
    is_scan_owner: bool = False,
    resume_owner: bool = False,
) -> RolloutUsage:
    usage, _ = _read_rollout_usage_with_extent(
        session,
        started_at=started_at,
        completed_at=completed_at,
        owner_turn_id=owner_turn_id,
        completed_turn_id=completed_turn_id,
        model_usage=model_usage,
        is_scan_owner=is_scan_owner,
        resume_owner=resume_owner,
    )
    return usage


class _TurnUsage:
    """Keep a turn’s counters provisional until all of its response receipts arrive."""

    def __init__(self) -> None:
        self.model: str | None = None
        self.total = _empty_token_usage()
        self.models: dict[str | None, dict[str, int]] = {}
        self.counters = _empty_token_usage()
        self.response_usage = _empty_token_usage()
        self.has_receipts = False
        self.has_turn_total = False
        self.exact_at_reconnect: dict[str, int] | None = None
        self.ambiguous_cache = False
        self.ambiguous_model = False
        self.counter_regressed = False
        self.receipt_counter: dict[str, int] | None = None
        self.initial_counter: tuple[int, str | None, dict[str, int]] | None = None
        self.before_reset: dict[str, int] | None = None
        self.advanced = _empty_token_usage()


def _take_counter_delta(
    counter: dict[str, int], unmatched: dict[str, int], warnings: set[str] | None = None
) -> dict[str, int]:
    """Consume the part of a counter already covered by earlier response receipts."""
    delta = counter.copy()
    for key in TOKEN_FIELDS.values():
        overlap = min(unmatched[key], counter[key])
        unmatched[key] -= overlap
        delta[key] -= overlap
    if warnings is not None and _uncached_input(delta) < 0:
        # A later model cannot inherit more cached input than its remaining usage.
        warnings.add("token_breakdown_unavailable")
        delta["cachedInputTokens"] = delta["cacheWriteInputTokens"] = 0
    for usage in (delta, unmatched):
        usage["totalTokens"] = usage["inputTokens"] + usage["outputTokens"]
        usage["cachedInputTokens"] = min(usage["cachedInputTokens"], usage["inputTokens"])
        usage["cacheWriteInputTokens"] = min(
            usage["cacheWriteInputTokens"], usage["inputTokens"] - usage["cachedInputTokens"]
        )
        usage["reasoningOutputTokens"] = min(usage["reasoningOutputTokens"], usage["outputTokens"])
    return delta


def _read_rollout_usage_with_extent(
    session: RolloutSession,
    *,
    started_at: datetime,
    completed_at: datetime | None,
    owner_turn_id: str | None = None,
    completed_turn_id: str | None = None,
    model_usage: dict[str | None, dict[str, int]] | None = None,
    is_scan_owner: bool = False,
    resume_owner: bool = False,
) -> tuple[RolloutUsage, int]:
    parsed_events = 0
    result = RolloutUsage(_empty_token_usage(), set(), None, {})
    turn = _TurnUsage()
    turns: dict[str | None, _TurnUsage] = {None: turn}
    warnings = result.warnings
    previous = _empty_token_usage()
    previous_counter_turn: str | None = None
    boundary_turn = None
    after_compaction = False
    previous_cache_writes_reported = True
    prefix_unclassified = 0
    prefix_missing_cache: set[str] = set()
    boundary_reached = False
    session_started_at: datetime | None = None
    first_replay_counter = True
    current_turn_id: str | None = None
    current_model: str | None = None
    response_ids: set[str] = set()
    response_tokens = 0
    expected_response_tokens = 0
    response_baseline_tokens = 0
    response_counter_baseline: tuple[int, datetime] | None = None
    response_counter_records: dict[str, _ResponseCounterRecord] = {}

    def advance_counter(owner):
        # A completed turn may have only receipts, including delayed ones.
        nonlocal previous
        cumulative = owner.receipt_counter
        if cumulative is not None and cumulative["totalTokens"] > previous["totalTokens"]:
            for key in TOKEN_FIELDS.values():
                owner.advanced[key] += max(0, cumulative[key] - previous[key])
            previous = cumulative

    def record_receipt_counter(
        response_id: str, tokens: int, cumulative: int, timestamp: datetime, kind: str
    ) -> None:
        response_counter_records.setdefault(
            response_id, _ResponseCounterRecord(cumulative - tokens, cumulative, timestamp, kind)
        )

    def reconcile_receipt_counters() -> None:
        nonlocal response_baseline_tokens, expected_response_tokens, excluded_response_tokens
        timeline = [
            (identity, record, False) for identity, record in response_counter_records.items()
        ]
        if response_counter_baseline is not None:
            tokens, baseline_timestamp = response_counter_baseline
            timeline.insert(
                0,
                (
                    None,
                    _ResponseCounterRecord(tokens, tokens, baseline_timestamp, "baseline"),
                    True,
                ),
            )
        # Native timestamps place delayed receipts in the original reset window.
        timeline.sort(key=lambda item: item[1].timestamp)
        offset = window_tokens = baseline = expected = 0
        intervals: list[_ResponseCounterRecord] = []
        excluded: dict[str, tuple[int, int]] = {}
        for identity, record, anchor in timeline:
            if anchor:
                if record.end < window_tokens:
                    offset += window_tokens
                    intervals = []
                window_tokens = record.end
                baseline = offset + record.end
                continue
            if (
                record.end < window_tokens
                and (not intervals or record.timestamp != intervals[-1].timestamp)
            ) or (
                record.start < window_tokens
                and any(
                    record.start < prior.end and record.end > prior.start for prior in intervals
                )
            ):
                offset += window_tokens
                if expected == 0:
                    # The closed epoch precedes all owned receipts.
                    baseline = offset
                window_tokens = 0
                intervals = []
            intervals.append(record)
            window_tokens = max(window_tokens, record.end)
            end = offset + record.end
            if record.kind == "baseline":
                baseline = max(baseline, end)
            elif record.kind == "owned":
                expected = max(expected, end)
            else:
                excluded[identity] = (record.end - record.start, end)
        response_baseline_tokens = baseline
        expected_response_tokens = expected
        excluded_response_tokens = excluded

    excluded_response_tokens: dict[str, tuple[int, int]] = {}
    finished_total = _empty_token_usage()
    finished_models: dict[str | None, dict[str, int]] = {}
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
            if isinstance(payload, dict):
                parsed_events += 1
            if event.get("type") in {"session_meta", "turn_context"} and isinstance(payload, dict):
                model = payload.get("model")
                if isinstance(model, str) and model:
                    current_model = model
            if line_number == 1:
                if event.get("type") != "session_meta" or not isinstance(payload, dict):
                    warnings.add("thread_identity_mismatch")
                    return result, parsed_events
                session_started_at = _timestamp(payload.get("timestamp"))
                recorded_id = payload.get("id") or payload.get("session_id")
                if recorded_id != session.thread_id:
                    warnings.add("thread_identity_mismatch")
                    return result, parsed_events
                recorded_parent = _session_parent_thread_id(payload)
                if session.parent_thread_id is not None:
                    if recorded_parent != session.parent_thread_id:
                        warnings.add("thread_identity_mismatch")
                        return result, parsed_events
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
                if _is_owned_task_start(session.thread_id, event, payload, session_started_at):
                    task_started_at = _timestamp(event.get("timestamp"))
                    if task_started_at is None:
                        warnings.add("thread_ownership_unavailable")
                        return result, parsed_events
                    if task_started_at < started_at or past_scan_end(
                        task_started_at, payload.get("turn_id")
                    ):
                        warnings.add("thread_outside_scan_window")
                        return result, parsed_events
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
                        timestamp = _timestamp(event.get("timestamp"))
                        if timestamp is not None:
                            response_counter_baseline = (inherited_usage["totalTokens"], timestamp)
                if not boundary_reached:
                    continue
            if event.get("type") == "event_msg" and payload.get("type") == "task_started":
                # The same owner can resume as a model-backed coordinator. Only
                # a provably post-scan turn leaves the original control zero intact.
                timestamp = _timestamp(event.get("timestamp"))
                if timestamp is None or not past_scan_end(timestamp, payload.get("turn_id")):
                    direct_control_session = False
            if event.get("type") == "turn_context" or (
                event.get("type") == "event_msg" and payload.get("type") == "task_started"
            ):
                next_turn_id = payload.get("turn_id")
                if (
                    completed_turn_id is not None
                    and current_turn_id == completed_turn_id
                    and next_turn_id != completed_turn_id
                ):
                    break
                if next_turn_id != current_turn_id:
                    boundary_turn = current_turn_id
                    advance_counter(turn)
                current_turn_id = next_turn_id if isinstance(next_turn_id, str) else None
                turn = turns.setdefault(current_turn_id, _TurnUsage())
                turn.model = current_model
                if event.get("type") == "event_msg" and (
                    owner_turn_id is None or current_turn_id == owner_turn_id
                ):
                    timestamp = _timestamp(event.get("timestamp"))
                    if (
                        not isinstance(current_turn_id, str)
                        or not current_turn_id
                        or timestamp is None
                    ):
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
                elif (
                    owner_turn_id is None or terminal_turn_id == owner_turn_id
                ) and not past_scan_end(timestamp, terminal_turn_id):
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
                after_compaction = True
                timestamp = _timestamp(event.get("timestamp"))
                if (
                    timestamp is not None
                    and timestamp >= started_at
                    and not past_scan_end(timestamp, current_turn_id)
                    and (owner_turn_id is None or current_turn_id == owner_turn_id)
                    and "compaction_response_id" not in payload
                    and not turn.has_receipts
                ):
                    warnings.add("compaction_usage_unavailable")
                continue
            if (
                event.get("type") == "session_meta"
                and (payload.get("id") or payload.get("session_id")) == session.thread_id
            ):
                previous_counter_turn = None
                if turn.has_turn_total:
                    turn.exact_at_reconnect = turn.total.copy()
            if event.get("type") == "token_usage_record":
                response_id = payload.get("response_id")
                usage = _usage_counts(payload.get("usage"))
                timestamp = _timestamp(event.get("timestamp"))
                if not isinstance(payload.get("thread_id"), str):
                    warnings.add("token_record_invalid")
                    continue
                if payload.get("thread_id") != session.thread_id:
                    continue
                if (
                    not isinstance(response_id, str)
                    or not response_id
                    or usage is None
                    or timestamp is None
                ):
                    warnings.add("token_record_invalid")
                    continue
                receipt_turn_id = payload.get("turn_id")
                if past_scan_end(timestamp, receipt_turn_id):
                    continue
                if not isinstance(receipt_turn_id, str):
                    receipt_turn_id = current_turn_id
                if current_turn_id is None:
                    current_turn_id = receipt_turn_id
                    if current_turn_id not in turns:
                        # The receipt identifies the initial counters from an unlabelled turn.
                        turns[current_turn_id] = turns.pop(None)
                    turn = turns[current_turn_id]
                    turn.model = current_model
                    if isinstance(current_turn_id, str) and (
                        owner_turn_id is None or current_turn_id == owner_turn_id
                    ):
                        open_turns.add(current_turn_id)
                if response_id in response_ids:
                    continue
                response_ids.add(response_id)
                receipt_turn = turns.setdefault(receipt_turn_id, _TurnUsage())
                turn_usage = _usage_counts(payload.get("turn_token_usage"))
                _add_token_usage(receipt_turn.response_usage, usage)
                cumulative = _usage_counts(payload.get("thread_token_usage"))
                if cumulative is not None and turn_usage is None:
                    record_receipt_counter(
                        response_id,
                        usage["totalTokens"],
                        cumulative["totalTokens"],
                        timestamp,
                        "baseline"
                        if timestamp < started_at
                        else "excluded"
                        if owner_turn_id is not None
                        and payload.get("turn_id", current_turn_id) != owner_turn_id
                        else "owned",
                    )
                if isinstance(receipt_turn_id, str):
                    measured_turns.add(receipt_turn_id)
                if timestamp < started_at:
                    if turn_usage is not None:
                        receipt_turn.response_usage = turn_usage
                    continue
                if (
                    owner_turn_id is not None
                    and payload.get("turn_id", current_turn_id) != owner_turn_id
                ):
                    continue
                if turn_usage is not None:
                    receipt_turn.has_turn_total = True
                    receipt_turn.exact_at_reconnect = None
                    if any(
                        turn_usage[key] > receipt_turn.response_usage[key]
                        for key in TOKEN_FIELDS.values()
                    ):
                        warnings.add("token_record_incomplete")
                response_tokens += usage["totalTokens"]
                if completed_turn_id is not None and receipt_turn_id == completed_turn_id:
                    completed_turn_measured = True
                if not receipt_turn.has_receipts:
                    receipt_turn.has_receipts = True
                    receipt_turn.total = _empty_token_usage()
                    receipt_turn.models = {}
                result.tokens_updated_at = max(result.tokens_updated_at or timestamp, timestamp)
                model = payload.get("model", receipt_turn.model)
                if not isinstance(model, str):
                    model = None
                if cumulative is not None and (
                    receipt_turn.receipt_counter is None
                    or cumulative["totalTokens"] >= receipt_turn.receipt_counter["totalTokens"]
                ):
                    receipt_turn.receipt_counter = cumulative
                    if receipt_turn_id != current_turn_id and receipt_turn_id == boundary_turn:
                        advance_counter(receipt_turn)
                _add_token_usage(receipt_turn.total, usage)
                _add_token_usage(receipt_turn.models.setdefault(model, _empty_token_usage()), usage)
                if (
                    resume_owner
                    and receipt_turn_id == current_turn_id
                    and current_turn_id in started_turns
                    and (open_turns - {current_turn_id} or failed_turns)
                ):
                    # Matching thread totals account for turns left open or failed before resume.
                    if cumulative is not None and all(
                        cumulative[key] == sum(part.total[key] for part in turns.values())
                        for key in TOKEN_FIELDS.values()
                    ):
                        open_turns.intersection_update({current_turn_id})
                        closed_turns.difference_update(failed_turns - {current_turn_id})
                continue
            if event.get("type") != "event_msg" or payload.get("type") != "token_count":
                continue
            # Native rate-limit updates can carry no token usage.
            timestamp = _timestamp(event.get("timestamp"))
            in_window = (
                timestamp is not None
                and timestamp >= started_at
                and not past_scan_end(timestamp, current_turn_id)
            )
            if in_window and (owner_turn_id is None or current_turn_id == owner_turn_id):
                limit = _rate_limit_snapshot(payload.get("rate_limits"), timestamp)
                _retain_rate_limit(result.rate_limits, limit)
            if "info" in payload and payload["info"] is None:
                continue
            snapshot = _token_snapshot(payload)
            if timestamp is None or snapshot is None:
                warnings.add("token_record_invalid")
                continue
            reset = snapshot["totalTokens"] < previous["totalTokens"]
            if (
                reset
                and not after_compaction
                and current_turn_id is not None
                and in_window
                and (owner_turn_id is None or current_turn_id == owner_turn_id)
            ):
                turn.counter_regressed = True
                # A reconnect or a new turn can restart the cumulative counter.
                if previous_counter_turn == current_turn_id:
                    continue
            if reset:
                prefix_unclassified = 0
            missing_cache = _missing_cache_fields(payload)
            cache_writes_reported = "cacheWriteInputTokens" not in missing_cache
            baseline = _retain_cache_baseline(previous, snapshot, missing_cache)
            if baseline is None:
                if not past_scan_end(timestamp, current_turn_id):
                    warnings.add("token_breakdown_unavailable")
                continue
            # A compaction may reset counters or leave their cumulative baseline intact.
            # Only the first valid counter can start a new epoch.
            after_compaction = False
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
            if (
                in_window
                and boundary_turn is not None
                and not reset
                and (owner_turn_id is None or current_turn_id == owner_turn_id)
            ):
                turn.initial_counter = (
                    snapshot["totalTokens"],
                    current_model,
                    {key: snapshot[key] - delta[key] for key in TOKEN_FIELDS.values()},
                )
            previous = baseline
            boundary_turn = None
            if reset:
                turn.receipt_counter = None
                if turn.before_reset is None:
                    turn.before_reset = turn.counters.copy()
            previous_counter_turn = current_turn_id
            if reset and turn.exact_at_reconnect is not None:
                # The previous turn total covers only work before the reconnect.
                turn.counters = turn.exact_at_reconnect
                turn.has_turn_total = False
            turn.exact_at_reconnect = None
            if past_scan_end(timestamp, current_turn_id):
                continue
            if isinstance(current_turn_id, str):
                measured_turns.add(current_turn_id)
            if timestamp < started_at:
                response_counter_baseline = (snapshot["totalTokens"], timestamp)
                response_counter_records.clear()
                prefix_unclassified = _uncached_input(baseline)
                prefix_missing_cache = missing_cache
                continue
            if owner_turn_id is not None and current_turn_id != owner_turn_id:
                continue
            if completed_turn_id is not None and current_turn_id == completed_turn_id:
                completed_turn_measured = True
            result.tokens_updated_at = max(result.tokens_updated_at or timestamp, timestamp)
            delta["totalTokens"] = delta["inputTokens"] + delta["outputTokens"]
            if not turn.has_receipts:
                turn.models.setdefault(current_model, _empty_token_usage())
            if delta["totalTokens"] <= 0 and not refines_classification:
                continue
            cache_write_capacity = (
                _uncached_input(turn.total) + delta["inputTokens"]
                if refines_classification
                else delta["inputTokens"]
            )
            # Late cumulative cache details can classify an earlier legacy turn.
            previous_parts = []
            if (
                refines_classification
                and not turn.has_receipts
                and delta["cacheWriteInputTokens"] + delta["cachedInputTokens"]
                > cache_write_capacity
            ):
                previous_parts = [
                    (prior, model, usage)
                    for prior in turns.values()
                    if prior is not turn and not prior.has_receipts
                    for model, usage in prior.models.items()
                    if _uncached_input(usage)
                ]
            completed_capacity = sum(_uncached_input(usage) for _, _, usage in previous_parts)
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
                turn.ambiguous_cache = True
            for key in ("cacheWriteInputTokens", "cachedInputTokens"):
                current = min(delta[key], cache_write_capacity)
                completed = min(delta[key] - current, completed_capacity)
                if completed and turn.ambiguous_cache:
                    warnings.add("token_breakdown_unavailable")
                delta[key] = current
                cache_write_capacity -= current
                completed_capacity -= completed
                if completed:
                    if completed_capacity and len({model for _, model, _ in previous_parts}) > 1:
                        for prior, _, _ in previous_parts:
                            prior.ambiguous_model = True
                    for prior, _, usage in previous_parts:
                        classified = min(_uncached_input(usage), completed)
                        usage[key] += classified
                        prior.total[key] += classified
                        completed -= classified
                        if completed == 0:
                            break
            delta["reasoningOutputTokens"] = min(
                delta["reasoningOutputTokens"], delta["outputTokens"]
            )
            _add_token_usage(turn.counters, delta)
            if not turn.has_receipts:
                _add_token_usage(turn.total, delta)
                _add_token_usage(turn.models.setdefault(current_model, _empty_token_usage()), delta)

    # Settle in turn order. A delayed receipt can cover a later counter, but
    # cannot overlap usage after a counter restart.
    prior = None
    unmatched = _empty_token_usage()
    for turn in turns.values():
        if prior and turn.initial_counter and turn.initial_counter[0] < prior["totalTokens"]:
            # The prior receipt arrived after this counter. Restore the baseline
            # subtracted before we knew that this was the first count after a reset.
            _, model, baseline = turn.initial_counter
            _add_token_usage(turn.counters, baseline)
            if not turn.has_receipts:
                _add_token_usage(turn.total, baseline)
                _add_token_usage(turn.models[model], baseline)
            turn.counter_regressed = True
            unmatched = _empty_token_usage()
        prior = turn.receipt_counter
        if turn.before_reset is not None:
            for key in TOKEN_FIELDS.values():
                unmatched[key] = min(unmatched[key], turn.before_reset[key])
        if turn.has_receipts:
            _add_token_usage(unmatched, turn.total)
            remainder = _take_counter_delta(turn.counters, unmatched)
            if not turn.has_turn_total and remainder["totalTokens"]:
                warnings.add("token_receipts_incomplete")
                _add_token_usage(turn.total, remainder)
                _add_token_usage(turn.models.setdefault(None, _empty_token_usage()), remainder)
            # A known thread total already advanced the next counter's baseline.
            _take_counter_delta(turn.advanced, unmatched)
        else:
            if turn.ambiguous_cache:
                warnings.add("token_breakdown_unavailable")
            if unmatched["totalTokens"]:
                turn.total = _empty_token_usage()
                for model, usage in turn.models.items():
                    turn.models[model] = _take_counter_delta(usage, unmatched, warnings)
                    _add_token_usage(turn.total, turn.models[model])
            if turn.before_reset is not None:
                unmatched = _empty_token_usage()
        if turn.counter_regressed and not turn.has_receipts:
            warnings.add("token_counter_regressed")
        _add_token_usage(finished_total, turn.total)
        for model, usage in turn.models.items():
            _add_token_usage(finished_models.setdefault(model, _empty_token_usage()), usage)

    if any(turn.ambiguous_model and not turn.has_receipts for turn in turns.values()):
        finished_models = {None: finished_total}

    reconcile_receipt_counters()
    if (
        expected_response_tokens
        - response_baseline_tokens
        - sum(
            tokens
            for tokens, cumulative in excluded_response_tokens.values()
            if response_baseline_tokens < cumulative <= expected_response_tokens
        )
        > response_tokens
    ):
        if "token_record_incomplete" not in warnings:
            warnings.add("token_receipts_incomplete")
    if model_usage is not None:
        for model, usage in finished_models.items():
            _add_token_usage(model_usage.setdefault(model, _empty_token_usage()), usage)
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
    result.tokens = finished_total
    return result, parsed_events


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
    session_started_at: datetime | None,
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
        task_started_at = payload.get("started_at")
        return (
            type(task_started_at) in {int, float}
            and session_started_at is not None
            and task_started_at >= math.floor(session_started_at.timestamp())
        )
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
