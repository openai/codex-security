"""Shared validation helpers for Codex Security workbench commands."""

from __future__ import annotations

import argparse
import json
import math
import re
import sqlite3
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

# Some plugin hosts launch Python with safe-path isolation enabled.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import finalize_scan_contract as finalizer
from workbench.usage_clocks import _CACHE_FIELDS, _counter_totals_match
from workbench_constants import optional_text as optional_text
from workbench_scan_usage import TOKEN_FIELDS, valid_account_rate_limit
from workbench_scan_usage import (
    _reject_nonstandard_json_number as reject_nonstandard_json_number,
)
from workbench_scan_usage import _timestamp as usage_timestamp
from workbench_target_state import _timestamp_ns

reject_non_finite_json = finalizer._reject_non_finite_json


def read_json_object(path: Path) -> dict[str, Any]:
    """Read a UTF-8 JSON object from path, raising SystemExit on read errors, malformed JSON, or another top-level type."""
    try:
        payload = json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=reject_non_finite_json,
        )
    except (OSError, ValueError) as exc:
        raise SystemExit(f"{path.name}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise SystemExit(f"{path.name}: expected a JSON object.")
    return payload


def javascript_utf8(value: str) -> bytes:
    """Match Node's UTF-8 encoding of UTF-16 strings without changing stored text."""
    return (
        value.encode("utf-16-le", errors="surrogatepass")
        .decode("utf-16-le", errors="replace")
        .encode("utf-8")
    )


def timestamp_key(value: str) -> datetime:
    return finalizer.parse_timestamp(value)


def require_uuid(value: str, label: str) -> str:
    """Return the standard hyphenated UUID text or raise SystemExit using label to identify the invalid argument."""
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise SystemExit(f"{label} must be a UUID.") from exc


def sqlite_busy(error: sqlite3.OperationalError) -> bool:
    return "locked" in str(error).lower() or "busy" in str(error).lower()


path_within_scope = finalizer.path_within_scope


def require_close_note(close_reason: str | None, note: str | None) -> None:
    """Require a note when closing a finding as a false positive or when declining a fix."""
    if note is None and close_reason == "false_positive":
        raise SystemExit("Explain why this finding is a false positive.")
    if note is None and close_reason == "wont_fix":
        raise SystemExit("Explain why this finding will not be fixed.")


def user_context_argument(args: argparse.Namespace) -> str | None:
    value = sys.stdin.read() if getattr(args, "user_context_stdin", False) else args.user_context
    return optional_text(value)


SCAN_USAGE_TOKEN_KEYS = tuple(TOKEN_FIELDS.values())


def _valid_legacy_scan_cost(cost: object) -> bool:
    token_keys = ("inputTokens", "cachedInputTokens", "cacheWriteInputTokens", "outputTokens")
    try:
        return (
            isinstance(cost, dict)
            and isinstance(cost.get("model"), str)
            and bool(cost["model"])
            and all(type(cost.get(key)) is int and cost[key] >= 0 for key in token_keys)
            and cost["cachedInputTokens"] + cost["cacheWriteInputTokens"] <= cost["inputTokens"]
            and type(cost.get("estimatedUsd")) in (int, float)
            and math.isfinite(cost["estimatedUsd"])
            and cost["estimatedUsd"] >= 0
        )
    except OverflowError:
        return False


def _valid_measured_scan_usage(usage: object) -> bool:
    if not isinstance(usage, dict):
        return False
    coverage = usage.get("coverage")
    thread_count = usage.get("threadCount")
    if (
        coverage not in ("complete", "partial", "unavailable")
        or usage.get("source") not in ("codex_rollout", "codex_runtime")
        or type(thread_count) is not int
        or thread_count < 0
    ):
        return False
    completion = usage.get("completion")
    if "completion" in usage and (
        not isinstance(completion, dict)
        or set(completion) != {"threadId", "turnId", "finalized"}
        or not isinstance(completion["threadId"], str)
        or not completion["threadId"]
        or not isinstance(completion["turnId"], str)
        or not completion["turnId"]
        or type(completion["finalized"]) is not bool
        or not completion["finalized"]
        and coverage == "complete"
    ):
        return False
    warnings = usage.get("warnings", [])
    if (
        not isinstance(warnings, list)
        or len(warnings) > 32
        or any(
            not isinstance(warning, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", warning) is None
            for warning in warnings
        )
        or len(set(warnings)) != len(warnings)
    ):
        return False
    if "accountRateLimits" in usage:
        limits = usage["accountRateLimits"]
        if not isinstance(limits, list) or not all(
            valid_account_rate_limit(limit) for limit in limits
        ):
            return False
    if coverage == "unavailable":
        return thread_count == 0 and set(usage).issubset(
            {"coverage", "source", "threadCount", "warnings", "completion", "accountRateLimits"}
        )

    allowed_keys = {
        "coverage",
        "coverageScope",
        "source",
        "threadCount",
        "missingThreadCount",
        "warnings",
        "completion",
        "byRole",
        "window",
        "observedAt",
        "tokensObservedAt",
        "tokensUpdatedAt",
        "accountRateLimits",
        "cacheWriteInputTokensReported",
        *SCAN_USAGE_TOKEN_KEYS,
    }
    if thread_count == 0 or not set(usage).issubset(allowed_keys):
        return False
    if "coverageScope" in usage:
        scope = usage["coverageScope"]
        if (
            not isinstance(scope, list)
            or any(not isinstance(identity, str) or not identity for identity in scope)
            or len(set(scope)) != len(scope)
        ):
            return False
    if (
        not all(type(usage.get(key)) is int and usage[key] >= 0 for key in SCAN_USAGE_TOKEN_KEYS)
        or usage["cachedInputTokens"] + usage["cacheWriteInputTokens"] > usage["inputTokens"]
        or "cacheWriteInputTokensReported" in usage
        and type(usage["cacheWriteInputTokensReported"]) is not bool
    ):
        return False
    missing = usage.get("missingThreadCount", 0)
    if type(missing) is not int or missing < 0:
        return False
    if coverage == "complete" and (
        any(warning != "cost_estimate_covers_earlier_usage" for warning in warnings) or missing
    ):
        return False
    if coverage == "partial" and not (warnings or missing):
        return False
    # Stored event times can have finer precision than Python 3.10 can parse.
    if "tokensUpdatedAt" in usage and _timestamp_ns(usage["tokensUpdatedAt"]) is None:
        return False
    for field in ("observedAt", "tokensObservedAt"):
        if field in usage and usage_timestamp(usage[field]) is None:
            return False
    if "window" in usage:
        window = usage["window"]
        if not isinstance(window, dict) or set(window) != {"startedAt", "endedAt"}:
            return False
        start, end = (usage_timestamp(window[key]) for key in ("startedAt", "endedAt"))
        if start is None or end is None or start > end:
            return False
    if "byRole" in usage:
        totals = _role_totals(usage["byRole"])
        if totals is None or any(usage[key] != total for key, total in totals.items()):
            return False
    return True


def _valid_write_counters(rows: Any, counts: dict[str, int], at: str, minimum: int = 0) -> bool:
    return (
        isinstance(rows, list)
        and len(rows) > 1
        and all(
            isinstance(row, dict)
            and row.keys() == {*_CACHE_FIELDS, "at"}
            and all(type(row[field]) is int and row[field] >= 0 for field in _CACHE_FIELDS)
            and row["inputTokens"] > 0
            and row["cachedInputTokens"] + row["cacheWriteInputTokens"] <= row["inputTokens"]
            and usage_timestamp(row["at"]) is not None
            and usage_timestamp(row["at"]) <= usage_timestamp(at)
            for row in rows
        )
        and _counter_totals_match(rows, counts, minimum=minimum)
    )


def _valid_rollout_counts(row: Any) -> bool:
    fields = set(TOKEN_FIELDS.values())
    return (
        isinstance(row, dict)
        and fields <= row.keys() <= fields | {"cacheWriteInputTokensReported"}
        and all(type(row[key]) is int and row[key] >= 0 for key in fields)
        and row.get("cacheWriteInputTokensReported", False) is False
        and row["inputTokens"] + row["outputTokens"] == row["totalTokens"]
        and row["cachedInputTokens"] + row["cacheWriteInputTokens"] <= row["inputTokens"]
    )


def _role_totals(roles: Any) -> dict[str, int] | None:
    keys = {*SCAN_USAGE_TOKEN_KEYS, "threadCount"}
    if not isinstance(roles, dict) or set(roles) != {"parent", "workers"}:
        return None
    if any(
        not isinstance(role, dict)
        or not keys.issubset(role)
        or not set(role).issubset({*keys, "cacheWriteInputTokensReported"})
        or any(type(role[key]) is not int or role[key] < 0 for key in keys)
        or "cacheWriteInputTokensReported" in role
        and type(role["cacheWriteInputTokensReported"]) is not bool
        for role in roles.values()
    ):
        return None
    return {key: sum(role[key] for role in roles.values()) for key in keys}


def parse_scan_cost(value: str | None) -> str | None:
    """Return compact JSON for valid measured usage or a legacy cost estimate.

    None means cost data was omitted. Invalid JSON, nonfinite numbers, or an
    unsupported cost record raise SystemExit.
    """
    if value is None:
        return None
    try:
        cost = json.loads(value, parse_constant=reject_nonstandard_json_number)
    except (TypeError, UnicodeError, ValueError) as exc:
        raise SystemExit("Scan cost must be a valid JSON object.") from exc
    return encode_scan_cost(cost, stored=False)


def encode_scan_cost(cost: Any, *, stored: bool = True) -> str:
    """Validate and encode a receipt. Only stored receipts carry merge metadata."""
    if isinstance(cost, dict) and "usage" in cost:
        allowed = {"usage", "cost"}
        if stored and "cost" in cost and usage_timestamp(cost.get("costObservedAt")) is not None:
            allowed.add("costObservedAt")
        if (
            stored
            and cost.get("tokenTimeMissing") is True
            and isinstance(cost["usage"], dict)
            and "observedAt" in cost["usage"]
            and "tokensObservedAt" not in cost["usage"]
        ):
            allowed.add("tokenTimeMissing")
        if (
            stored
            and cost.get("rolloutTokenTime") is True
            and isinstance(cost["usage"], dict)
            and cost["usage"].get("source") == "codex_runtime"
            and "tokensUpdatedAt" in cost["usage"]
        ):
            allowed.add("rolloutTokenTime")
        if stored and isinstance(cost["usage"], dict):
            usage = cost["usage"]
            keys = cost.get("tokenScope", usage.get("coverageScope"))
            scope = (
                {key for key in keys if isinstance(key, str)} if isinstance(keys, list) else set()
            )
            times = cost.get("rolloutTimes")
            if (
                isinstance(times, dict)
                and times
                and all(
                    isinstance(key, str)
                    and key.startswith("thread:")
                    and key in scope
                    and usage_timestamp(at) is not None
                    for key, at in times.items()
                )
                and max(times.values(), key=usage_timestamp) == usage.get("tokensUpdatedAt")
            ):
                allowed.add("rolloutTimes")
                counts = cost.get("rolloutCounts")
                if (
                    isinstance(counts, dict)
                    and times.keys() <= counts.keys()
                    and all(key in scope and key.startswith("thread:") for key in counts)
                    and all(_valid_rollout_counts(row) for row in counts.values())
                ):
                    allowed.add("rolloutCounts")
                    observed = cost.get("sdkObservedAt")
                    if (
                        isinstance(observed, dict)
                        and observed
                        and observed.keys() <= counts.keys()
                        and all(_timestamp_ns(at) is not None for at in observed.values())
                    ):
                        allowed.add("sdkObservedAt")
                        written = cost.get("sdkWriteObservedAt")
                        if (
                            isinstance(written, dict)
                            and written
                            and written.keys() <= observed.keys()
                            and all(
                                counts[key].get("cacheWriteInputTokensReported") is False
                                and counts[key]["cacheWriteInputTokens"] > 0
                                and _timestamp_ns(at) is not None
                                and _timestamp_ns(at) < _timestamp_ns(observed[key])
                                for key, at in written.items()
                            )
                        ):
                            allowed.add("sdkWriteObservedAt")
                    counters = cost.get("rolloutWriteCounters")
                    floors = cost.get("rolloutWriteFloors")
                    above_sum = set()
                    if isinstance(counters, dict) and counters and counters.keys() <= times.keys():
                        for key, rows in counters.items():
                            if _valid_write_counters(rows, counts[key], times[key]):
                                continue
                            # A saved minimum may exceed the reset sum only until a
                            # newer row supersedes it. Validate the floor itself below.
                            floor = floors.get(key) if isinstance(floors, dict) else None
                            if (
                                not isinstance(floor, dict)
                                or floor.get("writes") != counts[key]["cacheWriteInputTokens"]
                                or usage_timestamp(floor.get("at")) is None
                                or not _valid_write_counters(
                                    rows, counts[key], floor["at"], floor["writes"]
                                )
                            ):
                                break
                            above_sum.add(key)
                        else:
                            allowed.add("rolloutWriteCounters")
                    write_bounds = times
                    confirmations = cost.get("sdkConfirmations")
                    if (
                        isinstance(confirmations, dict)
                        and confirmations
                        and confirmations.keys() <= counts.keys()
                        and all(
                            usage_timestamp(at) is not None and times.get(key, at) == at
                            for key, at in confirmations.items()
                        )
                    ):
                        allowed.add("sdkConfirmations")
                        # A matching rollout can date a worker's writes even
                        # while a later parent time prevents read promotion.
                        write_bounds = {**times, **confirmations}
                    write_times = cost.get("rolloutWriteTimes")
                    if (
                        isinstance(write_times, dict)
                        and write_times
                        and write_times.keys() <= write_bounds.keys()
                        and all(
                            (
                                at is None
                                and counts[key].get("cacheWriteInputTokensReported") is False
                                and counts[key]["cacheWriteInputTokens"] > 0
                                and "sdkObservedAt" in allowed
                                and key in observed
                            )
                            or (
                                usage_timestamp(at) is not None
                                and (
                                    usage_timestamp(at) < usage_timestamp(write_bounds[key])
                                    or (key in above_sum and at == write_bounds[key])
                                )
                                and (
                                    counts[key].get("cacheWriteInputTokensReported") is not False
                                    or counts[key]["cacheWriteInputTokens"] > 0
                                )
                            )
                            for key, at in write_times.items()
                        )
                    ):
                        allowed.add("rolloutWriteTimes")

                        def valid_floor(key, row):
                            if key not in write_times or not isinstance(row, dict):
                                return False
                            later = row.get("later", [])
                            if not isinstance(later, list) or ("later" in row and not later):
                                return False
                            limit = counts[key]["cacheWriteInputTokens"]
                            upper = usage_timestamp(write_bounds[key])
                            lower = None
                            if write_times[key] is not None:
                                lower = usage_timestamp(write_times[key])
                                limit += 1
                            for item in [{k: v for k, v in row.items() if k != "later"}, *later]:
                                if (
                                    not isinstance(item, dict)
                                    or item.keys() != {"writes", "at"}
                                    or type(item["writes"]) is not int
                                    or not 0 < item["writes"] < limit
                                ):
                                    return False
                                at = usage_timestamp(item["at"])
                                if at is None or at > upper or (lower is not None and at < lower):
                                    return False
                                # Only the first minimum can coincide with a reset.
                                if at == lower and (
                                    key not in above_sum or item["writes"] != row["writes"]
                                ):
                                    return False
                                limit, lower = item["writes"], at
                            return True

                        if (
                            isinstance(floors, dict)
                            and floors
                            and all(valid_floor(key, row) for key, row in floors.items())
                        ):
                            allowed.add("rolloutWriteFloors")
                    cutoffs = cost.get("sdkCutoffs")
                    if (
                        isinstance(cutoffs, dict)
                        and cutoffs
                        and cutoffs.keys() <= counts.keys() - times.keys()
                        and all(
                            usage_timestamp(clocks) is not None
                            if isinstance(clocks, str)
                            else (
                                isinstance(clocks, dict)
                                and all(owner == worker or owner in times for owner in clocks)
                                and all(usage_timestamp(at) is not None for at in clocks.values())
                            )
                            for worker, clocks in cutoffs.items()
                        )
                    ):
                        allowed.add("sdkCutoffs")
            attempts = cost.get("tokenAttempts")
            if (
                isinstance(attempts, list)
                and attempts
                and usage.get("source") == "codex_runtime"
                and "tokensUpdatedAt" in usage
                and all(
                    isinstance(key, str) and key.startswith("worker-attempt:") and key in scope
                    for key in attempts
                )
                and len(set(attempts)) == len(attempts)
            ):
                allowed.add("tokenAttempts")
            if (
                "tokenScope" in cost
                and ("rolloutTimes" in allowed or "tokenAttempts" in allowed)
                and isinstance(keys, list)
                and len(keys) == len(scope)
                and all(keys)
            ):
                allowed.add("tokenScope")
        token_threads = cost.get("tokenThreadCount")
        if stored and type(token_threads) is int and token_threads > 0:
            allowed.add("tokenThreadCount")
        token_writes = cost.get("tokenWrites")
        if (
            stored
            and type(token_writes) is int
            and isinstance(cost["usage"], dict)
            and cost["usage"].get("cacheWriteInputTokensReported") is False
            and type(cost["usage"].get("cacheWriteInputTokens")) is int
            and 0 <= token_writes < cost["usage"]["cacheWriteInputTokens"]
        ):
            allowed.add("tokenWrites")
        if stored and "tokenRoles" in cost and isinstance(cost["usage"], dict):
            original = {**cost["usage"], "byRole": cost["tokenRoles"]}
            if "tokenWrites" in allowed:
                original["cacheWriteInputTokens"] = token_writes
            if token_threads is not None:
                original["threadCount"] = token_threads
            if _valid_measured_scan_usage(original):
                allowed.add("tokenRoles")
        if stored and "coverageRoles" in cost and isinstance(cost["usage"], dict):
            usage = cost["usage"]
            totals = _role_totals(cost["coverageRoles"])
            if (
                totals is not None
                and usage.get("cacheWriteInputTokensReported") is False
                and totals["threadCount"] == usage.get("threadCount")
                and totals["totalTokens"] == usage.get("totalTokens")
                and _valid_measured_scan_usage({**usage, **totals})
            ):
                allowed.add("coverageRoles")
        prices = cost.get("partialPrices")
        if (
            stored
            and isinstance(prices, list)
            and all(
                isinstance(row, dict)
                and set(row).issubset({"cost", "costObservedAt"})
                and _valid_legacy_scan_cost(row.get("cost"))
                and (
                    "costObservedAt" not in row
                    or usage_timestamp(row["costObservedAt"]) is not None
                )
                for row in prices
            )
        ):
            allowed.add("partialPrices")
        partial = cost.get("partialWrites")
        if (
            stored
            and isinstance(partial, list)
            and all(
                isinstance(row, dict)
                and set(row).issubset({*SCAN_USAGE_TOKEN_KEYS, "cost", "costObservedAt"})
                and all(
                    type(row.get(key)) is int and row[key] >= 0 for key in SCAN_USAGE_TOKEN_KEYS
                )
                and ("cost" not in row or _valid_legacy_scan_cost(row["cost"]))
                and (
                    "costObservedAt" not in row
                    or ("cost" in row and usage_timestamp(row["costObservedAt"]) is not None)
                )
                and row["cachedInputTokens"] + row["cacheWriteInputTokens"] <= row["inputTokens"]
                for row in partial
            )
        ):
            allowed.add("partialWrites")
        if stored and _valid_measured_scan_usage(cost.get("alternateUsage")):
            allowed.add("alternateUsage")
        if (
            stored
            and isinstance(cost["usage"], dict)
            and cost["usage"].get("cacheWriteInputTokensReported") is False
            and (
                cost.get("multiThreadAt") is None
                or _timestamp_ns(cost["multiThreadAt"]) is not None
            )
        ):
            allowed.add("multiThreadAt")
        if (
            not set(cost).issubset(allowed)
            or not _valid_measured_scan_usage(cost["usage"])
            or "cost" in cost
            and not _valid_legacy_scan_cost(cost["cost"])
        ):
            raise SystemExit("Scan cost includes invalid measured token usage.")
    elif not _valid_legacy_scan_cost(cost):
        raise SystemExit(
            "Scan cost must include a model, nonnegative token counts, and an estimated USD amount."
        )
    return json.dumps(cost, separators=(",", ":"), allow_nan=False)


def bounded_output_text(value: Any, maximum_bytes: int) -> str:
    """Return the prefix of the stringified value that fits in maximum_bytes of UTF-8 without splitting a character."""
    encoded = str(value).encode("utf-8")[:maximum_bytes]
    return encoded.decode("utf-8", errors="ignore")


def require_occurrence(connection: sqlite3.Connection, occurrence_id: str) -> sqlite3.Row:
    """Return the finding occurrence row or raise SystemExit if its ID is missing or unknown."""
    occurrence_id = optional_text(occurrence_id, maximum=256)
    if occurrence_id is None:
        raise SystemExit("occurrence-id is required.")
    row = connection.execute(
        "SELECT * FROM finding_occurrences WHERE id = ?", (occurrence_id,)
    ).fetchone()
    if row is None:
        raise SystemExit("Codex Security finding occurrence not found.")
    return row


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
