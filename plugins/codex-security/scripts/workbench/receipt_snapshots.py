"""Match worker token snapshots with response receipts."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Mapping


def _missing_cache_fields(payload: Mapping[str, Any]) -> set[str]:
    usage = payload["info"]["total_token_usage"]
    missing: set[str] = set()
    if "cached_input_tokens" not in usage:
        missing.add("cachedInputTokens")
    if "cache_write_input_tokens" not in usage and "cache_write_tokens" not in usage:
        missing.add("cacheWriteInputTokens")
    return missing


def _missing_snapshot_fields(payload: Mapping[str, Any]) -> set[str]:
    missing = _missing_cache_fields(payload)
    if "reasoning_output_tokens" not in payload["info"]["total_token_usage"]:
        missing.add("reasoningOutputTokens")
    return missing


def _uncached_input(usage: dict[str, int]) -> int:
    return usage["inputTokens"] - usage["cachedInputTokens"] - usage["cacheWriteInputTokens"]


def _same_token_totals(left: Mapping[str, int], right: Mapping[str, int]) -> bool:
    return (
        left["inputTokens"] == right["inputTokens"]
        and left["outputTokens"] == right["outputTokens"]
    )


@dataclass
class _CacheLimits:
    """Bounds on the counts that a single thread’s receipts can explain."""

    reads: int = 0
    writes: int = 0
    combined: int = 0
    reads_missing: bool = False
    known_reads: int = 0
    known_writes: int = 0
    known_reasoning: int = 0
    unclassified_outputs: int = 0
    inputs: int = 0
    outputs: int = 0
    read_limit: tuple[int, int, int] | None = None

    def for_receipt(
        self,
        prior: _CacheLimits | None,
        thread: dict[str, int] | None,
        usage: dict[str, int],
        reads_missing: bool,
        reasoning_missing: bool,
        warnings: set[str],
        previous: dict[str, int],
    ) -> _CacheLimits | None:
        limits = self.before_receipt(prior, thread, usage)
        self.add(usage, reads_missing, reasoning_missing)
        if limits is None:
            return None
        limits.add(usage, reads_missing, reasoning_missing)
        if thread is not None:
            if limits.exceeded(thread):
                warnings.add("token_breakdown_unavailable")
            else:
                limits.confirm(thread, previous)
        return limits

    def before_receipt(
        self,
        prior: _CacheLimits | None,
        thread: dict[str, int] | None,
        usage: dict[str, int],
    ) -> _CacheLimits | None:
        # Keep provisional bounds during a gap. The next thread report
        # must confirm both totals before we can use those bounds.
        if thread is None:
            return prior or _CacheLimits()
        inputs = thread["inputTokens"] - usage["inputTokens"]
        outputs = thread["outputTokens"] - usage["outputTokens"]
        if inputs < 0 or outputs < 0:
            return None
        # A new turn resets the turn totals, but the worker thread can
        # continue. Compare its own counters across the gap.
        if prior and (inputs, outputs) == (prior.inputs, prior.outputs):
            return prior
        # A reset can rule out the preceding turn while confirming
        # every receipt in this one. Keep their known counts separate.
        if (inputs, outputs) == (self.inputs, self.outputs):
            return replace(self)
        return _CacheLimits(
            inputs=inputs,
            outputs=outputs,
            reads=inputs,
            writes=inputs,
            combined=inputs,
            unclassified_outputs=outputs,
        )

    def add(self, usage: dict[str, int], reads_missing: bool, reasoning_missing: bool) -> None:
        self.inputs += usage["inputTokens"]
        self.outputs += usage["outputTokens"]
        self.known_reads += usage["cachedInputTokens"]
        self.known_writes += usage["cacheWriteInputTokens"]
        self.known_reasoning += usage["reasoningOutputTokens"]
        if reasoning_missing:
            self.unclassified_outputs += usage["outputTokens"]
        # A delayed count can use free input only from responses that omitted it.
        writes_missing = usage.get("cacheWriteInputTokensReported") is False
        self.reads_missing |= reads_missing
        free = _uncached_input(usage)
        self.reads += usage["cachedInputTokens"] + (free if reads_missing else 0)
        self.writes += usage["cacheWriteInputTokens"] + (free if writes_missing else 0)
        # Reads and writes can draw on the same missing input only once.
        self.combined += usage["inputTokens"] - (0 if reads_missing or writes_missing else free)

    def include_late(
        self, turn: _CacheLimits, delta: _CacheLimits, prior: _CacheLimits | None
    ) -> None:
        """Only reuse the previous thread's bounds if both remaining totals match."""
        inputs = self.inputs - turn.inputs - delta.inputs
        outputs = self.outputs - turn.outputs - delta.outputs
        if inputs < 0 or outputs < 0:
            return
        if prior is None or (inputs, outputs) != (prior.inputs, prior.outputs):
            prior = _CacheLimits(
                reads=inputs, writes=inputs, combined=inputs, unclassified_outputs=outputs
            )
        self.known_reads = max(
            self.known_reads, prior.known_reads + turn.known_reads + delta.known_reads
        )
        self.known_writes = max(
            self.known_writes, prior.known_writes + turn.known_writes + delta.known_writes
        )
        self.known_reasoning = max(
            self.known_reasoning,
            prior.known_reasoning + turn.known_reasoning + delta.known_reasoning,
        )
        # Closing the gap also narrows the last thread report. Receipts
        # after that report cannot account for reads at its earlier total.
        corrected = prior.reads + turn.reads + delta.reads
        if self.read_limit is not None and corrected < self.reads:
            at_inputs, at_outputs, limit = self.read_limit
            later_reads = self.reads - limit
            self.read_limit = (at_inputs, at_outputs, max(0, corrected - later_reads))
        self.reads = min(self.reads, corrected)
        self.writes = min(self.writes, prior.writes + turn.writes + delta.writes)
        self.combined = min(self.combined, prior.combined + turn.combined + delta.combined)
        self.unclassified_outputs = min(
            self.unclassified_outputs,
            prior.unclassified_outputs + turn.unclassified_outputs + delta.unclassified_outputs,
        )

    def confirm(self, thread: dict[str, int], previous: dict[str, int] | None = None) -> None:
        # A complete subtotal closes earlier gaps. Only later responses
        # can add capacity. A partial write report sets just a lower bound.
        if "reasoningOutputTokens" in thread:
            self.known_reasoning = max(self.known_reasoning, thread["reasoningOutputTokens"])
            self.unclassified_outputs = 0
        if "cachedInputTokens" in thread:
            self.known_reads = max(self.known_reads, thread["cachedInputTokens"])
            self.reads = self.known_reads
        self.known_writes = max(self.known_writes, thread["cacheWriteInputTokens"])
        if thread.get("cacheWriteInputTokensReported") is not False:
            self.writes = self.known_writes
        # Later receipts cannot spend this response's input a second time.
        self.reads = min(self.reads, self.combined - self.known_writes)
        self.writes = min(self.writes, self.combined - self.known_reads)
        self.combined = min(self.combined, self.reads + self.writes)

        # A later report can narrow a pending snapshot's read limit.
        # Inputs received after that snapshot cannot increase it.
        if (
            previous is not None
            and self.read_limit is not None
            and self.read_limit[:2] == (previous["inputTokens"], previous["outputTokens"])
        ):
            inputs, outputs, limit = self.read_limit
            self.read_limit = (inputs, outputs, min(limit, self.reads))
        else:
            self.read_limit = (self.inputs, self.outputs, self.reads)

    def fits_earlier_reads(self, previous: dict[str, int]) -> bool:
        # A later response that omits reads cannot explain reads already
        # present in a copy of the parent at the earlier thread total.
        if self.read_limit is not None:
            inputs, outputs, limit = self.read_limit
            if previous["inputTokens"] <= inputs and previous["outputTokens"] <= outputs:
                return previous["cachedInputTokens"] <= min(limit, self.reads)
        return previous["cachedInputTokens"] <= self.reads

    def fits_reasoning(self, count: int, thread: dict[str, int] | None) -> bool:
        # Only an omitted thread count can be filled from a snapshot.
        if thread is not None and thread.get("reasoningOutputTokens", count) != count:
            return False
        return self.known_reasoning <= count <= self.known_reasoning + self.unclassified_outputs

    def fits_cache(self, report: dict[str, int], thread: dict[str, int] | None) -> bool:
        # A sparse report must leave room for both the individual receipts
        # and any counts confirmed by the thread at this exact total.
        min_reads, min_writes = self.known_reads, self.known_writes
        if thread is not None:
            if "cachedInputTokens" in thread:
                min_reads = thread["cachedInputTokens"]
                if (
                    min_reads < self.known_reads
                    or report.get("cachedInputTokens", min_reads) != min_reads
                ):
                    return False
            thread_writes = thread["cacheWriteInputTokens"]
            if (
                thread.get("cacheWriteInputTokensReported") is not False
                and report.get("cacheWriteInputTokens", thread_writes) != thread_writes
            ):
                return False
            min_writes = max(min_writes, thread_writes)
        reads = report.get("cachedInputTokens", min_reads)
        writes = report.get("cacheWriteInputTokens", min_writes)
        return (
            min_reads <= reads <= self.reads
            and min_writes <= writes <= self.writes
            and reads + writes <= self.combined
        )

    def exceeded(self, thread: dict[str, int]) -> bool:
        reads = thread.get("cachedInputTokens", 0)
        writes = thread.get("cacheWriteInputTokens", 0)
        return reads > self.reads or writes > self.writes or reads + writes > self.combined


def _worker_receipt(
    usage: dict[str, int], period: dict[str, int], thread: dict[str, int], thread_reads: int | None
) -> dict[str, int]:
    # Fill gaps in either candidate from the matching thread total. Keep
    # the receipt unchanged for billing, even when an earlier one was sparse.
    comparison = usage.copy()
    if thread_reads is not None:
        comparison["cachedInputTokens"] = max(
            usage["cachedInputTokens"], thread_reads - period["cachedInputTokens"]
        )
    if (
        usage.get("cacheWriteInputTokensReported") is False
        or period.get("cacheWriteInputTokensReported") is False
    ):
        comparison["cacheWriteInputTokens"] = max(
            usage["cacheWriteInputTokens"],
            thread["cacheWriteInputTokens"] - period["cacheWriteInputTokens"],
        )
        if thread.get("cacheWriteInputTokensReported") is not False:
            comparison.pop("cacheWriteInputTokensReported", None)
    return comparison


def _with_receipt_details(
    snapshot: dict[str, int], missing: set[str], receipts: dict[str, int]
) -> tuple[dict[str, int] | None, set[str]]:
    # Explicit zeros belong to the snapshot. Fill only omitted counters
    # and check that reads and writes still fit in the same input total.
    available = missing
    if receipts.get("cacheWriteInputTokensReported") is False:
        available = missing - {"cacheWriteInputTokens"}
    completed = {**snapshot, **{key: receipts[key] for key in available}}
    if "cacheWriteInputTokens" in missing and "cacheWriteInputTokens" not in available:
        # A partial total still includes previously reported writes.
        completed["cacheWriteInputTokens"] = max(
            snapshot["cacheWriteInputTokens"], receipts["cacheWriteInputTokens"]
        )
    if _uncached_input(completed) < 0:
        return None, set()
    if "cacheWriteInputTokens" in available:
        completed.pop("cacheWriteInputTokensReported", None)
    return completed, missing - available


def _repeat_worker_snapshot(
    snapshot: dict[str, int],
    missing: set[str],
    previous: dict[str, int],
    previous_missing: set[str],
) -> None:
    """Fill sparse repeats only with fields reported at this exact worker total."""
    if not _same_token_totals(snapshot, previous):
        return
    reported = missing - previous_missing
    for key in reported:
        snapshot[key] = previous[key]
    if "cacheWriteInputTokens" in reported:
        snapshot.pop("cacheWriteInputTokensReported", None)
    missing -= reported


def _reported_thread(
    usage: dict[str, int] | None, payload: Mapping[str, Any]
) -> dict[str, int] | None:
    """Only explicit thread counts can contradict a worker snapshot."""
    if usage is None:
        return None
    reported = usage.copy()
    for key, field in (
        ("cached_input_tokens", "cachedInputTokens"),
        ("reasoning_output_tokens", "reasoningOutputTokens"),
    ):
        if key not in payload["thread_token_usage"]:
            reported.pop(field)
    return reported


def _missing_thread_fields(report: dict[str, int]) -> set[str]:
    missing = {"cachedInputTokens", "reasoningOutputTokens"} - report.keys()
    if report.get("cacheWriteInputTokensReported") is False:
        missing.add("cacheWriteInputTokens")
    return missing


class _LateResponses:
    """Keep a completed turn's responses separate until the current turn confirms them."""

    def __init__(self, prior: _CacheLimits | None = None) -> None:
        self.prior = replace(prior) if prior else None
        self.gap: tuple[int, int] | None = None
        self.pending = _CacheLimits()
        self.report: dict[str, int] | None = None
        self.partial = False

    def add(self, usage: dict[str, int], payload: Mapping[str, Any]) -> None:
        fields = payload["usage"]
        self.pending.add(
            usage, "cached_input_tokens" not in fields, "reasoning_output_tokens" not in fields
        )
        self.partial |= usage.get("cacheWriteInputTokensReported") is False

    def reconcile(
        self,
        baseline: dict[str, int],
        limits: _CacheLimits | None,
        turn: _CacheLimits,
        waiting: tuple[dict[str, int], set[str]] | None = None,
    ) -> dict[str, int]:
        report, delta = self.report, self.pending
        if (
            report is None
            or not (delta.inputs or delta.outputs)
            or self.gap != (delta.inputs, delta.outputs)
        ):
            return baseline

        # A matching report can precede the delayed receipt. Use the worker's
        # latest breakdown, including any corrections made while waiting.
        counts = {
            "cachedInputTokens": baseline["cachedInputTokens"] + delta.known_reads,
            "cacheWriteInputTokens": baseline["cacheWriteInputTokens"] + delta.known_writes,
            "reasoningOutputTokens": baseline["reasoningOutputTokens"] + delta.known_reasoning,
        }
        if self.partial or baseline.get("cacheWriteInputTokensReported") is False:
            counts["cacheWriteInputTokensReported"] = False
        # Only thread limits span turns. Keep the active turn's bounds intact.
        if limits is not None:
            limits.include_late(turn, delta, self.prior)
            # Missing fields in a later response leave earlier confirmed
            # counts in place. An explicit correction still takes precedence.
            counts["cachedInputTokens"] = max(counts["cachedInputTokens"], limits.known_reads)
            counts["reasoningOutputTokens"] = max(
                counts["reasoningOutputTokens"], limits.known_reasoning
            )
        self.pending = _CacheLimits()
        self.partial = False
        self.gap = None
        thread = {"cachedInputTokens": 0, "reasoningOutputTokens": 0, **report}
        filled, _ = _with_receipt_details(thread, _missing_thread_fields(report), counts)
        baseline = filled or thread
        if waiting and _same_token_totals(waiting[0], baseline):
            # The next response advances past this snapshot. Apply its
            # explicit counts as soon as the delayed receipt explains it.
            matched, _ = _match_thread_snapshot(*waiting, baseline, report, limits)
            if matched is not None:
                return matched
        return baseline

    def advance(
        self,
        baseline: dict[str, int],
        report: dict[str, int] | None,
        receipt: dict[str, int],
        limits: _CacheLimits | None,
        turn: _CacheLimits,
        fill_gaps: bool,
        reads_missing: bool,
        fields: Mapping[str, Any] | None = None,
    ) -> dict[str, int]:
        if report is None:
            # An omitted total doesn't close the gap. Include newer receipts
            # in the counters that the earlier report actually supplied.
            if self.report is not None and self.gap is not None:
                flag = "cacheWriteInputTokensReported"
                carried = {
                    key: value + receipt[key] for key, value in self.report.items() if key != flag
                }
                if self.report.get(flag) is False or receipt.get(flag) is False:
                    carried[flag] = False
                if fields is not None:
                    if "cached_input_tokens" not in fields:
                        carried.pop("cachedInputTokens", None)
                    if "reasoning_output_tokens" not in fields:
                        carried.pop("reasoningOutputTokens", None)
                self.report = carried
            return baseline
        self.report = report
        self.gap = (
            report["inputTokens"] - baseline["inputTokens"],
            report["outputTokens"] - baseline["outputTokens"],
        )
        baseline = self.reconcile(baseline, limits, turn)
        if not _same_token_totals(baseline, report):
            return baseline
        self.gap = None
        if self.pending.inputs or self.pending.outputs:
            self.pending = _CacheLimits()
            self.partial = False
        if fill_gaps:
            if reads_missing and "cachedInputTokens" in report:
                baseline["cachedInputTokens"] = report["cachedInputTokens"]
            if report.get("cacheWriteInputTokensReported") is not False:
                baseline["cacheWriteInputTokens"] = report["cacheWriteInputTokens"]
                baseline.pop("cacheWriteInputTokensReported", None)
        return baseline


def _updated_reset(
    prior: tuple[dict[str, int], set[str]] | None,
    reset: bool,
    parent_replay: bool,
    snapshot: dict[str, int],
    missing: set[str],
) -> tuple[dict[str, int], set[str]] | None:
    if reset:
        return snapshot, missing
    if prior is None or parent_replay:
        return prior
    if not _same_token_totals(prior[0], snapshot):
        return None
    # A worker can repeat or refine a reset before the parent replays.
    counts, absent = snapshot.copy(), missing.copy()
    _repeat_worker_snapshot(counts, absent, *prior)
    return counts, absent


def _replayed_reset(
    reset: tuple[dict[str, int], set[str]] | None,
    parent_replay: bool,
    receipts: dict[str, int],
) -> tuple[dict[str, int], set[str]] | None:
    # A copy of the parent can match the worker's totals and still erase
    # known writes. Check the reset against the worker's own receipts.
    if reset is None or not parent_replay:
        return None
    return reset if _same_token_totals(reset[0], receipts) else None


def _match_thread_snapshot(
    snapshot: dict[str, int],
    missing: set[str],
    baseline: dict[str, int],
    thread: dict[str, int] | None,
    limits: _CacheLimits | None,
    previous: dict[str, int] | None = None,
) -> tuple[dict[str, int] | None, set[str]]:
    if (
        thread is None
        and previous is not None
        and limits is not None
        and (limits.inputs, limits.outputs) == (snapshot["inputTokens"], snapshot["outputTokens"])
    ):
        # An omitted thread total does not let a copied parent snapshot
        # erase writes or reads that the worker has already confirmed.
        baseline = baseline.copy()
        if (
            "cachedInputTokens" in missing
            and limits.reads_missing
            and previous["inputTokens"] <= snapshot["inputTokens"]
            and previous["outputTokens"] <= snapshot["outputTokens"]
            and limits.fits_earlier_reads(previous)
        ):
            baseline["cachedInputTokens"] = max(
                baseline["cachedInputTokens"], previous["cachedInputTokens"]
            )
        baseline["cachedInputTokens"] = max(baseline["cachedInputTokens"], limits.known_reads)
        baseline["cacheWriteInputTokens"] = max(
            baseline["cacheWriteInputTokens"], limits.known_writes
        )
        return _match_snapshot_details(snapshot, missing, baseline, None, limits)
    if limits is None or thread is None or not _same_token_totals(thread, snapshot):
        return _with_receipt_details(snapshot, missing, baseline)
    # A response can omit details that the thread already confirmed. Keep
    # those counts when filling a gap or rejecting a replay from the parent.
    baseline = baseline.copy()
    for field in ("reasoningOutputTokens", "cachedInputTokens"):
        if field in thread:
            baseline[field] = thread[field]
    partial = thread.get("cacheWriteInputTokensReported") is False
    if "cachedInputTokens" not in thread:
        baseline["cachedInputTokens"] = max(baseline["cachedInputTokens"], limits.known_reads)
    if partial:
        minimum = max(limits.known_writes, thread["cacheWriteInputTokens"])
        baseline["cacheWriteInputTokens"] = max(baseline["cacheWriteInputTokens"], minimum)
        baseline["cacheWriteInputTokensReported"] = False
    else:
        baseline["cacheWriteInputTokens"] = thread["cacheWriteInputTokens"]
        baseline.pop("cacheWriteInputTokensReported", None)
    # Discard inferred parent counts when the worker's own reports rule them out.
    if limits.exceeded(baseline):
        if "cachedInputTokens" not in thread:
            baseline["cachedInputTokens"] = limits.known_reads
        if partial:
            baseline["cacheWriteInputTokens"] = minimum
    return _match_snapshot_details(snapshot, missing, baseline, thread, limits)


def _match_snapshot_details(
    snapshot: dict[str, int],
    missing: set[str],
    baseline: dict[str, int],
    thread: dict[str, int] | None,
    limits: _CacheLimits,
) -> tuple[dict[str, int] | None, set[str]]:
    # Check reasoning independently even when the thread total was omitted.
    if not limits.fits_reasoning(baseline["reasoningOutputTokens"], thread):
        baseline["reasoningOutputTokens"] = limits.known_reasoning
    if not limits.fits_reasoning(snapshot["reasoningOutputTokens"], thread):
        missing = missing | {"reasoningOutputTokens"}
    # Reads and writes share the same input tokens. If the pair cannot fit,
    # use the worker's counts for both fields.
    filled, remaining = _with_receipt_details(snapshot, missing, baseline)
    if filled is None or not limits.fits_cache(filled, thread):
        missing = missing | {"cachedInputTokens", "cacheWriteInputTokens"}
        snapshot = {**snapshot, "cachedInputTokens": 0, "cacheWriteInputTokens": 0}
        return _with_receipt_details(snapshot, missing, baseline)
    return filled, remaining


def _refines_classification(
    baseline: dict[str, int],
    previous: dict[str, int],
    missing: set[str],
    previous_missing: set[str],
) -> bool:
    """A repeated total can fill missing cache counts without adding tokens."""
    return (
        baseline["inputTokens"] >= previous["inputTokens"]
        and baseline["outputTokens"] >= previous["outputTokens"]
        and baseline["cachedInputTokens"] >= previous["cachedInputTokens"]
        and baseline["cacheWriteInputTokens"] >= previous["cacheWriteInputTokens"]
        and (
            ("cacheWriteInputTokens" in previous_missing and "cacheWriteInputTokens" not in missing)
            or baseline["cachedInputTokens"] > previous["cachedInputTokens"]
            or baseline["cacheWriteInputTokens"] > previous["cacheWriteInputTokens"]
        )
    )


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


def _reset_thread_usage(
    thread: dict[str, int],
    missing: set[str],
    receipts: dict[str, int],
    raw: dict[str, int],
    limits: _CacheLimits,
    matched: dict[str, int],
) -> dict[str, int] | None:
    # Even a partial thread total sets a lower bound on known writes.
    if limits.exceeded(thread):
        return None

    def fill(candidate: dict[str, int]) -> dict[str, int] | None:
        result, _ = _with_receipt_details(thread, missing, candidate)
        if result is None or result["cacheWriteInputTokens"] < thread["cacheWriteInputTokens"]:
            return None
        return None if limits.exceeded(result) else result

    # An output count matched at this exact total is independent of the
    # snapshot's cache fields. Do not borrow it from an earlier total.
    if "reasoningOutputTokens" in matched:
        receipts = {**receipts, "reasoningOutputTokens": matched["reasoningOutputTokens"]}
        raw = {**raw, "reasoningOutputTokens": matched["reasoningOutputTokens"]}
    # Pair a matching subtotal with the other count confirmed by the thread.
    # An earlier snapshot may belong to the period before the reset.
    if "cachedInputTokens" in matched and "cacheWriteInputTokens" not in missing:
        result = fill({**receipts, "cachedInputTokens": matched["cachedInputTokens"]})
        if result is not None:
            return result
    if "cacheWriteInputTokens" in matched and "cachedInputTokens" not in missing:
        exact = {**receipts, "cacheWriteInputTokens": matched["cacheWriteInputTokens"]}
        exact.pop("cacheWriteInputTokensReported", None)
        result = fill(exact)
        if result is not None:
            return result
    result = fill(receipts)
    if result is not None:
        return result
    # A snapshot at a smaller total may belong to the previous period.
    # Retry with the raw receipts and just the fields at this thread total.
    if matched:
        candidate = {**raw, **matched}
        if "cacheWriteInputTokens" in matched:
            candidate.pop("cacheWriteInputTokensReported", None)
        result = fill(candidate)
        if result is not None:
            return result
    return fill(raw)


def _record_reset_snapshot(
    snapshot: dict[str, int],
    missing: set[str],
    receipts: dict[str, int],
    snapshots: dict[tuple[int, int], list[dict[str, int]]],
    *,
    repeated: bool,
    raw: dict[str, int],
    limits: _CacheLimits,
) -> None:
    if snapshot["totalTokens"] < receipts["totalTokens"]:
        return
    # The continuing counter ignores a lower repeat. It can still match
    # the receipts since a reset, even at the same input and output totals.
    if repeated:
        if not _same_token_totals(snapshot, raw):
            return
        # An omitted field also sums to zero, but cannot confirm a zero
        # from the parent in place of the worker's known reads or writes.
        for key, omitted in (
            ("cachedInputTokens", limits.reads_missing),
            ("cacheWriteInputTokens", raw.get("cacheWriteInputTokensReported") is False),
        ):
            if key not in missing and snapshot[key] != raw[key]:
                return
            if omitted and raw[key] == 0:
                missing = missing | {key}
    # A sparse repeat fills only the fields it reports.
    details = {
        key: snapshot[key]
        for key in ("cachedInputTokens", "cacheWriteInputTokens", "reasoningOutputTokens")
        if key not in missing
    }
    if details:
        pair = snapshot["inputTokens"], snapshot["outputTokens"]
        snapshots.setdefault(pair, []).append(details)
        _match_reset_snapshot(receipts, snapshots, limits)


def _match_reset_snapshot(
    receipts: dict[str, int],
    reset_snapshots: dict[tuple[int, int], list[dict[str, int]]],
    limits: _CacheLimits,
    thread: dict[str, int] | None = None,
) -> dict[str, int]:
    # The continuing counter may already exceed this snapshot. Match
    # the receipts since the possible reset by input and output instead.
    pair = receipts["inputTokens"], receipts["outputTokens"]
    matched: dict[str, int] = {}
    # Apply reports in order, just as when the receipt arrives first. A
    # replay that exceeds the limits must not erase an earlier valid report.
    if thread is not None and not _same_token_totals(thread, receipts):
        thread = None
    for details in reset_snapshots.pop(pair, []):
        # Only now do we know how many responses omitted reasoning.
        # A valid output count is independent of the cache breakdown.
        if "reasoningOutputTokens" in details:
            reasoning = details.pop("reasoningOutputTokens")
            if limits.fits_reasoning(reasoning, thread):
                matched["reasoningOutputTokens"] = receipts["reasoningOutputTokens"] = reasoning
        if not limits.fits_cache(details, thread):
            continue
        matched.update(details)
        if limits.exceeded({**receipts, **details}):
            continue
        receipts.update(details)
        if "cacheWriteInputTokens" in details:
            receipts.pop("cacheWriteInputTokensReported", None)
    return matched
