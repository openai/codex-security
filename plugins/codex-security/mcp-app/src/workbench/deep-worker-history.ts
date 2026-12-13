import { isDeepStrictEqual } from "node:util";
import {
  closesCandidate,
  findingCandidateId,
  parseCurrentFindings,
} from "../artifact-scan-draft";
import { isRecord } from "../record";

type Fields = Record<string, unknown>;

function validFinding(finding: Fields) {
  try {
    parseCurrentFindings([finding]);
    return true;
  } catch {
    return false;
  }
}

function rows(value: unknown): Fields[] {
  return Array.isArray(value) ? value.filter(isRecord) : [];
}

function sameTask(a: Fields, b: Fields) {
  return (
    !!(
      (a.id && a.id === b.id) ||
      (a.candidateId && a.candidateId === b.candidateId)
    ) || isDeepStrictEqual(a, b)
  );
}

export function deadlineHistory(
  drafts: { value: Fields; path: string }[],
  warnings: string[],
) {
  const scanId = drafts.at(-1)!.value.scanId;
  return drafts.map(({ value, path }) => {
    if (value.scanId !== scanId)
      throw new Error("Worker evidence belongs to a different scan.");
    const invalid = "complete" in value && typeof value.complete !== "boolean";
    if (invalid)
      warnings.push(
        `Invalid complete marker in ${path}. Retained earlier review evidence.`,
      );
    const raw = value.reviewState ?? value.coverage;
    const review = isRecord(raw) ? raw : {};
    return {
      complete: !invalid && value.complete !== false,
      review,
      updates: rows(review.surfaces),
      findings: value.findings,
    };
  });
}

// A partial checkpoint is additive. Only a complete, valid result can
// replace all earlier findings from its own attempt. Explicit rejections
// still close the named candidate, even during a partial review.
export function readWorkerDraft(
  payload: Fields,
  history: ReturnType<typeof deadlineHistory> | undefined,
  prepare: (review: Fields, paths?: Map<string, string>) => Fields | undefined,
) {
  if (!history) {
    const raw =
      "reviewState" in payload ? payload.reviewState : payload.coverage;
    if (
      !Array.isArray(payload.findings) ||
      !payload.findings.every(isRecord) ||
      !isRecord(raw)
    )
      return;
    const review = prepare(raw);
    if (review)
      return { findings: payload.findings, complete: payload.complete, review };
    return;
  }
  const surfaces: Fields[] = [],
    deferred: Fields[] = [],
    resolvedDeferred: Fields[] = [];
  const reviewState: Fields = {
    surfaces,
    deferred,
    resolvedDeferred,
    openQuestions: [],
    explicitExclusions: [],
  };
  for (const { complete, review, updates } of history) {
    for (const row of updates) {
      const previous = surfaces.findIndex(
        (item) => item.id === row.id && item.candidateId === row.candidateId,
      );
      if (previous < 0) surfaces.push(row);
      else surfaces[previous] = row;
    }
    for (const row of rows(review.deferred)) {
      const closed = resolvedDeferred.findIndex((item) => sameTask(item, row));
      if (closed >= 0) resolvedDeferred.splice(closed, 1);
      const previous = deferred.findIndex((item) => sameTask(item, row));
      if (previous < 0) deferred.push(row);
      else deferred[previous] = row;
    }
    if (complete)
      for (const row of rows(review.resolvedDeferred)) {
        const index = deferred.findIndex((item) => sameTask(item, row));
        if (index >= 0) deferred.splice(index, 1);
        if (!resolvedDeferred.some((item) => sameTask(item, row)))
          resolvedDeferred.push(row);
      }
    for (const field of ["openQuestions", "explicitExclusions"]) {
      const previous = reviewState[field] as unknown[];
      const items = review[field];
      if (Array.isArray(items))
        for (const item of items)
          if (!previous.some((value) => isDeepStrictEqual(value, item)))
            previous.push(item);
    }
  }
  const prepared = prepare(reviewState);
  if (!prepared) return;
  const verified = prepared.surfaces as Fields[];
  // Apply findings in chronological order. A later report can reopen a
  // candidate, and a rejected surface with a missing receipt cannot close it.
  let findings: Fields[] = [];
  for (const { complete, findings: reported, updates } of history) {
    const current = rows(reported);
    if (
      complete &&
      Array.isArray(reported) &&
      current.length === reported.length &&
      current.every(validFinding)
    )
      findings = [];
    for (const finding of current) {
      if (!findings.some((previous) => isDeepStrictEqual(previous, finding)))
        findings.push(finding);
    }
    for (const row of updates) {
      if (!row.candidateId || !closesCandidate(row)) continue;
      const remaining = findings.filter(
        (item) => findingCandidateId(item) !== row.candidateId,
      );
      if (remaining.length === findings.length) continue;
      const i = surfaces.indexOf(row);
      // A superseded rejection must stand on its own receipts without
      // reserving any paths in the projected review.
      const checked =
        i >= 0
          ? verified[i]
          : rows(prepare({ surfaces: [row] }, new Map())?.surfaces)[0];
      if (checked && closesCandidate(checked)) findings = remaining;
    }
  }
  return { findings, complete: history.at(-1)!.complete, review: prepared };
}
