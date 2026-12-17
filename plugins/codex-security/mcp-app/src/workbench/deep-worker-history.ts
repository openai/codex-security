import { isDeepStrictEqual } from "node:util";
import {
  findingCandidateId,
  parseCurrentFindings,
} from "../artifact-scan-draft";
import { isRecord } from "../record";

type Fields = Record<string, unknown>;
type Observation = {
  path: string;
  value: Fields;
  observedAtNs: string;
  digest: string;
};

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

// A partial checkpoint is additive. Only a complete, valid result can
// replace all earlier findings from its own attempt. Explicit rejections
// still close the named candidate, even during a partial review.
export function deadlineHistory(history: Observation[], warnings: string[]) {
  const selected = history.toSorted((a, b) =>
    Number(BigInt(a.observedAtNs) - BigInt(b.observedAtNs)),
  );
  const latest = selected.at(-1)!;
  let findings: Fields[] = [];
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
  let complete = false;
  for (const { value, path } of selected) {
    if (value.scanId !== latest.value.scanId)
      throw new Error("Worker evidence belongs to a different scan.");
    const invalid = "complete" in value && typeof value.complete !== "boolean";
    if (invalid)
      warnings.push(
        `Invalid complete marker in ${path}. Retained earlier review evidence.`,
      );
    complete = !invalid && value.complete !== false;
    const current = rows(value.findings);
    const raw = value.reviewState ?? value.coverage;
    const review = isRecord(raw) ? raw : {};
    if (
      complete &&
      Array.isArray(value.findings) &&
      current.length === value.findings.length &&
      current.every(validFinding)
    )
      findings = [];
    for (const finding of current) {
      if (!findings.some((previous) => isDeepStrictEqual(previous, finding)))
        findings.push(finding);
    }
    for (const row of rows(review.surfaces)) {
      if (
        row.candidateId &&
        ["rejected", "not_applicable"].includes(String(row.disposition))
      )
        findings = findings.filter(
          (item) => findingCandidateId(item) !== row.candidateId,
        );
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
  return {
    ...latest,
    value: { ...latest.value, findings, complete, reviewState } as Fields,
  };
}
