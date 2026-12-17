import { isDeepStrictEqual } from "node:util";
import {
  closesCandidate,
  findingCandidateId,
  parseCurrentFindings,
  normalizeSurfaces,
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

// A raw checkpoint may predate the writer's ID assignment. Use its
// normalization for repeated IDs, where links refer to the first occurrence.
function surfaceIds(surfaces: Fields[]): Fields[] {
  const normalized = normalizeSurfaces(surfaces);
  // Only adopt IDs. Invalid receipt references still need to be checked.
  return surfaces.map((row, index) => ({ ...row, id: normalized[index]!.id }));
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
      updates: surfaceIds(rows(review.surfaces)),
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
  deadline = false,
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
    const review = prepare(
      deadline && Array.isArray(raw.surfaces) && raw.surfaces.every(isRecord)
        ? { ...raw, surfaces: surfaceIds(raw.surfaces) }
        : raw,
    );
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
  // The same ID can refer to different candidates in successive checkpoints.
  // Remember which observation each task linked to before assigning unique IDs.
  const latest = new Map<unknown, number>();
  const links = new Map<Fields, (number | undefined)[]>();
  for (const { complete, review, updates } of history) {
    for (const row of updates) {
      const previous = surfaces.findIndex(
        (item) => item.id === row.id && item.candidateId === row.candidateId,
      );
      const index = previous < 0 ? surfaces.length : previous;
      surfaces[index] = row;
      latest.set(row.id, index);
    }
    for (const row of rows(review.deferred)) {
      if (Array.isArray(row.surfaceIds))
        links.set(
          row,
          row.surfaceIds.map((id) => latest.get(id)),
        );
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
  // Check links before allocating suffixes. Otherwise a missing reference
  // could accidentally point to an unrelated candidate after projection.
  for (const task of deferred)
    if (
      Array.isArray(task.surfaceIds) &&
      task.surfaceIds.some((id) => !latest.has(id))
    )
      return;
  const projected = surfaceIds(surfaces);
  reviewState.surfaces = projected;
  reviewState.deferred = deferred.map((row) => {
    const origins = links.get(row);
    if (!origins || !Array.isArray(row.surfaceIds)) return row;
    return {
      ...row,
      surfaceIds: row.surfaceIds.map((id, i) => {
        const index = origins[i];
        return index === undefined ? id : projected[index]!.id;
      }),
    };
  });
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
