import { isDeepStrictEqual } from "node:util";
import { invalidDisposition } from "./worker-review";
import {
  assignSurfaceIds,
  closesCandidate,
  findingCandidateId,
  parseCurrentFindings,
} from "../artifact-scan-draft";
import { isRecord } from "../record";
import { retainedFinding } from "./worker-retention";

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
  // One candidate can have multiple independent tasks.
  return a.id && b.id ? a.id === b.id : isDeepStrictEqual(a, b);
}

export function deadlineHistory(
  drafts: { value: Fields; path: string; pending?: boolean }[],
  warnings: string[],
) {
  const scanId = drafts.at(-1)!.value.scanId;
  const history = drafts.map(({ value, path, pending }) => {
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
      pending,
      complete: !pending && !invalid && value.complete !== false,
      review,
      source: rows(review.surfaces),
      findings: value.findings,
    };
  });
  // A local collision suffix must not overwrite a named surface in another checkpoint.
  const historyIds = new Set(
    history.flatMap(({ source }) => source.map((row) => row.id)),
  );
  return history.map((item) => ({
    ...item,
    updates: assignSurfaceIds(item.source, historyIds),
  }));
}

// A partial checkpoint is additive. Only a complete, valid result can
// replace all earlier findings from its own attempt. Explicit rejections
// still close the named candidate, even during a partial review.
export function readWorkerDraft(
  payload: Fields,
  history: ReturnType<typeof deadlineHistory> | undefined,
  prepare: (review: Fields, superseded?: boolean) => Fields | undefined,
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
    let input = raw;
    if (
      deadline &&
      Array.isArray(raw.surfaces) &&
      raw.surfaces.every(isRecord)
    ) {
      const named = new Set(raw.surfaces.map((row) => row.id));
      for (const task of rows(raw.deferred))
        if (
          Array.isArray(task.surfaceIds) &&
          task.surfaceIds.some((id) => !named.has(id))
        )
          return;
      input = { ...raw, surfaces: assignSurfaceIds(raw.surfaces) };
    }
    const review = prepare(input);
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
  const latest = new Map<string, number>();
  const links = new Map<Fields, (number | undefined)[]>();
  for (const { complete, pending, review, source, updates } of history) {
    for (const [i, row] of updates.entries()) {
      const previous = surfaces.findIndex(
        (item) => item.id === row.id && item.candidateId === row.candidateId,
      );
      const index = previous < 0 ? surfaces.length : previous;
      // A link names the first explicit occurrence in this checkpoint.
      if (row.id === source[i]!.id) latest.set(row.id, index);
      // An unselected observation cannot withdraw a selected decision.
      if (pending && previous >= 0) continue;
      if (pending && closesCandidate(row)) row.disposition = "needs_follow_up";
      surfaces[index] = row;
    }
    for (const row of rows(review.deferred)) {
      if (Array.isArray(row.surfaceIds))
        links.set(
          row,
          row.surfaceIds.map((id) => latest.get(id)),
        );
      const closed = resolvedDeferred.findIndex((item) => sameTask(item, row));
      if (pending && closed >= 0) continue;
      if (closed >= 0) resolvedDeferred.splice(closed, 1);
      const previous = deferred.findIndex((item) => sameTask(item, row));
      if (previous < 0) deferred.push(row);
      else if (!pending) deferred[previous] = row;
    }
    if (complete)
      for (const row of rows(review.resolvedDeferred)) {
        const index = deferred.findIndex((item) => sameTask(item, row));
        // Closing a candidate task requires a finding or verified decision.
        if (deferred[index]?.candidateId) continue;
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
  // Resolve links at the point the task was written. A suffix generated
  // during projection or a later checkpoint cannot repair a missing link.
  const projected = assignSurfaceIds(surfaces);
  reviewState.surfaces = projected;
  for (const [i, task] of deferred.entries()) {
    const origins = links.get(task);
    if (!origins) continue;
    const surfaceIds: string[] = [];
    for (const index of origins) {
      if (index === undefined) return;
      surfaceIds.push(projected[index]!.id);
    }
    deferred[i] = { ...task, surfaceIds };
  }
  const prepared = prepare(reviewState);
  if (!prepared) return;
  const verified = prepared.surfaces as Fields[];
  // Apply findings in chronological order. A later report can reopen a
  // candidate, and a rejected surface with a missing receipt cannot close it.
  let findings: Fields[] = [];
  const closed = new Set<unknown>();
  const settled = new Set<unknown>();
  const tasks = new Set(deferred.map((row) => row.candidateId).filter(Boolean));
  for (const {
    complete,
    pending,
    findings: reported,
    updates,
    review,
  } of history) {
    const current = rows(reported);
    if (
      complete &&
      Array.isArray(reported) &&
      current.length === reported.length &&
      current.every(validFinding)
    ) {
      // An invalid disposition cannot withdraw the named candidate. A
      // rejection still needs to pass the receipt check below.
      const retained = new Set(
        updates
          .filter((row) => closesCandidate(row) || invalidDisposition(row))
          .map((row) => row.candidateId),
      );
      retained.delete(undefined);
      findings = findings.filter((row) =>
        retained.has(findingCandidateId(row)),
      );
      // A withdrawn finding no longer settles its task. Verified rejections
      // still stand, and current reports settle their tasks below.
      for (const id of settled)
        if (!closed.has(id) && !retained.has(id)) settled.delete(id);
    }
    // Validate a terminal result before discarding stale host-assigned IDs.
    for (const row of current) {
      const candidate = findingCandidateId(row);
      if (pending && closed.has(candidate)) continue;
      closed.delete(candidate);
      if (!pending && tasks.has(candidate) && validFinding(row))
        settled.add(candidate);
      const finding = retainedFinding(row, "");
      if (!findings.some((previous) => isDeepStrictEqual(previous, finding)))
        findings.push(finding);
    }
    for (const row of updates) {
      if (pending || !row.candidateId || !closesCandidate(row)) continue;
      const remaining = findings.filter(
        (item) => findingCandidateId(item) !== row.candidateId,
      );
      const i = surfaces.indexOf(row);
      // A superseded rejection must stand on its own receipts without
      // reserving any paths in the projected review.
      const checked =
        i >= 0
          ? verified[i]
          : rows(prepare({ surfaces: [row] }, true)?.surfaces)[0];
      if (checked && closesCandidate(checked)) {
        closed.add(row.candidateId);
        settled.add(row.candidateId);
        findings = remaining;
      }
    }
    for (const row of rows(review.deferred)) settled.delete(row.candidateId);
  }
  prepared.deferred = rows(prepared.deferred).filter(
    (row) => !settled.has(row.candidateId),
  );
  return { findings, complete: history.at(-1)!.complete, review: prepared };
}
