import { isDeepStrictEqual } from "node:util";
import {
  assignSurfaceIds,
  closesCandidate,
  findingCandidateId,
  genericDeferred,
  parseCurrentFindings,
} from "../artifact-scan-draft";
import { artifactSchemaDocuments } from "../artifact-contracts";
import { isRecord } from "../record";
import { registeredFindings, type CompletionScan } from "./completion-binding";
import { invalidDisposition } from "./worker-review";
import { retainedFinding } from "./worker-retention";

type Fields = Record<string, unknown>;

// Older worker outputs can omit empty lists and include host-owned metadata.
const draft = artifactSchemaDocuments["tools/scan-draft"].$defs;
const reviewSchema = draft.reviewState
  .pick({
    surfaces: true,
    deferred: true,
    resolvedDeferred: true,
    explicitExclusions: true,
    openQuestions: true,
  })
  .partial();

function validSnapshot(findings: Fields[], scan?: CompletionScan) {
  try {
    const parsed = parseCurrentFindings(findings);
    return !scan || registeredFindings(scan, parsed).length === parsed.length;
  } catch {
    return false;
  }
}

function rows(value: unknown): Fields[] {
  return Array.isArray(value) ? value.filter(isRecord) : [];
}

function sameTask(a: Fields, b: Fields) {
  // Each named gap belongs to its own candidate.
  if (
    a.candidateId !== b.candidateId ||
    genericDeferred(a) !== genericDeferred(b)
  )
    return false;
  if (a.id && b.id) return a.id === b.id;
  return isDeepStrictEqual(a, b);
}

export function deadlineHistory(
  drafts: { value: Fields; path: string; unselected?: boolean }[],
  warnings: string[],
) {
  const scanId = drafts.at(-1)!.value.scanId;
  const history = drafts.map(({ value, path, unselected }) => {
    if (value.scanId !== scanId)
      throw new Error("Worker evidence belongs to a different scan.");
    const invalid = "complete" in value && typeof value.complete !== "boolean";
    if (invalid)
      warnings.push(
        `Invalid complete marker in ${path}. Retained earlier review evidence.`,
      );
    const raw = "reviewState" in value ? value.reviewState : value.coverage;
    const complete = !unselected && !invalid && value.complete !== false;
    const terminal = complete && reviewSchema.safeParse(raw).success;
    if (complete && !terminal)
      warnings.push(
        `Invalid worker review in ${path}. Retained earlier review evidence.`,
      );
    const review = isRecord(raw) ? raw : {};
    const source = rows(review.surfaces);
    if (!terminal)
      for (const [i, row] of source.entries())
        if (closesCandidate(row) && !draft.surface.safeParse(row).success)
          source[i] = { ...row, disposition: "needs_follow_up" };
    return {
      unselected,
      complete: terminal,
      review,
      source,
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
  scan?: CompletionScan,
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
  const selectedRows = new Set<Fields>();
  for (const { complete, review, source, updates, unselected } of history) {
    if (!unselected) for (const row of updates) selectedRows.add(row);
    for (const [i, row] of updates.entries()) {
      const previous = surfaces.findIndex(
        (item) => item.id === row.id && item.candidateId === row.candidateId,
      );
      const index = previous < 0 ? surfaces.length : previous;
      // A link names the first explicit occurrence in this checkpoint.
      if (row.id === source[i]!.id) latest.set(row.id, index);
      const prior = surfaces[index];
      // A loose revision must not overwrite a selected decision or the
      // receipt that will verify it below.
      if (
        unselected &&
        prior?.candidateId &&
        selectedRows.has(prior) &&
        (closesCandidate(prior) || prior.disposition === "reported")
      )
        continue;
      surfaces[index] = row;
    }
    for (const row of rows(review.deferred)) {
      if (Array.isArray(row.surfaceIds))
        links.set(
          row,
          row.surfaceIds.map((id) => latest.get(id)),
        );
      const closed = resolvedDeferred.findIndex((item) => sameTask(item, row));
      if (unselected && closed >= 0) continue;
      if (closed >= 0) resolvedDeferred.splice(closed, 1);
      const previous = deferred.findIndex((item) => sameTask(item, row));
      if (previous < 0) deferred.push(row);
      else if (!unselected) deferred[previous] = row;
    }
    if (complete)
      for (const row of rows(review.resolvedDeferred)) {
        // A generic closure cannot settle a candidate or an ambiguous alias.
        if (
          deferred.some(
            (task) =>
              !genericDeferred(task) &&
              (task.id === row.id || task.candidateId === row.id),
          )
        )
          continue;
        const index = deferred.findIndex((item) => sameTask(item, row));
        if (index >= 0) deferred.splice(index, 1);
        if (!resolvedDeferred.some((item) => sameTask(item, row)))
          resolvedDeferred.push(row);
      }
    for (const field of ["openQuestions", "explicitExclusions"]) {
      const previous = reviewState[field] as unknown[];
      const items = review[field];
      if (!Array.isArray(items)) continue;
      for (const item of items) {
        const id = isRecord(item) ? item.id : undefined;
        const index = previous.findIndex((value) =>
          typeof id === "string" && id.trim()
            ? isRecord(value) && value.id === id
            : isDeepStrictEqual(value, item),
        );
        if (index < 0) previous.push(item);
        else if (!unselected) previous[index] = item;
      }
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
  // Distinct candidates may reuse the same local task name.
  const named = assignSurfaceIds([...resolvedDeferred, ...deferred]).slice(
    resolvedDeferred.length,
  );
  reviewState.deferred = deferred.map((row, i) => (row.id ? named[i] : row));
  const prepared = prepare(reviewState);
  if (!prepared) return;
  const verified = prepared.surfaces as Fields[];
  // Apply findings in chronological order. A later report can reopen a
  // candidate, and a rejected surface with a missing receipt cannot close it.
  let findings: Fields[] = [];
  const pending = new Set<unknown>();
  // A partial head or result need not repeat earlier decisions.
  const recovering = history.some((item) => item.unselected);
  const decisions = new Map<string, "reported" | "closed">();
  for (const {
    complete,
    findings: reported,
    updates,
    review,
    unselected,
  } of history) {
    const rejections: Fields[] = [];
    for (const row of updates) {
      if (!row.candidateId || !closesCandidate(row)) continue;
      const i = surfaces.indexOf(row);
      // Superseded decisions must stand on their own receipts without
      // reserving paths in the projected review.
      const checked =
        i >= 0
          ? verified[i]
          : rows(prepare({ surfaces: [row] }, true)?.surfaces)[0];
      if (checked && closesCandidate(checked)) rejections.push(checked);
    }
    const protect = recovering && !unselected;
    const current = rows(reported);
    const tasks = rows(review.deferred)
      .map((row) => row.candidateId)
      .filter(Boolean);
    if (
      complete &&
      Array.isArray(reported) &&
      current.length === reported.length &&
      validSnapshot(current, scan)
    ) {
      // Preserve named observations until their rejection is verified. A
      // malformed decision cannot erase findings by terminal omission.
      const named = new Set(
        updates
          .filter((row) => closesCandidate(row) || invalidDisposition(row))
          .map((row) => row.candidateId)
          .filter(Boolean),
      );
      // An omitted report with work still pending has no new decision.
      const revised = new Set<unknown>(current.map(findingCandidateId));
      for (const id of [...pending, ...tasks])
        if (!revised.has(id)) named.add(id);
      findings = findings.filter((item) => named.has(findingCandidateId(item)));
      for (const id of decisions.keys())
        if (!named.has(id)) decisions.set(id, "closed");
    }
    // Validate a terminal result before discarding stale host-assigned IDs.
    for (const row of current) {
      const id = findingCandidateId(row);
      if (unselected && id && decisions.get(id) === "closed") continue;
      if (pending.has(id) && validSnapshot([row], scan)) pending.delete(id);
      const finding = retainedFinding(row, "");
      if (protect && id && validSnapshot([finding], scan))
        decisions.set(id, "reported");
      if (!findings.some((previous) => isDeepStrictEqual(previous, finding)))
        findings.push(finding);
    }
    for (const row of rejections) {
      const id = row.candidateId;
      if (typeof id !== "string") continue;
      if (unselected && decisions.get(id) === "reported") {
        row.disposition = "needs_follow_up";
        continue;
      }
      if (protect) decisions.set(id, "closed");
      findings = findings.filter(
        (item) => findingCandidateId(item) !== row.candidateId,
      );
      pending.delete(id);
    }
    // A decision retires earlier candidate work. Explicitly pending tasks
    // in this or a later checkpoint stay open, as do unrelated generic tasks.
    for (const id of tasks) pending.add(id);
  }
  prepared.deferred = rows(prepared.deferred).filter(
    (row) => !row.candidateId || pending.has(row.candidateId),
  );
  return { findings, complete: history.at(-1)!.complete, review: prepared };
}
