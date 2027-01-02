import { isDeepStrictEqual } from "node:util";
import {
  closesCandidate,
  findingCandidateId,
  parseCurrentFindings,
} from "../artifact-scan-draft";
import { artifactSchemaDocuments } from "../artifact-contracts";
import { isRecord } from "../record";
import {
  assignSurfaceIds,
  genericDeferred,
  repairTaskOwners,
} from "../review-ids";
import { registeredFindings, type CompletionScan } from "./completion-binding";
import { retainedFinding } from "./worker-retention";

type Fields = Record<string, unknown>;

// Older worker outputs can omit empty lists and include host-owned metadata.
const schemas = artifactSchemaDocuments["tools/scan-draft"].$defs;
const reviewSchema = schemas.reviewState
  .pick({
    surfaces: true,
    deferred: true,
    resolvedDeferred: true,
    explicitExclusions: true,
    openQuestions: true,
  })
  .partial();

function validSnapshot(findings: unknown, scan?: CompletionScan) {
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
  return (
    a.candidateId === b.candidateId &&
    genericDeferred(a) === genericDeferred(b) &&
    (a.id && b.id ? a.id === b.id : isDeepStrictEqual(a, b))
  );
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
        if (closesCandidate(row) && !schemas.surface.safeParse(row).success)
          source[i] = { ...row, disposition: "needs_follow_up" };
    return {
      unselected,
      complete: terminal,
      review,
      deferred: rows(review.deferred).map((row) => ({ ...row })),
      source,
      findings: value.findings,
    };
  });
  repairTaskOwners(
    history.flatMap((item) => item.deferred),
    "deadline",
  );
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
// replace all earlier findings from its own attempt. Selected rejections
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
  const selectedDecisions = new Set<Fields>();
  for (const {
    complete,
    review,
    deferred: tasks,
    source,
    updates,
    unselected,
  } of history) {
    for (const [i, row] of updates.entries()) {
      const previous = surfaces.findIndex(
        (item) => item.id === row.id && item.candidateId === row.candidateId,
      );
      const index = previous < 0 ? surfaces.length : previous;
      // A link names the first explicit occurrence in this checkpoint.
      if (row.id === source[i]!.id) latest.set(row.id, index);
      // Preserve a selected decision and its receipts across loose revisions.
      if (unselected && selectedDecisions.has(surfaces[index])) continue;
      if (
        !unselected &&
        row.candidateId &&
        (closesCandidate(row) || row.disposition === "reported")
      )
        selectedDecisions.add(row);
      surfaces[index] = row;
    }
    for (const row of tasks) {
      if (Array.isArray(row.surfaceIds))
        links.set(
          row,
          row.surfaceIds.map((id: unknown) =>
            typeof id === "string" ? latest.get(id) : undefined,
          ),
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
  // A report that settled a task must reopen it if later withdrawn.
  const decisions = new Map<string, "reported" | "settled" | "closed">();
  for (const draft of history) {
    const { updates, unselected } = draft;
    const current = rows(draft.findings);
    const tasks = draft.deferred.map((row) => row.candidateId).filter(Boolean);
    // Selected tasks reopen work before this checkpoint's decisions apply.
    if (!unselected)
      for (const id of tasks) if (typeof id === "string") decisions.delete(id);
    if (draft.complete && validSnapshot(draft.findings, scan)) {
      // Omission cannot settle pending work or an unverified rejection.
      const keep = new Set([...pending, ...tasks]);
      for (const row of current) keep.delete(findingCandidateId(row));
      for (const row of updates)
        if (row.candidateId && closesCandidate(row)) keep.add(row.candidateId);
      findings = findings.filter((item) => keep.has(findingCandidateId(item)));
      for (const [id, decision] of decisions) {
        if (keep.has(id)) continue;
        if (decision === "settled") pending.add(id);
        decisions.set(id, "closed");
      }
    }
    for (const row of current) {
      const id = findingCandidateId(row);
      const decision = id && decisions.get(id);
      if (unselected && decision === "closed") continue;
      const finding = retainedFinding(row, "");
      if (!findings.some((previous) => isDeepStrictEqual(previous, finding)))
        findings.push(finding);
      if (!id || unselected) continue;
      // Settling a task requires a valid original, including host-assigned IDs.
      if (pending.has(id) && validSnapshot([row], scan)) {
        pending.delete(id);
        decisions.set(id, "settled");
      } else if (
        recovering &&
        decision !== "settled" &&
        validSnapshot([finding], scan)
      )
        decisions.set(id, "reported");
    }
    for (const row of updates) {
      if (!row.candidateId || !closesCandidate(row)) continue;
      const i = surfaces.indexOf(row);
      // Superseded decisions must stand on their own receipts without
      // reserving paths in the projected review.
      const checked =
        i >= 0
          ? verified[i]
          : rows(prepare({ surfaces: [row] }, true)?.surfaces)[0];
      const id = checked?.candidateId;
      if (typeof id !== "string" || !closesCandidate(checked)) continue;
      if (unselected) {
        checked.disposition = "needs_follow_up";
        continue;
      }
      decisions.set(id, "closed");
      findings = findings.filter((item) => findingCandidateId(item) !== id);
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
