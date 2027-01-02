import { isDeepStrictEqual } from "node:util";
import { artifactSchemaDocuments } from "./artifact-contracts.js";
import type { CanonicalDraft, ScanDraftInput } from "./artifact-scan-draft.js";
import { sha256Text } from "./contract-values.js";
import type { CoverageSurface } from "./models.js";
import { canonicalJson } from "./record.js";
import type { JsonObject } from "./types.js";

type DraftCoverage = ScanDraftInput["reviewState"];
type DraftSurface = CanonicalDraft["reviewState"]["surfaces"][number];
type DraftTask = CanonicalDraft["reviewState"]["deferred"][number];
const draftDefinitions = artifactSchemaDocuments["tools/scan-draft"].$defs;

export function carriesCandidate(row: JsonObject) {
  return "candidateId" in row || "candidate" in row || "finding" in row;
}

export function coverageIds(row: JsonObject): string[] {
  return [row.id, row.candidateId].filter((id) => typeof id === "string");
}

export function recoverRowIds<Row extends DraftSurface | DraftTask>(
  rows: Row[],
  saved: Row[],
  kind: "surface" | "deferred",
) {
  const reserved = new Set(rows.map((row) => row.id));
  const content = (row: JsonObject) =>
    kind === "surface" ? { ...row, receiptRefs: row.receiptRefs ?? [] } : row;
  return rows.map((row) => {
    if (row.id !== undefined || (kind === "deferred" && carriesCandidate(row)))
      return row;
    const id = saved.find(
      ({ id, ...fields }) =>
        id !== undefined &&
        !reserved.has(id) &&
        isDeepStrictEqual(content(fields), content(row)),
    )?.id;
    if (id === undefined) return row;
    reserved.add(id);
    return { ...row, id };
  });
}

export function normalizeSurfaces(
  surfaces: DraftCoverage["surfaces"],
  encode = canonicalJson,
): CoverageSurface[] {
  return assignSurfaceIds(surfaces, undefined, encode).map((surface) => ({
    ...surface,
    receiptRefs: surface.receiptRefs ?? [],
  }));
}

const surfaceFields = Object.keys(draftDefinitions.surface.shape);
const deferredFields = Object.keys(
  draftDefinitions.reviewState.shape.deferred.element.shape,
);

// Used names only grow. Resume a collision search where it left off,
// separately for each reservation rule. Always try the base first so an
// authored surface can still claim its reserved name.
function allocateReviewIds(
  used: Set<string | undefined>,
  reserved?: (id: string) => boolean,
) {
  let next: Map<string, number> | undefined;
  return (base: string, authored = false) => {
    let id = base;
    if (used.has(id) || (!authored && reserved?.(id))) {
      next ??= new Map();
      let suffix = next.get(base) ?? 2;
      do id = `${base}-${suffix++}`;
      while (used.has(id) || reserved?.(id));
      next.set(base, suffix);
    }
    used.add(id);
    return id;
  };
}

// Raw worker checkpoints still need their original receipt values validated.
export function assignSurfaceIds<T extends JsonObject>(
  surfaces: T[],
  historyIds?: ReadonlySet<unknown>,
  encode = canonicalJson,
) {
  const declared = new Set(surfaces.flatMap(coverageIds));
  const assign = allocateReviewIds(
    new Set(),
    (id) => declared.has(id) || !!historyIds?.has(id),
  );
  return surfaces.map((surface) => {
    const id =
      typeof surface.id === "string"
        ? assign(surface.id, true)
        : assign(
            `surface-${sha256Text(encode(surface, surfaceFields)).slice(0, 16)}`,
          );
    return { ...surface, id };
  });
}

export function normalizeDeferred<
  T extends { id?: string; candidateId?: string | null },
>(rows: T[], encode = canonicalJson) {
  // Reserve later owned identities before deriving any earlier missing ones.
  const ids = new Set(rows.map((item) => item.id));
  const reservedCandidateIds = new Set(rows.map((item) => item.candidateId));
  const named = allocateReviewIds(ids);
  const anonymous = allocateReviewIds(ids, (id) =>
    reservedCandidateIds.has(id),
  );
  return rows.map((item) => {
    if (item.id !== undefined) return { ...item, id: item.id };
    const id =
      typeof item.candidateId === "string"
        ? named(item.candidateId)
        : anonymous(
            `deferred-${sha256Text(encode(item, deferredFields)).slice(0, 16)}`,
          );
    return { ...item, id };
  });
}

export function genericDeferred(row: JsonObject): boolean {
  return (
    typeof row.candidateId !== "string" &&
    !("candidate" in row) &&
    !("finding" in row)
  );
}

export function firstByCandidateId<T extends JsonObject>(rows: T[]) {
  const first = new Map<string, T>();
  for (const row of rows) {
    const id = row.candidateId ?? row.id;
    if (typeof id === "string" && !first.has(id)) first.set(id, row);
  }
  return first;
}

// Check submissions before recording an observation or closing saved work.
// Saved sources are newest first. Older generic rows may since have been
// deliberately promoted, but a candidate must never take another's task ID.
export function validateTaskOwners(
  tasks: DraftTask[],
  explicitIds: ReadonlySet<string>,
  sources: CanonicalDraft[],
) {
  const submitted = new Map(tasks.map((task) => [task.id, task]));
  const inferred = new Map<string, DraftTask>();
  const first =
    tasks.length > explicitIds.size ? firstByCandidateId(tasks) : undefined;
  const assignments = new Map<string, { first: string; multiple: boolean }>();
  for (const { reviewState } of sources)
    for (const previous of reviewState.deferred) {
      const { id, candidateId } = previous;
      if (!id) continue;
      if (typeof candidateId === "string" && first?.has(candidateId)) {
        const saved = assignments.get(candidateId);
        if (!saved)
          assignments.set(candidateId, { first: id, multiple: false });
        else if (saved.first !== id) saved.multiple = true;
      }
      const task = submitted.get(id);
      if (!task) continue;
      const owner = task.candidateId;
      if (typeof candidateId === "string" && owner !== candidateId)
        throw new Error(
          `scan draft: the task ID for reviewState.deferred[${tasks.indexOf(task)}] belongs to another candidate. Reuse this candidate's saved task ID or give new work an unused explicit ID.`,
        );
      if (!explicitIds.has(id) && !inferred.has(id)) inferred.set(id, previous);
    }
  for (const [id, previous] of inferred) {
    const task = submitted.get(id)!;
    let conflict = genericDeferred(task) !== genericDeferred(previous);
    const owner = task.candidateId;
    if (
      !conflict &&
      typeof owner === "string" &&
      assignments.get(owner)?.multiple
    ) {
      // A retry may omit evidence the merge attached to the first task.
      // Other tasks must keep their own evidence to count as an exact retry.
      const saved = { ...previous };
      if (assignments.get(owner)?.first === id && first?.get(owner) === task) {
        if (!("candidate" in task)) delete saved.candidate;
        if (!("finding" in task)) delete saved.finding;
      }
      conflict = !isDeepStrictEqual(task, saved);
    }
    if (conflict)
      throw new Error(
        `scan draft: the generated ID for reviewState.deferred[${tasks.indexOf(task)}] would replace different saved work. Reuse the saved task ID explicitly or give new work an unused ID.`,
      );
  }
}

// Older writers could allocate the same task ID to different candidates
// across partial drafts. Repair saved rows only, never a new submission.
export function restoreTaskIds(sources: CanonicalDraft[]) {
  // Recover legacy task IDs before checking ownership or saving new work.
  let savedDeferred: DraftTask[] | undefined;
  for (const { reviewState } of sources) {
    if (!reviewState.deferred.some((row) => row.id === undefined)) continue;
    savedDeferred ??= sources.flatMap((source) => source.reviewState.deferred);
    reviewState.deferred = normalizeDeferred(
      recoverRowIds(reviewState.deferred, savedDeferred, "deferred"),
    );
  }
  return repairTaskOwners(
    sources.map((source) => source.reviewState.deferred),
    "draft",
  );
}

// Draft recovery and deadline replay must agree on the identity of an edit.
export function repairTaskOwners(
  checkpoints: JsonObject[][],
  mode: "draft" | "deadline",
) {
  const tasks = checkpoints.flat();
  const owners = new Map<string, string>();
  let conflicts: Set<string> | undefined;
  for (const { id, candidateId } of tasks) {
    if (typeof id !== "string" || typeof candidateId !== "string") continue;
    const owner = owners.get(id);
    if (owner && owner !== candidateId) (conflicts ??= new Set()).add(id);
    // Prefer the candidate named by the ID. Otherwise use a stable order
    // independent of checkpoint times and which projection is selected.
    if (!owner || candidateId === id || (owner !== id && candidateId < owner))
      owners.set(id, candidateId);
  }
  if (!conflicts) return;
  const reserved = new Set(tasks.flatMap(coverageIds));
  const assigned = new Set<string>();
  const displaced = checkpoints.flatMap((rows) => {
    const siblings = new Set(rows.map((row) => row.id));
    return rows
      .filter(
        ({ id, candidateId }) =>
          typeof id === "string" &&
          typeof candidateId === "string" &&
          owners.get(id) !== candidateId,
      )
      .map((row) => ({ row, siblings }));
  });
  const versions = Map.groupBy(displaced, ({ row }) =>
    JSON.stringify([row.id, row.candidateId]),
  );
  for (const [key, copies] of versions) {
    const { candidateId } = copies[0]!.row;
    // An occupied ID can represent a saved edit, but two tasks present
    // together in one checkpoint are independent even with the same owner.
    const allocate = allocateReviewIds(
      assigned,
      (name) =>
        reserved.has(name) &&
        (owners.get(name) !== candidateId ||
          copies.some(({ siblings }) => siblings.has(name))),
    );
    const recovered = allocate("deferred-" + sha256Text(key));
    conflicts.add(recovered);
    // Keep deadline display suffixes until a draft uses its recovered ID.
    if (mode === "draft" || owners.get(recovered) === candidateId)
      for (const { row } of copies) row.id = recovered;
  }
  return conflicts;
}
