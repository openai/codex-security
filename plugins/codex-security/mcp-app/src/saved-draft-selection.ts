import { isDeepStrictEqual } from "node:util";
import type {
  ArchivedDraft,
  CanonicalDraft,
  NamedDraft,
  SavedScanDraft,
} from "./artifact-scan-draft.js";
import { asRecord, isRecord as isObject } from "./record.js";
import type { JsonObject } from "./types.js";

export type Checkpoint = NamedDraft & { publication: unknown };
type Previous = { input?: SavedScanDraft["input"]; modifiedMs: number };

export function newestDraftFirst(left: NamedDraft, right: NamedDraft) {
  return (
    right.modifiedMs - left.modifiedMs ||
    Number(right.head ?? false) - Number(left.head ?? false) ||
    Number(right.result ?? false) - Number(left.result ?? false) ||
    right.name.localeCompare(left.name)
  );
}

// A terminal Deep draft is a replacement batch. Follow the parent links
// before consulting mtimes. A pending successor can predate its predecessor
// on disk, and an abandoned sibling can have a newer timestamp than both.
export function selectDeepReplacement(saved: Checkpoint[], previous: Previous) {
  const head = saved.find((entry) => entry.head);
  const byName = new Map(saved.map((entry) => [entry.name, entry]));
  const chain = new Set<string>();
  let ancestor = head?.inputCheckpoint;
  const projections = new Set<string>();
  while (ancestor && !chain.has(ancestor)) {
    chain.add(ancestor);
    const link = byName.get(ancestor)?.publication;
    if (!isObject(link)) break;
    if (typeof link.previousCheckpoint === "string")
      projections.add(link.previousCheckpoint);
    ancestor =
      typeof link.previousInputCheckpoint === "string"
        ? link.previousInputCheckpoint
        : undefined;
  }
  const canonical = previous.input;
  const stale =
    canonical &&
    [...projections].some((name) =>
      isDeepStrictEqual(byName.get(name)?.input.findings, canonical.findings),
    );
  const committed =
    head && (!canonical || head.modifiedMs >= previous.modifiedMs || stale)
      ? head
      : previous;
  const terminals = saved.filter(
    (item) =>
      item.input.complete !== false &&
      !item.head &&
      !chain.has(item.name) &&
      !projections.has(item.name),
  );
  const pending = terminals.find(({ publication: link }) => {
    return (
      isObject(link) &&
      link.previousCheckpoint === (head?.name ?? null) &&
      link.previousInputCheckpoint === (head?.inputCheckpoint ?? null)
    );
  });
  const chosen = pending ?? committed;
  if (!chosen.input || chosen.input.complete === false) return;
  const partial = saved.filter(
    (entry) =>
      entry.input.complete === false && entry.modifiedMs >= chosen.modifiedMs,
  );
  const legacy = terminals.filter(
    (entry) => !entry.publication && !entry.input.scope,
  );
  const input = structuredClone(chosen.input);
  input.threatModel ??= previous.input?.threatModel ?? head?.input.threatModel;
  if (!pending)
    for (const other of legacy) {
      // Legacy entries do not establish ancestry. Preserve independently
      // authored reports when a clock alone cannot order their publications.
      for (const row of other.input.findings)
        if (
          !input.findings.some((current) => containsSavedFinding(current, row))
        )
          input.findings.push(row);
    }
  return {
    input,
    partial,
    modifiedMs: chosen.modifiedMs,
    source: "name" in chosen ? "checkpoints/" + chosen.name : undefined,
  };
}

// A newer draft can inherit a model from an earlier checkpoint or the
// canonical scan. The canonical snapshot gets its immutable name later.
export function parentModelSource(
  model: unknown,
  selected: string | undefined,
  canonical: Previous["input"],
  saved: NamedDraft[],
) {
  if (!model) return;
  const chosen =
    selected && saved.find((row) => "checkpoints/" + row.name === selected);
  if (chosen && isDeepStrictEqual(chosen.input.threatModel, model))
    return selected;
  if (isDeepStrictEqual(canonical?.threatModel, model)) return;
  const source = saved.find((row) =>
    isDeepStrictEqual(row.input.threatModel, model),
  );
  if (source) return "checkpoints/" + source.name;
}

export function selectObservation(
  saved: Checkpoint[],
  previous: Previous,
  archives: ArchivedDraft[],
  prefix: string,
  terminalParent?: { modifiedMs: number; attempt: number },
) {
  if (terminalParent) {
    // A terminal parent replaces prior evidence. On a clock tie retain
    // the latest attempt observed by then, plus any subsequent attempts.
    const { modifiedMs, attempt } = terminalParent;
    const attemptOf = (entry: SavedScanDraft) =>
      entry.attempt ? Number(entry.attempt.slice("attempt-".length)) : attempt;
    let latestAttempt = 0;
    for (const entry of [...archives, ...saved])
      if (entry.modifiedMs <= modifiedMs)
        latestAttempt = Math.max(latestAttempt, attemptOf(entry));
    if (previous.input && previous.modifiedMs <= modifiedMs)
      latestAttempt = Math.max(latestAttempt, attempt);
    const keep = (entry: SavedScanDraft) =>
      entry.modifiedMs >= modifiedMs && attemptOf(entry) >= latestAttempt;
    saved = saved.filter(keep);
    archives = archives.filter(keep);
    if (previous.modifiedMs < modifiedMs || attempt < latestAttempt)
      previous = { input: undefined, modifiedMs: 0 };
  }
  // Raw observations have their own wall clock. A committed head replaces
  // previous heads even if an old checkpoint has a later filesystem mtime.
  const head = saved.find((entry) => entry.head);
  const latest = saved[0];
  const checkpoint =
    latest &&
    (!previous.input ||
      latest.modifiedMs > previous.modifiedMs ||
      (latest.head && latest.modifiedMs === previous.modifiedMs))
      ? latest
      : undefined;
  const archived = !latest && !previous.input ? archives.shift() : undefined;
  const selected = checkpoint ?? archived ?? previous;
  if (!selected.input) return;
  return {
    saved,
    previous,
    archives,
    head,
    checkpoint,
    archived,
    input: selected.input,
    modifiedMs: selected.modifiedMs,
    prefix,
    source: checkpoint
      ? prefix + "checkpoints/" + checkpoint.name
      : (archived?.source ?? (prefix ? prefix + "result.json" : undefined)),
  };
}

// A loose draft may add findings without replacing the selected model.
export function selectObservationModel(
  result: SavedScanDraft["input"],
  observation: NonNullable<ReturnType<typeof selectObservation>>,
): string | undefined {
  const { saved, previous, archives, archived, head, input, prefix, source } =
    observation;
  // Only fall back to an older attempt when the current one has no
  // selected model. Compare the result and head from the same attempt.
  const hasModel = (row: ArchivedDraft) =>
    (row.head || row.result) && row.input.threatModel;
  let fallback: ArchivedDraft | undefined;
  if (!previous.input?.threatModel && !head?.input.threatModel)
    fallback =
      archived && hasModel(archived) ? archived : archives.find(hasModel);
  const fromAttempt = (key: "head" | "result") =>
    fallback?.[key]
      ? fallback
      : archives.find((row) => row.attempt === fallback?.attempt && row[key]);
  const selected = fallback ? fromAttempt("head") : head;
  const current = fallback
    ? fromAttempt("result")
    : { ...previous, source: prefix ? prefix + "result.json" : undefined };
  // Only a newer completed worker result can supersede a selected model.
  // Parents can publish partial canonical drafts.
  if (
    current?.input?.threatModel &&
    (!selected?.input.threatModel ||
      ((!prefix || current.input.complete !== false) &&
        current.modifiedMs > selected.modifiedMs))
  ) {
    result.threatModel = current.input.threatModel;
    return current.source;
  }
  if (selected?.input.threatModel) {
    result.threatModel = selected.input.threatModel;
    return "source" in selected
      ? selected.source
      : prefix + "checkpoints/" + selected.name;
  }
  if (!result.threatModel) return;
  if (isDeepStrictEqual(result.threatModel, input.threatModel)) return source;
  // A model inherited during reconciliation must pin its actual bytes.
  const carriesModel = (entry: SavedScanDraft) =>
    isDeepStrictEqual(entry.input.threatModel, result.threatModel);
  const checkpoint = saved.find(carriesModel);
  if (checkpoint) return prefix + "checkpoints/" + checkpoint.name;
  return archives.find(carriesModel)?.source;
}

export function withoutPreviousFindings(finding: JsonObject): JsonObject {
  if (!isObject(finding.provenance)) return { ...finding };
  const { previousFindings: _history, ...provenance } = finding.provenance;
  return { ...finding, provenance };
}

export function containsSavedFinding(
  current: JsonObject,
  previous: JsonObject,
): boolean {
  const currentOwner = asRecord(current.provenance)?.workerId;
  const previousOwner = asRecord(previous.provenance)?.workerId;
  if (!isDeepStrictEqual(currentOwner, previousOwner)) return false;
  const original = withoutPreviousFindings(previous);
  if (current.identity === undefined) delete original.identity;
  return containsSavedValue(current, original);
}

export function containsSavedValue(
  current: unknown,
  previous: unknown,
): boolean {
  if (Array.isArray(previous)) {
    return (
      Array.isArray(current) &&
      // Saved evidence is often unchanged or appended, but may be reordered.
      previous.every(
        (value, i) =>
          (i in current && containsSavedValue(current[i], value)) ||
          current.some(
            (entry, j) => j !== i && containsSavedValue(entry, value),
          ),
      )
    );
  }
  if (isObject(previous)) {
    return (
      isObject(current) &&
      Object.entries(previous).every(
        ([key, value]) =>
          Object.hasOwn(current, key) &&
          containsSavedValue(current[key], value),
      )
    );
  }
  return current === previous;
}

export type FrozenDraftFile = {
  value: JsonObject;
  modifiedMs: number;
  bytesDigest?: string;
};
export type FrozenDraft = {
  archives?: Map<string, FrozenDraft>;
  result?: FrozenDraftFile;
  head?: { checkpoint: string; inputCheckpoint?: string; modifiedMs: number };
  checkpoints: (FrozenDraftFile & { name: string })[];
};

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

type DraftTask = CanonicalDraft["reviewState"]["deferred"][number];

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
      if (candidateId && owner && owner !== candidateId)
        throw new Error(
          `scan draft: deferred task ${id} belongs to candidate ${candidateId}. Reuse the saved task ID for ${owner} or give new work an unused explicit ID.`,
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
        `scan draft: generated task ID ${id} would replace different saved work. Reuse the saved task ID explicitly or give new work an unused ID.`,
      );
  }
}
