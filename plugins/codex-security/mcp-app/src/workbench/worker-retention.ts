import { hash } from "node:crypto";
import {
  buildFindings,
  findingCandidateId,
  findingsWithinScope,
  scanDraftInputSchema,
} from "../artifact-scan-draft";
import { contractJson } from "../contract-json";
import { projectAcceptedReview } from "../deep-scan/artifact-validation";
import { isRecord } from "../record";
import {
  requestedFindingScope,
  type CompletionScan,
} from "./completion-binding";
import type { WorkerDraft } from "./worker-observation";
import { stripScanText } from "./scan-text";

type Fields = Record<string, unknown>;
export type Draft = [Fields, Fields, Fields];

function empty(value: unknown) {
  return value === undefined || (Array.isArray(value) && !value.length);
}

// Success binds the current output to an attempt. Unfinished worker
// checkpoints retain their local IDs, qualified by their owner on the parent.
export function reviewRows(draft: WorkerDraft, coverage: Fields) {
  const { review, workerId, attempt, accepted } = draft;
  const reported = new Set<unknown>(draft.findings.map(findingCandidateId));
  if (accepted) {
    const result = scanDraftInputSchema.shape.reviewState.safeParse({
      surfaces: [],
      deferred: [],
      explicitExclusions: [],
      ...review,
    });
    if (!result.success) return false;
    for (const surface of result.data.surfaces)
      if (
        surface.disposition === "reported" &&
        surface.candidateId &&
        !reported.has(surface.candidateId)
      )
        surface.disposition = "needs_follow_up";
    const projected = projectAcceptedReview(
      { id: workerId, attempt },
      result.data,
    );
    for (const [key, rows] of Object.entries(projected)) {
      const output = (coverage[key] ??= []);
      if (!Array.isArray(output) || !Array.isArray(rows)) return false;
      output.push(...rows);
    }
    return true;
  }
  if (!empty(review.reviews)) return false;
  const surfaceIds = new Map<string, string>();
  for (const key of [
    "surfaces",
    "deferred",
    "resolvedDeferred",
    "openQuestions",
    "explicitExclusions",
  ]) {
    const items = review[key] ?? [],
      output = (coverage[key] ??= []);
    if (!Array.isArray(items) || !Array.isArray(output)) return false;
    for (const value of items) {
      const item =
        key === "openQuestions" && typeof value === "string"
          ? { question: stripScanText(value) }
          : value;
      if (
        !isRecord(item) ||
        "workerId" in item ||
        "candidate" in item ||
        ((key === "openQuestions" || key === "explicitExclusions") &&
          "id" in item) ||
        "finding" in item
      )
        return false;
      const row: Fields = { ...item, workerId };
      if (key === "explicitExclusions")
        row.id =
          workerId + "/saved-" + hash("sha256", contractJson(row)).slice(0, 16);
      if ("candidateId" in item) {
        const candidateId = item.candidateId;
        if (typeof candidateId !== "string" || !candidateId) return false;
        if (
          key === "surfaces" &&
          item.disposition === "reported" &&
          !reported.has(candidateId)
        ) {
          row.disposition = "needs_follow_up";
        }
      }
      if (
        key === "surfaces" ||
        key === "deferred" ||
        key === "resolvedDeferred"
      ) {
        const sourceId =
          typeof item.id === "string" && item.id
            ? item.id
            : `saved-${hash("sha256", contractJson(row)).slice(0, 16)}`;
        const projected = workerId + "/" + sourceId;
        let next = projected;
        for (
          let suffix = 2;
          output.some((existing) => existing.id === next);
          suffix++
        )
          next = projected + "-" + suffix;
        row.id = next;
        if (key === "surfaces") {
          if (!surfaceIds.has(sourceId)) surfaceIds.set(sourceId, next);
          row.receiptRefs ??= [];
        } else if (Array.isArray(item.surfaceIds)) {
          if (item.surfaceIds.some((id) => !surfaceIds.has(id))) return false;
          row.surfaceIds = item.surfaceIds.map((id) => surfaceIds.get(id));
        }
      }
      // Closure rows have a strict two-field schema. Their owner is
      // already encoded in the projected task identifier.
      if (key === "resolvedDeferred")
        output.push({ id: row.id, reason: row.reason });
      else output.push(row);
    }
  }
  return true;
}

// Parent findings belong to the registered worker. Worker-local writeups
// cannot be resolved against the parent scan directory.
export function retainedFinding(row: Fields, workerId: string) {
  const finding = { ...row };
  for (const key of ["findingId", "occurrenceId", "fingerprints"])
    delete finding[key];
  if (!workerId) return finding;
  const provenance = isRecord(row.provenance) ? row.provenance : {};
  finding.provenance = {
    source: "local_plugin",
    ...provenance,
    workerId,
  };
  delete finding.writeup;
  return finding;
}

// Registered files are exact matches, even when a saved worker names a
// descendant. Apply this before computing which candidates were reported.
export function registeredFilePaths(
  scope?: ReturnType<typeof requestedFindingScope>,
) {
  if (!scope || "has" in scope) return;
  return scope.filter(([, file]) => file).map(([path]) => path);
}

export function projectWorkers(
  scan: CompletionScan,
  documents: Draft,
  workers: WorkerDraft[],
  excludePaths: string[],
) {
  const scope = requestedFindingScope(scan);
  if ("has" in scope) return false;
  const include = scope.map(([path]) => path),
    files = registeredFilePaths(scope);
  const findings = documents[1].findings;
  if (!Array.isArray(findings)) return false;
  for (const draft of workers) {
    // Filter before assigning identities: out-of-scope siblings must not
    // force an instance suffix on a retained observation.
    const scoped = findingsWithinScope(
      draft.findings,
      include,
      files,
      excludePaths,
    );
    if (!reviewRows({ ...draft, findings: scoped }, documents[2])) return false;
    for (const value of scoped)
      findings.push(retainedFinding(value, draft.workerId));
  }
  // The same semantic anchor can describe different source locations.
  // Reuse the reducer's collision policy for these independent reviews.
  documents[1].findings = buildFindings(findings, "deep");
  return true;
}
