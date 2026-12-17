import type { ScanDocuments } from "./completion-parent";
import { hash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import {
  buildFindings,
  findingCandidateId,
  findingsWithinScope,
  scanDraftInputSchema,
} from "../artifact-scan-draft";
import { canonicalManifestDigest, contractJson } from "../contract-json";
import { projectAcceptedReview } from "../deep-scan/artifact-validation";
import { isRecord } from "../record";
import {
  requestedFindingScope,
  type CompletionScan,
} from "./completion-binding";
import type { WorkerDraft } from "./worker-observation";
import { stripScanText } from "./scan-text";

type Fields = Record<string, unknown>;

type ReviewIndexes = Map<unknown[], Map<unknown, Fields>>;

// Success binds the current output to an attempt. Unfinished worker
// checkpoints retain their local IDs, qualified by their owner on the parent.
export function reviewRows(
  draft: Omit<WorkerDraft, "findings"> & { findings: Fields[] },
  coverage: Fields,
  mode: "stopped" | "deadline" | "retry" = "stopped",
  indexes?: ReviewIndexes,
) {
  const { review, workerId, attempt, accepted } = draft;
  const reported = new Set<unknown>(draft.findings.map(findingCandidateId));
  const unreported = (disposition: unknown, id: unknown) =>
    disposition === "reported" && id && !reported.has(id);
  if (accepted) {
    const result = scanDraftInputSchema.shape.reviewState.safeParse({
      surfaces: [],
      deferred: [],
      explicitExclusions: [],
      ...review,
    });
    if (!result.success) return false;
    for (const surface of result.data.surfaces)
      if (unreported(surface.disposition, surface.candidateId))
        surface.disposition = "needs_follow_up";
    const projected = projectAcceptedReview(
      { id: workerId, attempt },
      result.data,
    );
    for (const [key, rows] of Object.entries(projected)) {
      const output = (coverage[key] ??= []);
      if (!Array.isArray(output) || !Array.isArray(rows)) return false;
      output.push(...rows);
      // An accepted review may reserve IDs between two partial attempts.
      const existing = indexes?.get(output);
      if (existing) for (const row of rows) existing.set(row.id, row);
    }
    return true;
  }
  const { reviews = [] } = review;
  if (!Array.isArray(reviews) || reviews.length) return false;
  const retry = mode === "retry";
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
    if (!items.length) continue;
    const byId =
      indexes?.get(output) ?? new Map(output.map((other) => [other.id, other]));
    indexes?.set(output, byId);
    const declared = new Set(items.map((item) => item?.id));
    const nextSuffix = new Map<string, number>();
    const reserved = new Set<unknown>();
    if (retry && (key === "deferred" || key === "resolvedDeferred")) {
      const other =
        key === "deferred" ? coverage.resolvedDeferred : coverage.deferred;
      if (Array.isArray(other))
        for (const task of other) reserved.add(task.id).add(task.candidateId);
    }
    const questions =
      retry && key === "openQuestions"
        ? new Set(output.map((item) => contractJson(item)))
        : undefined;
    for (const value of items) {
      const item =
        key === "openQuestions" && typeof value === "string"
          ? { question: stripScanText(value) }
          : value;
      if (
        !isRecord(item) ||
        "workerId" in item ||
        "candidate" in item ||
        (mode === "stopped" &&
          (key === "openQuestions" || key === "explicitExclusions") &&
          "id" in item) ||
        "finding" in item
      )
        return false;
      const row: Fields = { ...item, workerId };
      if (key === "openQuestions") {
        if (!questions?.has(contractJson(row))) output.push(row);
        continue;
      }
      if ("candidateId" in item) {
        const candidateId = item.candidateId;
        if (typeof candidateId !== "string" || !candidateId) return false;
        if (key === "surfaces" && unreported(item.disposition, candidateId))
          row.disposition = "needs_follow_up";
      }
      const sourceId =
        typeof item.id === "string" && item.id
          ? item.id
          : `saved-${hash("sha256", contractJson(row)).slice(0, 16)}`;
      if (key === "surfaces") row.receiptRefs ??= [];
      if (key === "deferred" && Array.isArray(item.surfaceIds)) {
        if (item.surfaceIds.some((id) => !surfaceIds.has(id))) return false;
        row.surfaceIds = item.surfaceIds.map((id) => surfaceIds.get(id));
      }
      // Closure rows have a strict two-field schema. Their owner is
      // already encoded in the projected task identifier.
      const projected =
        key === "resolvedDeferred" ? { id: row.id, reason: row.reason } : row;
      // Compare only after resolving receipts and links. A retry can carry
      // an earlier task unchanged or reuse its local ID for different work.
      for (let suffix = nextSuffix.get(sourceId) ?? 1; ; suffix++) {
        const local = suffix === 1 ? sourceId : sourceId + "-" + suffix;
        if (suffix > 1 && declared.has(local)) continue;
        const id = workerId + "/" + local;
        if (reserved.has(id)) continue;
        projected.id = id;
        const existing = byId.get(id);
        if (existing && !(retry && isDeepStrictEqual(existing, projected)))
          continue;
        if (!existing) {
          output.push(projected);
          byId.set(id, projected);
        }
        // Only retries can reuse an earlier ID for identical work.
        if (!retry) nextSuffix.set(sourceId, suffix + 1);
        if (key === "surfaces" && !surfaceIds.has(sourceId))
          surfaceIds.set(sourceId, id);
        break;
      }
    }
  }
  return true;
}

// Only the registered worker owns its reports. Its local writeups cannot be
// resolved against the parent scan directory.
export function retainedFinding(row: Fields, workerId: string) {
  const finding = { ...row };
  for (const key of ["findingId", "occurrenceId", "fingerprints"])
    delete finding[key];
  if (!workerId) return finding;
  const provenance = isRecord(row.provenance) ? row.provenance : {};
  finding.provenance = { source: "local_plugin", ...provenance, workerId };
  delete finding.writeup;
  return finding;
}

export function projectWorkers(
  scan: CompletionScan,
  [, result, coverage]: ScanDocuments,
  workers: WorkerDraft[],
  excludePaths: string[],
  deadline = false,
) {
  const scope = requestedFindingScope(scan);
  if ("has" in scope) return false;
  const findings = result.findings;
  if (!Array.isArray(findings)) return false;
  // A deadline can interrupt the coordinator after it copied a worker report.
  // Compare authored fields before assigning worker IDs and sibling instances.
  const reportKey = (row: Fields) =>
    canonicalManifestDigest(retainedFinding(row, ""));
  const parentCopies = new Set<string>();
  if (deadline && workers.length) {
    for (const row of findings) {
      if (isRecord(row.provenance) && row.provenance.workerId !== undefined)
        continue;
      parentCopies.add(reportKey(row));
    }
  }
  const indexes: ReviewIndexes | undefined =
    workers.length > 1 ? new Map() : undefined;
  const groups = Map.groupBy(workers, (draft) => draft.workerId);
  for (const attempts of groups.values()) {
    const prior =
      deadline && attempts.length > 1 ? new Map<string, number>() : undefined;
    for (const [index, draft] of attempts.entries()) {
      // Filter before assigning identities: out-of-scope siblings must not
      // force an instance suffix on a retained observation.
      const scoped = findingsWithinScope(draft.findings, {
        ...scope,
        excludePaths,
      });
      if (
        !reviewRows(
          { ...draft, findings: scoped },
          coverage,
          !deadline ? "stopped" : index ? "retry" : "deadline",
          indexes,
        )
      )
        return false;
      // Keep the full attempt available to verify reported dispositions.
      // Collapse exact carryovers only within the same discovery.
      for (const value of scoped) {
        if (prior || parentCopies.size) {
          const key = reportKey(value);
          const previous = prior?.get(key);
          if (previous !== undefined && previous !== index) continue;
          prior?.set(key, index);
          // An unowned copy accounts for only one worker's observation.
          if (parentCopies.delete(key)) continue;
        }
        findings.push(retainedFinding(value, draft.workerId));
      }
    }
  }
  // The same semantic anchor can describe different source locations.
  // Reuse the reducer's collision policy for these independent reviews.
  result.findings = buildFindings(findings, "deep");
  return true;
}
