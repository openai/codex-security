import { findingsWithinScope } from "../artifact-scan-draft";
import { contractJson } from "../contract-json";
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
function reviewRows(draft: WorkerDraft, coverage: Fields) {
  const { review, workerId, attempt, accepted } = draft;
  if (
    !empty(review.resolvedDeferred) ||
    !empty(review.reviews) ||
    !empty(review.explicitExclusions)
  )
    return false;
  const prefix = workerId + "-attempt-" + attempt;
  if (accepted) {
    const reviews = (coverage.reviews ??= []);
    if (!Array.isArray(reviews)) return false;
    reviews.push({
      workerId,
      attempt,
      completeness: review.completeness ?? "partial",
    });
  }
  const surfaceIds = new Map<string, string>();
  for (const key of ["surfaces", "deferred", "openQuestions"]) {
    const items = review[key] ?? [],
      output = (coverage[key] ??= []);
    if (!Array.isArray(items) || !Array.isArray(output)) return false;
    for (const [index, value] of items.entries()) {
      const item =
        key === "openQuestions" && typeof value === "string"
          ? { question: stripScanText(value) }
          : value;
      if (
        !isRecord(item) ||
        "provenance" in item ||
        "workerId" in item ||
        "candidate" in item ||
        "candidateId" in item ||
        (key === "openQuestions" && "id" in item) ||
        !empty(item.receiptRefs) ||
        "finding" in item
      )
        return false;
      const row: Fields = { ...item };
      if (accepted)
        row.provenance = {
          workerId,
          attempt,
          ...(typeof item.id === "string" ? { sourceId: item.id } : {}),
        };
      else row.workerId = workerId;
      if (key !== "openQuestions") {
        if (typeof item.id !== "string" || !item.id) return false;
        const projected = accepted
          ? prefix +
            "-" +
            (key === "surfaces" ? "surface" : "deferred") +
            "-" +
            (index + 1)
          : workerId + "/" + item.id;
        if (output.some((existing) => existing.id === projected)) return false;
        row.id = projected;
        if (key === "surfaces") {
          surfaceIds.set(item.id, projected);
          row.receiptRefs = [];
        } else if (Array.isArray(item.surfaceIds)) {
          if (item.surfaceIds.some((id) => !surfaceIds.has(id))) return false;
          row.surfaceIds = item.surfaceIds.map((id) => surfaceIds.get(id));
        }
      }
      output.push(row);
    }
  }
  return true;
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
    files = scope.filter(([, file]) => file).map(([path]) => path);
  const findings = documents[1].findings;
  if (!Array.isArray(findings)) return false;
  const identity = (item: Fields) => {
    const fields = isRecord(item.identity) ? item.identity : {};
    return contractJson([
      item.ruleId,
      fields.anchor ?? null,
      fields.instance ?? null,
    ]);
  };
  const ids = new Set(findings.map(identity));
  for (const draft of workers) {
    if (!reviewRows(draft, documents[2])) return false;
    if (
      findingsWithinScope(draft.findings, include, files, excludePaths)
        .length !== draft.findings.length
    )
      return false;
    for (const value of draft.findings) {
      if (
        !isRecord(value.identity) ||
        typeof value.identity.anchor !== "string" ||
        ("provenance" in value &&
          (!isRecord(value.provenance) ||
            typeof value.provenance.source !== "string")) ||
        ids.has(identity(value))
      )
        return false;
      ids.add(identity(value));
      const finding = { ...value };
      for (const key of ["findingId", "occurrenceId", "fingerprints"])
        delete finding[key];
      finding.provenance = {
        source: "local_plugin",
        ...(isRecord(value.provenance) ? value.provenance : {}),
        workerId: draft.workerId,
      };
      findings.push(finding);
    }
  }
  return true;
}
