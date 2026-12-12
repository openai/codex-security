import { hash } from "node:crypto";
import {
  buildFindings,
  findingCandidateId,
  findingsWithinScope,
  scanFindingIdentity,
} from "../artifact-scan-draft";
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
  if (!empty(review.resolvedDeferred) || !empty(review.reviews)) return false;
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
  for (const key of [
    "surfaces",
    "deferred",
    "openQuestions",
    "explicitExclusions",
  ]) {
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
        "workerId" in item ||
        "candidate" in item ||
        ((key === "openQuestions" || key === "explicitExclusions") &&
          "id" in item) ||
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
      if (key === "explicitExclusions")
        row.id =
          (accepted ? "" : workerId + "/") +
          "saved-" +
          hash("sha256", contractJson(row)).slice(0, 16);
      if ("candidateId" in item) {
        const candidateId = item.candidateId;
        if (
          typeof candidateId !== "string" ||
          !candidateId ||
          key !== "surfaces" ||
          item.disposition !== "reported" ||
          !draft.findings.some(
            (value) => findingCandidateId(value) === candidateId,
          )
        )
          return false;
        if (accepted) {
          (row.provenance as Fields).candidateId = candidateId;
          row.candidateId =
            prefix + "-candidate-" + hash("sha256", candidateId);
        }
      }
      if (key === "surfaces" || key === "deferred") {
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
          row.receiptRefs ??= [];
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
  const ids = new Set(findings.map(scanFindingIdentity));
  const candidates = new Set(findings.map(findingCandidateId));
  for (const draft of workers) {
    if (!reviewRows(draft, documents[2])) return false;
    if (
      findingsWithinScope(draft.findings, include, files, excludePaths)
        .length !== draft.findings.length
    )
      return false;
    for (const value of draft.findings) {
      const candidate = findingCandidateId(value);
      if (
        ("identity" in value &&
          (!isRecord(value.identity) ||
            typeof value.identity.anchor !== "string")) ||
        "candidateId" in value ||
        "writeup" in value ||
        (candidate &&
          (candidates.has(candidate) ||
            (Array.isArray(draft.review.deferred) &&
              draft.review.deferred.some((row) => row.id === candidate)))) ||
        ("provenance" in value &&
          (!isRecord(value.provenance) ||
            typeof value.provenance.source !== "string" ||
            Object.keys(value.provenance).some(
              (key) => key !== "source" && key !== "candidateId",
            ))) ||
        ids.has(scanFindingIdentity(value))
      )
        return false;
      if (candidate) candidates.add(candidate);
      ids.add(scanFindingIdentity(value));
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
  const identified = buildFindings(findings);
  // Ambiguous sibling histories need full reconciliation. A generated
  // anchor is safe only when it identifies a single retained report.
  const anchors = new Set<string>();
  for (const item of identified) {
    if (!isRecord(item.identity)) return false;
    const anchor = contractJson([item.ruleId, item.identity.anchor]);
    if (anchors.has(anchor)) return false;
    anchors.add(anchor);
  }
  documents[1].findings = identified;
  return true;
}
