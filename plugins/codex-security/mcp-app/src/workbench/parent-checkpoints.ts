import { isDeepStrictEqual as equal } from "node:util";
import { isRecord } from "../record";
import type { ScanDraftInput } from "../artifact-scan-draft";

type Document = Record<string, unknown>;
const draftFields: Record<
  Exclude<keyof ScanDraftInput, "handoffClaimToken">,
  true
> = {
  scanId: true,
  findings: true,
  reviewState: true,
  scope: true,
  complete: true,
  threatModel: true,
};

export function onlyDraftFields(
  row: Document,
  extra?: "publication" | "coverage",
) {
  return Object.keys(row).every(
    (key) => key === extra || Object.hasOwn(draftFields, key),
  );
}

// Binding a draft fills omitted path lists from the registered scan. Every
// explicitly submitted path list and all other scope metadata must still match.
function matchesSubmittedScope(input: unknown, projection: unknown) {
  if (input === undefined || equal(input, projection)) return true;
  if (!isRecord(input) || !isRecord(projection)) return false;
  const scope = { ...projection };
  for (const key of ["includePaths", "excludePaths"])
    if (!(key in input)) delete scope[key];
  return equal(input, scope);
}

// Deep drafts bind each projected checkpoint to the submitted batch and both
// predecessor names. Only admit a complete unbranched publication whose
// current projection accounts for the full history; pending inputs need replay.
export function matchesParentCheckpoints(
  entries: Map<string, Document>,
  head: Document,
  canonical: Document,
  inlineReview: unknown,
) {
  const seen = new Set<string>();
  function projected(name: unknown, current: boolean) {
    if (typeof name !== "string") return;
    const row = entries.get(name);
    if (
      !row ||
      !isRecord(row.reviewState) ||
      !Array.isArray(row.findings) ||
      !Array.isArray(canonical.findings) ||
      !isRecord(canonical.reviewState) ||
      row.scanId !== canonical.scanId ||
      !onlyDraftFields(row) ||
      (current && row.complete !== canonical.complete) ||
      (!current && row.complete !== false && canonical.complete === false) ||
      !equal(row.scope, canonical.scope) ||
      !equal(row.threatModel, canonical.threatModel) ||
      !equal(
        row.findings,
        current
          ? canonical.findings
          : canonical.findings.slice(0, row.findings.length),
      )
    )
      return;
    // Inline metadata reconstructs the inventory strategy from the mode.
    const review = { ...canonical.reviewState };
    if ("inventoryStrategy" in row.reviewState)
      review.inventoryStrategy = row.reviewState.inventoryStrategy;
    else delete review.inventoryStrategy;
    if (!equal(row.reviewState, review)) return;
    seen.add(name);
    return row;
  }
  function submitted(name: string, projection: Document, linked: boolean) {
    const row = entries.get(name);
    if (
      seen.has(name) ||
      !row ||
      row.scanId !== canonical.scanId ||
      !onlyDraftFields(row, linked ? "publication" : undefined) ||
      (row.complete !== (projection.complete !== false) &&
        !(
          linked &&
          row.complete === undefined &&
          projection.complete !== false
        )) ||
      !matchesSubmittedScope(row.scope, projection.scope) ||
      !equal(row.threatModel, projection.threatModel) ||
      !equal(row.findings, projection.findings) ||
      !equal(row.reviewState, inlineReview)
    )
      return;
    seen.add(name);
    return row;
  }
  let projection = projected(head.checkpoint, true);
  if (!projection) return false;
  if (!("inputCheckpoint" in head)) {
    if (entries.size > 2) return false;
    for (const name of entries.keys())
      if (!seen.has(name) && !submitted(name, projection, false)) return false;
    return true;
  }
  let input = head.inputCheckpoint;
  while (typeof input === "string") {
    const link = submitted(input, projection, true)?.publication;
    if (!isRecord(link) || Object.keys(link).length !== 2) return false;
    input = link.previousInputCheckpoint;
    if (link.previousCheckpoint === null && input === null)
      return seen.size === entries.size;
    projection = projected(link.previousCheckpoint, false);
    if (!projection) return false;
  }
  return false;
}
