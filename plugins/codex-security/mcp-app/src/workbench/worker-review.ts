import { basename, dirname } from "node:path";
import { surfaceDispositionSchema } from "../artifact-contracts";
import { recordReceiptPath } from "../coverage-publication";
import { isNonEmptyString, isRecord } from "../record";
import type { openScanReadRoot } from "../scan-read-root";
import { portableRelativePath } from "../contract-values";

// The links each kind of parent row can have.
const rowLinks: Record<string, string[]> = {
  surfaces: ["candidateId", "receiptRefs"],
  deferred: ["candidateId"],
  resolvedDeferred: ["candidateId"],
  explicitExclusions: [],
  openQuestions: [],
};

// Current receipts can refer to either the worker's private output or a
// shared file rooted in the scan. Preserve an explicitly shared reference
// even if a same-named local file now exists.
export function prepareWorkerReview(
  root: ReturnType<typeof openScanReadRoot>,
  path: string,
  active: string,
  review: Record<string, unknown>,
  warnings: string[],
  deadlinePaths: Map<string, string> | undefined,
) {
  const prefix =
    (basename(active) === "output" ? dirname(active) : active) + "/";
  const result = structuredClone(review);
  for (const [key, own] of Object.entries(rowLinks)) {
    const rows = result[key];
    if (rows === undefined) continue;
    if (!Array.isArray(rows)) return;
    const ids = new Set<string>();
    for (const row of rows) {
      if (!isRecord(row)) {
        if (key === "openQuestions" && typeof row === "string") continue;
        return;
      }
      if (typeof row.id === "string") {
        if (ids.has(row.id)) return;
        ids.add(row.id);
      }
      if (
        deadlinePaths &&
        key === "surfaces" &&
        !surfaceDispositionSchema.safeParse(row.disposition).success
      ) {
        warnings.push(
          `Could not verify a worker review disposition in ${path}.`,
        );
        row.disposition = "needs_follow_up";
      }
      if (deadlinePaths && !isNonEmptyString(row.candidateId))
        delete row.candidateId;
      const inherited =
        key === "surfaces" &&
        isRecord(row.provenance) &&
        (deadlinePaths || Object.keys(row.provenance).length === 1) &&
        Array.isArray(row.provenance.scanReceiptRefs)
          ? row.provenance.scanReceiptRefs
          : [];
      const links = Object.keys(row).filter(
        (name) =>
          (name === "receiptRefs" ||
            /candidate|workerId|provenance|finding/iu.test(name)) &&
          !own.includes(name) &&
          !(name === "provenance" && inherited.length),
      );
      // Workers can attach proof and links to any row. At the deadline, keep
      // these in the worker files, out of parent rows.
      if (deadlinePaths) for (const name of links) delete row[name];
      else if (links.length) return;
      if (!("receiptRefs" in row)) {
        if (inherited.length) return;
        continue;
      }
      if (!Array.isArray(row.receiptRefs)) {
        warnings.push(`Skipped malformed receipt references in ${path}.`);
        row.disposition = "needs_follow_up";
        row.receiptRefs = [];
        continue;
      }
      const refs: string[] = [];
      for (const [index, value] of row.receiptRefs.entries()) {
        try {
          if (
            typeof value !== "string" ||
            !value.startsWith("artifacts/") ||
            portableRelativePath(value, "coverage receipt") !== value
          )
            throw new Error("expected a portable path under artifacts/");
          // A retry moves its predecessor's output and receipts together.
          // Never resolve the earlier scan-relative reference against the
          // new output, even if that file has since been recreated.
          const refPath = value.startsWith(active + "/")
            ? path + value.slice(active.length)
            : value;
          const options =
            refPath.startsWith(prefix) || inherited.includes(refPath)
              ? [refPath]
              : [path + "/" + refPath, refPath];
          const ref = options.find((name) => root.hasFile(name));
          if (!ref) throw new Error("missing artifact");
          if (deadlinePaths) recordReceiptPath(deadlinePaths, ref);
          refs.push(ref);
        } catch (error) {
          warnings.push(
            `Skipped malformed coverage receipt ${index + 1} for ${path}/${String(row.id)}: ${(error as Error).message}`,
          );
          row.disposition = "needs_follow_up";
        }
      }
      row.receiptRefs = refs;
      if (inherited.length) delete row.provenance;
    }
  }
  return result;
}
