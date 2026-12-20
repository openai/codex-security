import { basename, dirname } from "node:path";
import { surfaceDispositionSchema } from "../artifact-contracts";
import { recordReceiptPath } from "../coverage-publication";
import { isRecord } from "../record";
import type { openScanReadRoot } from "../scan-read-root";
import { portableRelativePath } from "../contract-values";

const dispositions = new Set<unknown>(surfaceDispositionSchema.options);
export function invalidDisposition(row: Record<string, unknown>) {
  return !dispositions.has(row.disposition);
}

// Current receipts can refer to either the worker's private output or a
// shared file rooted in the scan. Preserve an explicitly shared reference
// even if a same-named local file now exists.
export function prepareWorkerReview(
  root: ReturnType<typeof openScanReadRoot>,
  path: string,
  active: string,
  review: Record<string, unknown>,
  warnings: string[],
  unsealedPaths: Map<string, string> | undefined,
  deadline: boolean,
) {
  const prefix =
    (basename(active) === "output" ? dirname(active) : active) + "/";
  const result = structuredClone(review);
  for (const key of [
    "surfaces",
    "deferred",
    "resolvedDeferred",
    "explicitExclusions",
    "openQuestions",
  ]) {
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
      // Worker drafts can attach partial or complete proof to pending and
      // closed candidates. Keep it in the worker files, out of parent rows.
      if (
        deadline &&
        (key === "deferred" || (key === "surfaces" && row.candidateId))
      ) {
        delete row.candidate;
        delete row.finding;
      }
      if (deadline && key === "surfaces" && invalidDisposition(row)) {
        warnings.push(
          `Could not verify a worker review disposition in ${path}.`,
        );
        row.disposition = "needs_follow_up";
      }
      const inherited =
        isRecord(row.provenance) &&
        Object.keys(row.provenance).length === 1 &&
        Array.isArray(row.provenance.scanReceiptRefs)
          ? row.provenance.scanReceiptRefs
          : [];
      if (
        Object.keys(row).some(
          (name) =>
            /candidate|workerId|provenance|finding/iu.test(name) &&
            !(
              name === "candidateId" &&
              ["surfaces", "deferred", "resolvedDeferred"].includes(key)
            ) &&
            !(name === "provenance" && inherited.length && key === "surfaces"),
        )
      )
        return;
      if (!("receiptRefs" in row)) {
        if (inherited.length) return;
        continue;
      }
      if (key !== "surfaces") return;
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
          if (unsealedPaths) recordReceiptPath(unsealedPaths, ref);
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
