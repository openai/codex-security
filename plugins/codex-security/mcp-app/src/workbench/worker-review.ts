import { basename, dirname } from "node:path";
import { isRecord } from "../record";
import type { openScanReadRoot } from "../scan-read-root";
import { trackingPortableRelativePath } from "../tracking-contract-compat";

// Current receipts can refer to either the worker's private output or a
// shared file rooted in the scan. Preserve an explicitly shared reference
// even if a same-named local file now exists.
export function prepareWorkerReview(
  root: ReturnType<typeof openScanReadRoot>,
  path: string,
  review: Record<string, unknown>,
) {
  const prefix = (basename(path) === "output" ? dirname(path) : path) + "/";
  function exists(name: string) {
    const file = root.openFile(name);
    if (!file) return false;
    file.close();
    return true;
  }
  const result = structuredClone(review);
  for (const key of [
    "surfaces",
    "deferred",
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
            !(name === "candidateId" && key === "surfaces") &&
            !(name === "provenance" && inherited.length && key === "surfaces"),
        )
      )
        return;
      if (!("receiptRefs" in row)) {
        if (inherited.length) return;
        continue;
      }
      if (!Array.isArray(row.receiptRefs) || key !== "surfaces") return;
      const refs: string[] = [];
      for (const value of row.receiptRefs) {
        if (
          typeof value !== "string" ||
          !value.startsWith("artifacts/") ||
          trackingPortableRelativePath(value, "coverage receipt") !== value
        )
          return;
        const options =
          value.startsWith(prefix) || inherited.includes(value)
            ? [value]
            : [path + "/" + value, value];
        const ref = options.find(exists);
        if (!ref) return;
        refs.push(ref);
      }
      row.receiptRefs = refs;
      if (inherited.length) row.provenance = {};
    }
  }
  return result;
}
