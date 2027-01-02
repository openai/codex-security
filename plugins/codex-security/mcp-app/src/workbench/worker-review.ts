import { basename, dirname } from "node:path";
import { surfaceDispositionSchema } from "../artifact-contracts";
import { scanReceiptList } from "../artifact-scan-draft";
import { recordReceiptPath } from "../coverage-publication";
import { isNonEmptyString, isRecord } from "../record";
import type { openScanReadRoot } from "../scan-read-root";
import { portableRelativePath } from "../contract-values";

// The links each kind of parent row can have.
const workerLink = /candidate|workerId|provenance|finding/iu;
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
  for (const [key, allowed] of Object.entries(rowLinks)) {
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
      const { provenance } = row;
      const inherited = key === "surfaces" ? scanReceiptList(row) : [];
      if (inherited?.length && Object.keys(provenance ?? {}).length === 1)
        delete row.provenance;

      // At the deadline, keep worker-only links in the original checkpoint.
      for (const name of Object.keys(row)) {
        if (allowed.includes(name)) continue;
        if (name !== "receiptRefs" && !workerLink.test(name)) continue;
        if (!deadlinePaths) return;
        delete row[name];
      }
      if (deadlinePaths && !isNonEmptyString(row.candidateId))
        delete row.candidateId;

      const receipts = row.receiptRefs;
      if (!("receiptRefs" in row)) {
        if (inherited?.length === 0) continue;
        if (!deadlinePaths) return;
      }
      const shared = inherited && new Set(inherited);
      // Ambiguous ownership must never substitute a local receipt for shared evidence.
      if (
        !Array.isArray(receipts) ||
        !shared ||
        (deadlinePaths && !shared.isSubsetOf(new Set(receipts)))
      ) {
        warnings.push(`Skipped malformed receipt references in ${path}.`);
        row.disposition = "needs_follow_up";
        row.receiptRefs = [];
        continue;
      }
      const refs: string[] = [];
      for (const [index, value] of receipts.entries()) {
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
          const qualified = refPath.startsWith(prefix);
          if (!qualified && provenance !== undefined && !isRecord(provenance))
            throw new Error("invalid receipt provenance");
          const options =
            qualified || shared.has(refPath)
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
    }
  }
  return result;
}
