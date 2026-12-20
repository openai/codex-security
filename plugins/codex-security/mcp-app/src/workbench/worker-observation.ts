import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import {
  normalizedScanRelativePath,
  portableRelativePath,
} from "../contract-values";
import { archivedPath } from "./deep-manifest";
import { isRecord } from "../record";
import { surfaceDispositionSchema } from "../artifact-contracts";
import { openScanReadRoot } from "../scan-read-root";
import type { CompletionScan } from "./completion-binding";
import { trustedRoot } from "./finding-artifacts";
import { getWorkerOutputs } from "./worker-archives";
import { hasFindingLocations, type LocatedFinding } from "../finding-scope";
import { selectWorkerCheckpoint } from "./worker-checkpoint";
import { prepareWorkerReview } from "./worker-review";
import { readWorkerDraft } from "./deep-worker-history";

type Fields = Record<string, unknown>;
export type Observations = {
  sources: Record<string, { digest: string; observedAtNs: string }>;
  heads: Record<string, string>;
};
export type WorkerDraft = {
  workerId: string;
  attempt: number;
  accepted: boolean;
  model?: { source: string; value: Fields };
  findings: LocatedFinding[];
  review: Fields;
};

export type SavedWorker = {
  id: string;
  kind: string;
  status: string;
  attempt: number;
  artifactDir: string;
  resultManifestPath: string | null;
  completedAt: string | null;
};

export function savedWorkers(db: DatabaseSync, scanId: string) {
  // Keep opaque IDs and paths intact across SQLite bindings.
  return db
    .prepare(
      `SELECT json_object('id',id,'kind',kind,'status',status,'attempt',attempt,
    'artifactDir',artifact_dir,'resultManifestPath',result_manifest_path,'completedAt',completed_at) AS item
    FROM deep_scan_workers WHERE scan_id=? ORDER BY created_at,id`,
    )
    .all(scanId)
    .map((row) => JSON.parse(String(row.item)) as SavedWorker);
}

// Only independent discovery results can be joined without reconciling
// reducer decisions or candidate ancestry.
export function observeWorkers(
  db: DatabaseSync,
  scan: CompletionScan,
  preserveReduction = false,
  deadline = false,
) {
  const dir = String(scan.scan_dir);
  if (scan.mode !== "deep") return;
  const rows = savedWorkers(db, String(scan.id));
  const workers = preserveReduction
    ? rows.filter(
        (row) => row.kind === "discovery" && row.status === "canceled",
      )
    : rows;
  if (!workers.length && preserveReduction) return;
  const drafts: WorkerDraft[] = [];
  const warnings: string[] = [];
  // Unsealed reviews are projected in worker order into one receipt namespace.
  const receiptPaths =
    deadline && !preserveReduction ? new Map<string, string>() : undefined;
  const observations: Observations = { sources: {}, heads: {} };
  const saved = new Map<string, Buffer>();
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root)) return;
    const roots: string[] = [];
    for (const row of workers) {
      // A setup worker may use the scan root itself. It contributes context,
      // never discovery evidence, so don't open its output as a worker draft.
      if (row.kind === "setup") continue;
      if (row.kind !== "discovery") return;
      row.artifactDir = archivedPath(dir, row.artifactDir);
      row.resultManifestPath = archivedPath(dir, row.resultManifestPath);
      const outputs = getWorkerOutputs(dir, row, root);
      if (!outputs) return;
      if (
        row.resultManifestPath !== null &&
        row.resultManifestPath !== join(row.artifactDir, "result.json")
      )
        return;
      const attempts: WorkerDraft[] = [];
      // At the deadline every canceled attempt is an unaccepted observation.
      // Its receipts and review links are resolved in its own output directory.
      const recoverRetries = deadline && row.status === "canceled";
      let currentHeadOnly = false;
      let partial = true;
      let reviewed = false;
      for (const { path, attempt, archived } of outputs) {
        if (
          roots.some(
            (previous) =>
              previous === path ||
              path.startsWith(previous + "/") ||
              previous.startsWith(path + "/"),
          )
        )
          return;
        roots.push(path);
        const evidence = selectWorkerCheckpoint(
          scan,
          root,
          path,
          observations,
          saved,
          warnings,
          deadline,
          !archived && row.status !== "succeeded" && !row.resultManifestPath,
        );
        if (!evidence) return;
        const { payload, hasResult, model } = evidence;
        if (!payload) continue;
        // A published reducer or a partial result with revision history
        // cannot be treated as this worker's independent observation.
        if (
          payload.scanId !== scan.id ||
          Object.keys(payload).some(
            (key) =>
              ![
                "scanId",
                "findings",
                "reviewState",
                "coverage",
                "complete",
                "scope",
                "threatModel",
              ].includes(key),
          )
        )
          return;
        const draft = readWorkerDraft(
          payload,
          evidence.history,
          (review, paths = receiptPaths) =>
            prepareWorkerReview(
              root,
              path,
              outputs[0]!.path,
              review,
              warnings,
              paths,
            ),
          deadline,
        );
        if (!draft) return;
        const { review: prepared, complete } = draft;
        // Keep the accepted reduction strict. Recover invalid dispositions
        // only in the canceled worker reviews being added to it.
        if (preserveReduction && Array.isArray(prepared.surfaces))
          for (const surface of prepared.surfaces)
            if (
              !surfaceDispositionSchema.safeParse(surface.disposition).success
            ) {
              warnings.push(
                `Could not verify the review disposition for ${path}/${String(surface.id)}.`,
              );
              surface.disposition = "needs_follow_up";
            }
        // A local writeup must never be rebound to the parent's same-named file.
        const findings = structuredClone(draft.findings).filter(
          (item, index): item is LocatedFinding => {
            const valid =
              typeof item.title === "string" &&
              hasFindingLocations(item) &&
              (item.identity === undefined || isRecord(item.identity));
            if (!valid)
              warnings.push(
                `Skipped malformed finding ${index + 1} in ${path}: invalid title, locations or identity.`,
              );
            if (
              valid &&
              !item.locations.some(
                (location) =>
                  normalizedScanRelativePath(location.path) !== undefined,
              )
            ) {
              warnings.push(`Skipped out-of-scope finding from ${path}.`);
              return false;
            }
            return valid;
          },
        );
        for (const item of findings) {
          if (!("writeup" in item)) continue;
          const raw = isRecord(item.writeup)
            ? item.writeup.reportPath
            : undefined;
          delete item.writeup;
          try {
            if (typeof raw !== "string")
              throw new Error("expected a report path");
            const name =
              path + "/" + portableRelativePath(raw, "worker writeup");
            if (!root.hasFile(name)) throw new Error("file not found");
            warnings.push(`Retained worker writeup at ${name}.`);
          } catch (error) {
            warnings.push(
              `Skipped malformed writeup in ${path}: ${(error as Error).message}.`,
            );
          }
        }
        if (!archived) currentHeadOnly = !hasResult;
        // Archives have distinct attempt numbers, but the active output can overlap.
        if (attempts[0]?.attempt === attempt) return;
        if (!recoverRetries) {
          partial &&= complete === false && !model;
          if (attempts.length && !partial) return;
          if (
            attempts.some(
              (item) =>
                isDeepStrictEqual(item.review, prepared) &&
                isDeepStrictEqual(item.findings, findings),
            )
          )
            continue;
          const hasReview = Object.values(prepared).some(
            (value) => Array.isArray(value) && value.length,
          );
          if (reviewed && hasReview) return;
          reviewed ||= hasReview;
        }
        attempts.push({
          workerId: row.id,
          attempt,
          model,
          findings,
          review: prepared,
          accepted:
            !archived &&
            !!hasResult &&
            (complete === true || complete === undefined) &&
            row.status === "succeeded" &&
            row.resultManifestPath !== null,
        });
      }
      // A loose current result precedes the archives. Current checkpoint
      // files alone follow the archives in the workbench's source order.
      if (currentHeadOnly && attempts.length > 1)
        attempts.push(attempts.shift()!);
      for (const attempt of attempts) drafts.push(attempt);
    }
    const { dev, ino } = root.verify();
    return { drafts, observations, saved, warnings, identity: { dev, ino } };
  } finally {
    root.close();
  }
}
