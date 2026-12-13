import { basename, join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import type { CompletionScan } from "./completion-binding";
import { trustedRoot } from "./finding-artifacts";
import { getWorkerOutputs } from "./worker-archives";
import { selectWorkerCheckpoint } from "./worker-checkpoint";
import { prepareWorkerReview } from "./worker-review";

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
  findings: Fields[];
  review: Fields;
};

export function savedWorkers(db: DatabaseSync, scanId: string) {
  // Keep opaque IDs and paths intact across SQLite bindings.
  return db
    .prepare(
      `SELECT json_object('id',id,'kind',kind,'status',status,'attempt',attempt,
    'artifactDir',artifact_dir,'resultManifestPath',result_manifest_path) AS item
    FROM deep_scan_workers WHERE scan_id=? ORDER BY created_at,id`,
    )
    .all(scanId)
    .map(
      (row) =>
        JSON.parse(String(row.item)) as {
          id: string;
          kind: string;
          status: string;
          attempt: number;
          artifactDir: string;
          resultManifestPath: string | null;
        },
    );
}

// Only independent discovery results can be joined without reconciling
// reducer decisions or candidate ancestry.
export function observeWorkers(
  db: DatabaseSync,
  scan: CompletionScan,
  preserveReduction = false,
) {
  const dir = String(scan.scan_dir);
  if (scan.mode !== "deep" || basename(dir).includes(".previous-")) return;
  const rows = savedWorkers(db, String(scan.id));
  const workers = preserveReduction
    ? rows.filter(
        (row) => row.kind === "discovery" && row.status === "canceled",
      )
    : rows;
  if (!workers.length && preserveReduction) return;
  const drafts: WorkerDraft[] = [];
  const observations: Observations = { sources: {}, heads: {} };
  const saved = new Map<string, Buffer>();
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root)) return;
    const roots: string[] = [];
    for (const row of workers) {
      if (row.kind !== "discovery" && row.kind !== "setup") return;
      const outputs = getWorkerOutputs(dir, row, (path) =>
        root.readDirectory(path),
      );
      if (!outputs) return;
      // Setup may contribute context but never publishes discovery evidence.
      if (row.kind === "setup") continue;
      if (
        row.resultManifestPath !== null &&
        row.resultManifestPath !== join(row.artifactDir, "result.json")
      )
        return;
      const attempts: WorkerDraft[] = [];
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
          dir,
          root,
          path,
          observations,
          saved,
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
          ) ||
          !Array.isArray(payload.findings) ||
          !payload.findings.every(isRecord)
        )
          return;
        const review =
          "reviewState" in payload ? payload.reviewState : payload.coverage;
        if (!isRecord(review)) return;
        const prepared = prepareWorkerReview(
          root,
          path,
          outputs[0]!.path,
          review,
        );
        if (!prepared) return;
        if (!archived) currentHeadOnly = !hasResult;
        const previous = attempts[0];
        // Unfinished retries can preserve distinct reports, but never infer
        // review ownership or rank competing models across attempts.
        partial &&= payload.complete === false && !model;
        if (previous) {
          if (!partial || attempts.some((item) => item.attempt === attempt))
            return;
          if (
            isDeepStrictEqual(previous.findings, payload.findings) &&
            isDeepStrictEqual(previous.review, prepared)
          )
            continue;
        }
        const hasReview = Object.values(prepared).some(
          (value) => Array.isArray(value) && value.length,
        );
        if (reviewed && hasReview) return;
        reviewed ||= hasReview;
        attempts.push({
          workerId: row.id,
          attempt,
          model,
          findings: payload.findings,
          review: prepared,
          accepted:
            !archived &&
            !!hasResult &&
            payload.complete !== false &&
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
    root.verify();
    return { drafts, observations, saved };
  } finally {
    root.close();
  }
}
