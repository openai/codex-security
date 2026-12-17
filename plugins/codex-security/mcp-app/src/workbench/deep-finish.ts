import { openScanReadRoot } from "../scan-read-root";
import { getWorkerOutputs } from "./worker-archives";
import { replacedAttempt } from "./quota-state";
import { lstatSync } from "node:fs";
import { checkManifest, discoveryArtifacts } from "./deep-manifest";
import { join } from "node:path";
import * as z from "zod/v4";
import {
  cancelActiveWorkers,
  DeepStateUnavailable,
  requireGeneration,
} from "./deep-coordinator";
import { checkedPath, timestamp, upsert } from "./deep-workers";
import type { DeepState } from "./deep-state";
import { completionTime } from "./completion-time";
import type { DatabaseSync } from "node:sqlite";

export function requireDeepScanWorkersFinished(
  db: DatabaseSync,
  scanId: string,
  reason: "saturated" | "capped",
  hasOmittedWorkers = false,
) {
  // A failed reduction is superseded only after every input has a
  // successful replacement. An empty failed reduction is never superseded.
  const failed = db
    .prepare(
      `
    SELECT 1 FROM deep_scan_workers AS failed
    WHERE failed.scan_id=? AND failed.status='failed'
      AND (? != 'saturated' OR failed.kind != 'discovery')
      AND (failed.kind != 'dedup' OR
        NOT EXISTS (SELECT 1 FROM deep_scan_dedup_inputs WHERE dedup_worker_id=failed.id)
        OR EXISTS (
          SELECT 1 FROM deep_scan_dedup_inputs i WHERE i.dedup_worker_id=failed.id
            AND NOT EXISTS (
              SELECT 1 FROM deep_scan_dedup_inputs replacement
              JOIN deep_scan_workers w ON w.scan_id=replacement.scan_id AND w.id=replacement.dedup_worker_id
              WHERE replacement.scan_id=failed.scan_id AND replacement.discovery_worker_id=i.discovery_worker_id
                AND w.kind='dedup' AND w.status='succeeded'
            )
        )
      ) LIMIT 1`,
    )
    .get(scanId, reason);
  if (failed)
    throw new Error("Deep Scan cannot finish after a worker has failed.");
  const pending = db
    .prepare(
      `
    SELECT max(status IN ('queued','running')) AS active, max(merge_state='merging') AS merging,
      max(kind='discovery' AND merge_state='buffered') AS buffered
    FROM deep_scan_workers WHERE scan_id=?`,
    )
    .get(scanId)!;
  if (pending.active)
    throw new Error("Deep Scan cannot finish while workers are active.");
  if (pending.merging)
    throw new Error(
      "Deep Scan cannot finish while discovery output is merging.",
    );
  if (reason === "capped") {
    if (hasOmittedWorkers)
      throw new Error(
        "Deep Scan capped completion cannot declare omitted buffered workers.",
      );
    if (pending.buffered)
      throw new Error(
        "Deep Scan cannot finish capped while discovery output remains buffered.",
      );
  }
}

export const finish = z.strictObject({
  scanId: upsert.shape.scanId,
  coordinatorGeneration: upsert.shape.coordinatorGeneration,
  terminalReason: z.enum(["capped", "saturated"]),
  manifestPath: upsert.shape.promptPath,
  stagedManifestPath: upsert.shape.promptPath.optional(),
  omittedWorkerId: z.array(upsert.shape.workerId).default([]),
});

export function deadlineReached(state: DeepState) {
  const start = completionTime(state.createdAt);
  if (!start) throw new DeepStateUnavailable();
  const seconds =
    Date.now() / 1000 -
    start.second -
    Number("0." + start.fraction.slice(0, 6));
  const deadline = state.config.maxTimeHours * 3600;
  return seconds >= deadline;
}

export function finishDeepScan(
  db: DatabaseSync,
  dir: string,
  args: z.infer<typeof finish>,
  state: DeepState,
  requireRunning: () => void,
) {
  const { scanId, manifestPath, terminalReason: reason } = args;
  const omitted = new Set(args.omittedWorkerId);
  if (omitted.size !== args.omittedWorkerId.length)
    throw new Error("Omitted Deep Scan worker IDs must be unique.");
  requireGeneration(state.coordinatorGeneration, args.coordinatorGeneration);
  const standard = manifestPath === join(dir, "scan-manifest.json");
  checkManifest(
    dir,
    manifestPath,
    args.stagedManifestPath,
    "Deep Scan coordinator manifest path",
  );
  const buffered = db
    .prepare(
      "SELECT id FROM deep_scan_workers WHERE scan_id=? AND kind='discovery' AND merge_state='buffered'",
    )
    .all(scanId);
  const matches =
    buffered.length === omitted.size &&
    buffered.every((row) => omitted.has(String(row.id)));
  if (state.status === "succeeded") {
    if (
      state.terminalReason !== reason ||
      (state.manifestPath !== null && state.manifestPath !== manifestPath) ||
      !matches
    )
      throw new Error(
        "Deep Scan terminal state is immutable; finish must exactly replay its terminal reason, manifest path, and omitted worker IDs.",
      );
    if (state.manifestPath === null)
      db.prepare(
        "UPDATE deep_scan_runs SET manifest_path=?,updated_at=? WHERE scan_id=?",
      ).run(manifestPath, timestamp(), scanId);
    return;
  }
  requireRunning();
  if (state.error !== null) throw new Error(state.error);
  if (reason === "saturated" && state.noNewStreak < state.config.stopAfterNoNew)
    throw new Error(
      "Deep Scan cannot finish saturated before reaching its no-new-findings threshold.",
    );
  const deadline = reason === "capped" && deadlineReached(state);
  if (
    reason === "capped" &&
    state.dispatchedCount < state.config.maxDiscoveryRuns &&
    !deadline
  ) {
    throw new Error(
      "Deep Scan cannot finish capped before reaching its configured maximum.",
    );
  }
  const artifacts = standard ? null : discoveryArtifacts(dir, true);
  if (standard)
    checkedPath(
      dir,
      join(dir, "findings.json"),
      "Canonical parent findings.json",
    );
  const zero =
    deadline &&
    state.completionSequence === 0 &&
    (!artifacts || lstatSync(artifacts.candidateLedgerPath).size === 0);
  if (
    !zero &&
    !db
      .prepare(
        "SELECT 1 FROM deep_scan_workers WHERE scan_id=? AND kind='dedup' AND status='succeeded' LIMIT 1",
      )
      .get(scanId)
  )
    throw new Error("Deep Scan cannot finish without a saved iteration.");
  const now = timestamp();
  if (reason === "saturated") cancelActiveWorkers(db, scanId, now);
  requireDeepScanWorkersFinished(db, scanId, reason, omitted.size > 0);
  if (reason === "saturated" && !matches)
    throw new Error(
      "Deep Scan saturated completion must exactly identify all buffered discovery workers with --omitted-worker-id.",
    );
  const transition = () => {
    const completedAt = timestamp();
    db.prepare(
      `UPDATE deep_scan_runs SET status='succeeded',phase='terminal',terminal_reason=?,
     manifest_path=?,completed_at=?,updated_at=? WHERE scan_id=?`,
    ).run(reason, manifestPath, completedAt, completedAt, scanId);
  };
  // A saved reduction only needs extra evidence from unfinished reviews.
  if (
    deadline &&
    (zero ||
      (standard &&
        db
          .prepare(
            "SELECT 1 FROM deep_scan_workers WHERE scan_id=? AND kind='discovery' AND status='canceled' LIMIT 1",
          )
          .get(scanId)))
  )
    return {
      kind: "deadline" as const,
      now,
      preserveReduction: !zero,
      allowEmpty: !standard,
      transition,
    };
  if (state.coordinatorGeneration > 1) warnAboutCheckpoints(db, scanId, dir);
  transition();
}

// Unaccepted checkpoints stay available for inspection. Only deadline
// recovery incorporates them into the published report.
function warnAboutCheckpoints(db: DatabaseSync, scanId: string, dir: string) {
  const workers = db
    .prepare(
      "SELECT json_quote(artifact_dir) AS path,attempt FROM deep_scan_workers WHERE scan_id=? AND kind='discovery' AND status='canceled' AND error_message=?",
    )
    .all(scanId, replacedAttempt);
  if (!workers.length) return;
  let warning;
  try {
    const root = openScanReadRoot(dir, true);
    try {
      if (
        !workers.some((worker) => {
          const outputs = getWorkerOutputs(
            dir,
            {
              kind: "discovery",
              attempt: Number(worker.attempt),
              artifactDir: JSON.parse(String(worker.path)),
            },
            root,
          );
          if (!outputs) throw new Error("Invalid worker output");
          return outputs.some(
            ({ path }) =>
              root.readOptionalDirectory(path + "/checkpoints").length > 0,
          );
        })
      )
        return;
      warning =
        "Unfinished reviews saved checkpoints before the scan resumed. Check the saved drafts for leads that still need verification.";
    } finally {
      root.close();
    }
  } catch {
    warning =
      "Could not check for unfinished review checkpoints after resuming the scan.";
  }
  db.prepare(
    `UPDATE scans SET completion_warnings_json=json_insert(completion_warnings_json,'$[#]',?)
      WHERE id=? AND NOT EXISTS (SELECT 1 FROM json_each(completion_warnings_json) WHERE value=?)`,
  ).run(warning, scanId, warning);
}
