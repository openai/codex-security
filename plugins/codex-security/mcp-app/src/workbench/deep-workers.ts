import { isSubscriptionLimit } from "../deep-scan/errors";
import { pluginRunning } from "./quota-state";
import { recordDeepIterationUpdates } from "./finding-updates";
import { workerKindSchema, workerStatusSchema } from "../deep-scan/response.js";
import {
  type PersistedDeepScanWorker,
  replaceableFailureKinds,
} from "../deep-scan/types.js";
import type { DeepState } from "./deep-state";
import { lstatSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { optionalText } from "./scan-text";
import { linkedParent } from "../helpers/inventory-paths";
import { windowsUnsafePathComponent } from "../windows-path";
import { requireScanDirectory } from "./scan-archive";

const id = z.guid().refine((value) => value === value.toLowerCase());
const path = z
  .string()
  .refine(
    (value) =>
      isAbsolute(value) &&
      resolve(value) === value &&
      value.isWellFormed() &&
      !value.includes("\0"),
  );
const mutation = {
  scanId: id,
  workerId: id,
  coordinatorGeneration: z.int().positive().optional(),
};
export const upsert = z.strictObject({
  ...mutation,
  kind: workerKindSchema,
  status: workerStatusSchema,
  promptPath: path,
  artifactDir: path,
  resultManifestPath: path.optional(),
  attempt: z.int().nonnegative().optional(),
  sdkThreadId: z.string().optional(),
  errorMessage: z.string().optional(),
  terminalFailure: z.boolean().optional(),
  coordinatorShutdown: z.boolean().optional(),
  replaceableFailureKind: z.enum(replaceableFailureKinds).optional(),
});
export const iteration = z.strictObject({
  ...mutation,
  resultManifestPath: path,
  inputWorkerId: z.array(id).min(1),
  noNewStreak: z.int().nonnegative(),
  consecutiveErrors: z.int().nonnegative(),
});

export interface Worker extends Pick<
  PersistedDeepScanWorker,
  | "id"
  | "kind"
  | "status"
  | "promptPath"
  | "artifactDir"
  | "attempt"
  | "mergeState"
> {
  scanId?: string;
  sdkThreadId: string | null;
  error: string | null;
  resultManifestPath: string | null;
  completionSequence: number | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
  startedAt: string | null;
}

export function checkedPath(
  root: string,
  path: string,
  label: string,
  directory = false,
) {
  const invalid = `${label} must be an existing path inside the scan directory.`;
  let real: Buffer;
  try {
    real = realpathSync.native(path, { encoding: "buffer" });
  } catch {
    throw new Error(invalid);
  }
  requireScanDirectory(root);
  const canonical =
    process.platform === "win32" ? realpathSync.native(root) : root;
  const prefix = Buffer.from(
    canonical.endsWith(sep) ? canonical : canonical + sep,
  );
  if (
    !real.equals(Buffer.from(canonical)) &&
    !real.subarray(0, prefix.length).equals(prefix)
  )
    throw new Error(invalid);
  if (
    process.platform === "win32"
      ? windowsUnsafePathComponent(path) ||
        relative(path, real.toString()) !== "" ||
        linkedParent(root, path)
      : !real.equals(Buffer.from(path))
  )
    throw new Error(`${label} must be a canonical non-symlink path.`);
  const metadata = lstatSync(path, { throwIfNoEntry: false });
  if (directory ? !metadata?.isDirectory() : !metadata?.isFile())
    throw new Error(
      `${label} must be a ${directory ? "directory" : "regular file"}.`,
    );
}

const checkpointMessage =
  "Deep Scan checkpoints are recorded with record-deep-scan-iteration.";
const terminal = (status: Worker["status"] | DeepState["status"]) =>
  status === "succeeded" || status === "failed" || status === "canceled";
// Keep the persisted fractional width when ordering workers by creation time.
export const timestamp = () => new Date().toISOString().replace("Z", "000Z");

export function upsertWorker(
  db: DatabaseSync,
  root: string,
  args: z.infer<typeof upsert>,
  run: DeepState,
  existing: Worker | undefined,
  digest: string | null,
  requireRunning: () => void,
) {
  const {
    scanId,
    workerId,
    kind,
    status,
    promptPath,
    artifactDir,
    terminalFailure,
    coordinatorShutdown,
    replaceableFailureKind,
  } = args;
  // Shutdown may interrupt a retry. Its marker is only a fallback diagnosis.
  const error =
    (coordinatorShutdown ? existing?.error : null) ??
    optionalText(args.errorMessage);
  if (terminalFailure && (status !== "failed" || !error))
    throw new Error(
      "A terminal worker failure requires failed status and an error message.",
    );
  if (coordinatorShutdown && (status !== "canceled" || replaceableFailureKind))
    throw new Error(
      "A coordinator shutdown requires a canceled worker without a replaceable failure.",
    );
  if (
    replaceableFailureKind &&
    (kind !== "discovery" ||
      status !== "canceled" ||
      !existing ||
      !["running", "canceled"].includes(existing.status) ||
      !error)
  )
    throw new Error(
      "A replaceable Deep Scan failure requires a running discovery worker, canceled status, and an error message.",
    );
  const repeat = existing?.status === status && terminal(status);
  const cleanup =
    existing &&
    ["queued", "running", "canceled"].includes(existing.status) &&
    status === "canceled" &&
    (terminal(run.status) || run.status === "interrupted");
  if (!repeat && !cleanup) requireRunning();
  checkedPath(root, promptPath, "Worker prompt path");
  checkedPath(root, artifactDir, "Worker artifact directory", true);
  if (args.resultManifestPath)
    checkedPath(root, args.resultManifestPath, "Worker result manifest path");

  const now = timestamp();
  const running = status === "running";
  const attempt = args.attempt ?? existing?.attempt ?? (running ? 1 : 0);
  const current = attempt === existing?.attempt ? existing : undefined;
  const result = args.resultManifestPath ?? current?.resultManifestPath ?? null;
  const thread = optionalText(args.sdkThreadId, 512);
  const attemptError =
    "A running Deep Scan worker attempt must be at least one.";
  if (!existing) {
    if (kind === "dedup") throw new Error(checkpointMessage);
    if (!running && status !== "queued")
      throw new Error("A new Deep Scan worker must be queued or running.");
    if (
      kind === "setup" &&
      db
        .prepare(
          "SELECT 1 FROM deep_scan_workers WHERE scan_id=? AND kind='setup'",
        )
        .get(scanId)
    )
      throw new Error("A Deep Scan can have only one setup worker.");
    if (running && attempt < 1) throw new Error(attemptError);
    if (kind === "discovery") {
      if (run.dispatchedCount >= run.config.maxDiscoveryRuns)
        throw new Error("Deep Scan maximum discovery runs has been reached.");
      db.prepare(
        `UPDATE deep_scan_runs SET discovery_runs_dispatched = discovery_runs_dispatched + 1,
        phase = 'discovery', updated_at = ? WHERE scan_id = ?`,
      ).run(now, scanId);
    }
    db.prepare(
      `INSERT INTO deep_scan_workers (id, scan_id, kind, status, prompt_path, artifact_dir, attempt,
      sdk_thread_id, result_manifest_path, error_message, created_at, started_at, updated_at,instruction_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    ).run(
      workerId,
      scanId,
      kind,
      status,
      promptPath,
      artifactDir,
      attempt,
      thread,
      result,
      error,
      now,
      running ? now : null,
      now,
      digest,
    );
    return;
  }

  if (existing.scanId !== scanId || existing.kind !== kind)
    throw new Error(
      "Deep Scan worker identity does not match its persisted run and kind.",
    );
  if (
    existing.promptPath !== promptPath ||
    existing.artifactDir !== artifactDir
  )
    throw new Error(
      "Deep Scan worker prompt and artifact paths are immutable.",
    );
  if (repeat) {
    if (
      attempt !== existing.attempt ||
      result !== existing.resultManifestPath ||
      (thread !== null && thread !== existing.sdkThreadId) ||
      (error !== null && error !== existing.error)
    )
      throw new Error("Deep Scan worker terminal state is immutable.");
    return;
  }
  if (
    terminal(existing.status) ||
    (existing.status === "queued" && status === "succeeded") ||
    (existing.status === "running" && status === "queued")
  )
    throw new Error(
      `Deep Scan worker cannot transition from ${existing.status} to ${status}.`,
    );
  if (attempt < existing.attempt)
    throw new Error("Deep Scan worker attempt cannot decrease.");
  if (running && attempt < 1) throw new Error(attemptError);
  if (kind === "dedup" && status === "succeeded")
    throw new Error(checkpointMessage);

  let { completionSequence, mergeState } = existing;
  if (kind === "discovery" && status === "succeeded") {
    if (result === null)
      throw new Error(
        "A successful Deep Scan worker requires a result manifest.",
      );
    if (!args.resultManifestPath)
      checkedPath(root, result, "Worker result manifest path");
    if (completionSequence === null) {
      completionSequence = run.completionSequence + 1;
      mergeState = "buffered";
      db.prepare(
        `UPDATE deep_scan_runs SET completion_sequence = ?, phase = 'discovery',
         consecutive_errors = 0, updated_at = ? WHERE scan_id = ?`,
      ).run(completionSequence, now, scanId);
    }
  } else if (replaceableFailureKind) {
    db.prepare(
      `UPDATE deep_scan_runs SET consecutive_errors = consecutive_errors + 1, updated_at = ?
      WHERE scan_id = ?`,
    ).run(now, scanId);
  } else if (
    kind === "dedup" &&
    status === "failed" &&
    existing.status === "running"
  ) {
    db.prepare(
      `UPDATE deep_scan_workers SET merge_state = 'buffered', updated_at = ?
      WHERE scan_id = ? AND kind = 'discovery' AND status = 'succeeded' AND merge_state = 'merging'
      AND id IN (SELECT discovery_worker_id FROM deep_scan_dedup_inputs WHERE scan_id = ? AND dedup_worker_id = ?)`,
    ).run(now, scanId, scanId, workerId);
    db.prepare(
      "UPDATE deep_scan_runs SET phase = 'discovery', updated_at = ? WHERE scan_id = ?",
    ).run(now, scanId);
  }
  db.prepare(
    `UPDATE deep_scan_workers SET status = ?, result_manifest_path = ?, attempt = ?, sdk_thread_id = ?,
    completion_sequence = ?, merge_state = ?, error_message = ?, stop_reason = ?,
    instruction_digest = CASE WHEN started_at IS NULL THEN ? ELSE instruction_digest END, started_at = ?, completed_at = ?, updated_at = ?
    WHERE id = ?`,
  ).run(
    status,
    result,
    attempt,
    thread ?? current?.sdkThreadId ?? null,
    completionSequence,
    mergeState,
    error ?? (status === "succeeded" ? null : existing.error),
    coordinatorShutdown
      ? "coordinator_shutdown"
      : status === "canceled"
        ? "canceled"
        : null,
    digest,
    existing.startedAt || (running ? now : null),
    terminal(status) ? now : existing.completedAt,
    now,
    workerId,
  );
  if (terminalFailure) {
    // Preserve a permanent denial even if a sibling hit its allowance first.
    const supersedes =
      isSubscriptionLimit(run.error) && !isSubscriptionLimit(error);
    db.prepare(
      `UPDATE deep_scan_runs SET error_message = ? WHERE scan_id = ? AND
      (error_message IS NULL OR (? AND EXISTS(SELECT 1 FROM scans WHERE id=? AND ${pluginRunning})))`,
    ).run(error, scanId, Number(supersedes), scanId);
  }
}

export function recordIteration(
  db: DatabaseSync,
  root: string,
  args: z.infer<typeof iteration>,
  existing: Worker | undefined,
) {
  const {
    scanId,
    workerId,
    resultManifestPath: result,
    inputWorkerId: inputs,
  } = args;
  checkedPath(root, result, "Iteration result");
  if (existing) {
    if (existing.scanId !== scanId || existing.resultManifestPath !== result)
      throw new Error("Iteration already belongs to another result.");
    const saved = db
      .prepare(
        "SELECT discovery_worker_id FROM deep_scan_dedup_inputs WHERE dedup_worker_id = ? ORDER BY input_order",
      )
      .all(workerId);
    if (
      saved.length !== inputs.length ||
      saved.some((row, index) => row.discovery_worker_id !== inputs[index])
    )
      throw new Error("Iteration already belongs to other completed scans.");
    return;
  }
  const now = timestamp();
  db.prepare(
    `INSERT INTO deep_scan_workers (id, scan_id, kind, status, prompt_path, artifact_dir, result_manifest_path,
    created_at,completed_at,updated_at) VALUES (?,?,'dedup','succeeded',?,?,?,?,?,?)`,
  ).run(workerId, scanId, result, dirname(result), result, now, now, now);
  const merge =
    db.prepare(`UPDATE deep_scan_workers SET merge_state = 'merged', updated_at = ?
    WHERE scan_id = ? AND id = ? AND kind = 'discovery' AND status = 'succeeded' AND merge_state = 'buffered'`);
  const input = db.prepare(
    "INSERT INTO deep_scan_dedup_inputs VALUES (?, ?, ?, ?)",
  );
  inputs.forEach((id, index) => {
    if (merge.run(now, scanId, id).changes !== 1)
      throw new Error("Iteration input is not an unmerged completed scan.");
    input.run(scanId, workerId, id, index);
  });
  db.prepare(
    `UPDATE deep_scan_runs SET phase = 'discovery', consecutive_no_new = ?, consecutive_errors = ?, updated_at = ?
    WHERE scan_id = ?`,
  ).run(args.noNewStreak, args.consecutiveErrors, now, scanId);
  db.prepare(
    `UPDATE scan_progress SET deep_review_pass = COALESCE(deep_review_pass,0) + 1, updated_at = ?
    WHERE scan_id = ?`,
  ).run(now, scanId);
  recordDeepIterationUpdates(db, scanId, root, result);
}
