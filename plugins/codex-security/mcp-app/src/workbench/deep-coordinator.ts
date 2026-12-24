import { isSubscriptionLimit } from "../deep-scan/errors";
import { discoveryDeadlineAt } from "../deep-scan/deadline";
import { hasSnapshot, pluginRunning } from "./quota-state";
import { getWorkerOutputs } from "./worker-archives";
import type { DeepState } from "./deep-state";
import { readdirSync } from "node:fs";
import { isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { checkManifest } from "./deep-manifest";
import { ledgerRecovery } from "./deep-ledger";
import { openScanReadRoot } from "../scan-read-root";
import { requireScanDirectory } from "./scan-archive";
import { timestamp, upsert, type Worker } from "./deep-workers";
import { microsecondKey, scanStartKey } from "./scan-summary";
import { stripScanText } from "./scan-text";

export class DeepStateUnavailable extends Error {
  constructor() {
    super("Cannot complete the operation with the saved Deep Scan state.");
  }
}

const identity = {
  scanId: upsert.shape.scanId,
  coordinatorGeneration: upsert.shape.coordinatorGeneration,
};
export const claim = z.strictObject({
  ...identity,
  threadId: z.string(),
  claimToken: z.string().optional(),
});
export const publicationFailure = z.strictObject({
  ...identity,
  message: z.string(),
});
export const failure = publicationFailure.extend({
  manifestPath: upsert.shape.promptPath.optional(),
  stagedManifestPath: upsert.shape.promptPath.optional(),
  deepStatus: z
    .enum(["failed", "interrupted", "usage_limit"])
    .default("failed"),
});

export function terminalFailureStatus({ deepStatus }: z.infer<typeof failure>) {
  return deepStatus === "usage_limit" ? "failed" : deepStatus;
}

export function requireOrchestrator(caller: string, owner: string | null) {
  if (caller !== owner)
    throw new Error(
      "A scan can only be orchestrated from its owning Codex thread.",
    );
}
export const deepClaimError =
  "Deep Scan orchestration is owned by another continuation.";

export function requireGeneration(generation: number, requested?: number) {
  if (generation === 1) {
    if (requested !== undefined)
      throw new Error("Deep Scan coordinator lease has not been claimed.");
  } else if (requested === undefined) {
    throw new Error(
      "Deep Scan mutation requires the current coordinator lease.",
    );
  } else if (generation !== requested) {
    throw new Error(
      "Deep Scan coordinator lease belongs to a newer generation.",
    );
  }
}

type Reader = ReturnType<typeof openScanReadRoot>;
function inspect<T>(dir: string, action: (root: Reader) => T) {
  try {
    requireScanDirectory(dir);
    const root = openScanReadRoot(dir, true);
    try {
      return action(root);
    } finally {
      root.close();
    }
  } catch {
    // A failed native read must not expire a lease or skip publication.
    throw new DeepStateUnavailable();
  }
}

function entries(root: Reader, directory: string) {
  return root
    .readOptionalDirectory(directory)
    .map((entry) => entry.name.toString());
}

function heartbeat(dir: string, generation: number): string | undefined {
  return inspect(dir, (root) => {
    const file = root.openFile(
      `artifacts/deep_discovery/coordinator-heartbeat-${generation}.json`,
    );
    if (!file) return;
    try {
      const value = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(
          Buffer.concat([...file.chunks()]),
        ),
      );
      if (value?.coordinatorGeneration !== generation) return;
      if (typeof value.updatedAt !== "string") return;
      if (scanStartKey(value.updatedAt)) return value.updatedAt;
    } catch {
      return;
    } finally {
      file.close();
    }
  });
}

function live(value: string, now: string, grace: number) {
  const key = scanStartKey(value);
  if (!key) throw new DeepStateUnavailable();
  // Persisted timestamps have microsecond resolution.
  const cutoff = new Date(Date.parse(now) - 1000 * grace).toISOString();
  return microsecondKey(key) > microsecondKey(scanStartKey(cutoff)!);
}

export function cancelActiveWorkers(
  db: DatabaseSync,
  scanId: string,
  now: string,
  reason: "canceled" | "coordinator_shutdown" = "canceled",
) {
  db.prepare(
    `UPDATE deep_scan_workers SET status='canceled', stop_reason=?, completed_at=?, updated_at=?
    WHERE scan_id=? AND status IN ('queued','running')`,
  ).run(reason, now, now, scanId);
}

const checkpointWorker = upsert
  .pick({ kind: true, artifactDir: true, attempt: true })
  .required();

// Unaccepted checkpoints remain inspectable. Only deadline recovery
// incorporates them into the published report.
export function warnAboutCheckpoints(
  db: DatabaseSync,
  scanId: string,
  dir: string,
) {
  const workers = db
    .prepare(
      `SELECT json_object('kind',kind,'attempt',attempt,'artifactDir',artifact_dir) AS worker
       FROM deep_scan_workers WHERE scan_id=? AND kind='discovery' AND status='canceled' AND recovered_at IS NOT NULL`,
    )
    .all(scanId);
  if (!workers.length) return;
  let warning;
  try {
    const saved = inspect(dir, (root) =>
      workers.some(({ worker }) => {
        const savedWorker = checkpointWorker.parse(JSON.parse(String(worker)));
        const outputs = getWorkerOutputs(dir, savedWorker, root);
        if (!outputs) throw new DeepStateUnavailable();
        return outputs.some(
          ({ path }) => entries(root, path + "/checkpoints").length,
        );
      }),
    );
    if (!saved) return;
    warning =
      "Unfinished reviews saved checkpoints before the scan resumed. Check the saved drafts for leads that still need verification.";
  } catch {
    warning =
      "Could not check for unfinished review checkpoints after resuming the scan.";
  }
  db.prepare(
    `UPDATE scans SET completion_warnings_json=json_insert(completion_warnings_json,'$[#]',?)
      WHERE id=? AND NOT EXISTS (SELECT 1 FROM json_each(completion_warnings_json) WHERE value=?)`,
  ).run(warning, scanId, warning);
}

function recover(
  db: DatabaseSync,
  scanId: string,
  dir: string,
  legacy: boolean,
  now: string,
) {
  const restore = inspect(dir, (root) => ledgerRecovery(root, db, scanId, dir));
  cancelActiveWorkers(db, scanId, now, "coordinator_shutdown");
  // Older workers only recorded a diagnosis. GLOB treats the underscore
  // literally. Generation 1 could also stop a worker without a message.
  const stopped = `(status='canceled' AND recovered_at IS NULL AND (
    stop_reason='coordinator_shutdown' OR (stop_reason IS NULL AND (
      error_message GLOB 'coordinator_shutdown:*' OR (:legacy AND error_message IS NULL)
    ))))`;
  const params = { now, scanId, legacy: Number(legacy) };
  db.prepare(
    `UPDATE deep_scan_workers SET merge_state='buffered', updated_at=:now
    WHERE scan_id=:scanId AND merge_state='merging' AND id IN (
      SELECT discovery_worker_id FROM deep_scan_dedup_inputs i
      JOIN deep_scan_workers r ON r.id=i.dedup_worker_id
      WHERE r.scan_id=:scanId AND kind='dedup' AND (status='failed' OR ${stopped}))`,
  ).run(params);
  // Refund only discovery attempts marked recovered by this update.
  const interrupted = db
    .prepare(
      `UPDATE deep_scan_workers SET stop_reason='coordinator_shutdown', recovered_at=:now,
      updated_at=:now, error_message=COALESCE(error_message,
        CASE WHEN :legacy THEN 'coordinator_shutdown_recovered: replacement attempt required' END)
      WHERE scan_id=:scanId AND ${stopped} RETURNING kind`,
    )
    .all(params)
    .filter((worker) => worker.kind === "discovery").length;
  db.prepare(
    `UPDATE deep_scan_runs SET discovery_runs_dispatched=discovery_runs_dispatched-?,
    phase=CASE WHEN phase='setup' THEN 'setup' ELSE 'discovery' END WHERE scan_id=?`,
  ).run(interrupted, scanId);
  return restore;
}

export function coordinatorLeaseLive(
  db: DatabaseSync,
  dir: string,
  scanId: string,
  state: { coordinatorGeneration: number; updatedAt: string },
  now: string,
) {
  const generation = state.coordinatorGeneration;
  if (generation === 1) {
    const active = db
      .prepare(
        "SELECT 1 FROM deep_scan_workers WHERE scan_id=? AND status IN ('queued','running') LIMIT 1",
      )
      .get(scanId);
    return Boolean(active) && live(state.updatedAt, now, 120);
  }
  if (live(state.updatedAt, now, 30)) return true;
  // A missing, malformed or symlinked heartbeat does not extend a lease.
  let pulse;
  try {
    pulse = heartbeat(dir, generation);
  } catch (error) {
    if (!(error instanceof DeepStateUnavailable)) throw error;
  }
  return pulse !== undefined && live(pulse, now, 30);
}

export function claimCoordinator(
  db: DatabaseSync,
  dir: string,
  request: z.infer<typeof claim>,
  state: DeepState,
  paused: boolean,
  verifyCheckout?: () => void,
) {
  const { scanId, coordinatorGeneration: requested } = request;
  const generation = state.coordinatorGeneration;
  const now = timestamp();
  let disposition = "claimed";
  let restore: ReturnType<typeof ledgerRecovery>;
  const resume = Boolean(state.resumeAvailable);
  const renewing = !resume && requested !== undefined;
  if (renewing) requireGeneration(generation, requested);
  else {
    if (!resume && coordinatorLeaseLive(db, dir, scanId, state, now))
      return "observing";
    if (resume || paused) {
      const hours = state.config.maxTimeHours;
      const deadline = discoveryDeadlineAt(state.createdAt, hours);
      if (!deadline || hours <= 0 || hours > 96)
        throw new Error(
          "Cannot verify the original discovery deadline. Cancel the scan and start a new one.",
        );
      if (!verifyCheckout) return "verify";
      verifyCheckout();
    }
    if (resume) {
      db.prepare(
        "UPDATE deep_scan_runs SET status='running',error_message=NULL,cancel_requested=0 WHERE scan_id=?",
      ).run(scanId);
      db.prepare("UPDATE scans SET updated_at=? WHERE id=?").run(now, scanId);
    }
    if (resume || generation !== 1 || state.phase !== "setup") {
      restore = recover(db, scanId, dir, generation === 1, now);
      disposition = "adopted";
    }
  }
  db.prepare(
    `UPDATE deep_scan_runs SET coordinator_generation=coordinator_generation+?,updated_at=?
    WHERE scan_id=? AND status='running'`,
  ).run(Number(!renewing), now, scanId);
  if (restore) {
    requireScanDirectory(dir);
    const root = openScanReadRoot(dir, true);
    try {
      restore(root);
    } finally {
      root.close();
    }
  }
  return disposition;
}

export function markRunningScanFailed(
  db: DatabaseSync,
  scanId: string,
  message: string | null,
  now: string,
) {
  return (
    db
      .prepare(
        `UPDATE scans SET status='failed',failure_message=?,completed_at=?,updated_at=?,log_completed_at=?
    WHERE id=? AND status='running'`,
      )
      .run(message, now, now, now, scanId).changes === 1
  );
}

// Publishing saved drafts needs the full parent and worker recovery path.
export function requireEmptyDrafts(
  db: DatabaseSync,
  scanId: string,
  dir: string,
  workers: Pick<Worker, "artifactDir" | "resultManifestPath">[],
  allowParentManifest = false,
) {
  if (
    db
      .prepare(
        `SELECT 1 FROM scans WHERE id=? AND
    (retained_checkpoint_heads_json IS NOT NULL OR retained_source_digests_json IS NOT NULL OR seal_manifest_digest IS NOT NULL)`,
      )
      .get(scanId)
  )
    throw new DeepStateUnavailable();
  inspect(dir, (root) => {
    const sources = new Set([
      "findings.json",
      "checkpoint-head.json",
      "checkpoint-heads",
      "checkpoints",
      "result.json",
      "attempts",
    ]);
    if (allowParentManifest && !workers.length) sources.add("source-order");
    else sources.add("scan-manifest.json");
    function empty(path: string) {
      const names = path === "." ? readdirSync(dir) : entries(root, path);
      root.verify();
      if (names.some((name) => sources.has(name)))
        throw new DeepStateUnavailable();
    }
    empty(".");
    for (const worker of workers) {
      const path = relative(dir, worker.artifactDir).split(sep).join("/");
      if (
        resolve(worker.artifactDir) !== worker.artifactDir ||
        isAbsolute(path) ||
        path === ".." ||
        path.startsWith("../") ||
        worker.resultManifestPath !== null
      )
        throw new DeepStateUnavailable();
      empty(path || ".");
      if (
        posix.basename(path) === "output" &&
        posix.dirname(path) !== "." &&
        entries(root, posix.dirname(path)).includes("attempts")
      )
        throw new DeepStateUnavailable();
    }
  });
}

export function failDeepScan(
  db: DatabaseSync,
  dir: string,
  request: z.infer<typeof failure> | z.infer<typeof publicationFailure>,
  { state, original }: { state: DeepState; original: string | null },
  workers: () => Worker[],
) {
  const { scanId } = request;
  let message = stripScanText(request.message);
  if (!message) throw new Error("message is required.");
  requireGeneration(state.coordinatorGeneration, request.coordinatorGeneration);
  const scan = db
    .prepare(
      `SELECT status, canceled_at, seal_manifest_digest, failure_message IS ? AS same_failure,
        recipe_json IS NULL AS plugin, ${pluginRunning} AS running, ${hasSnapshot} AS snapshot
      FROM scans WHERE id=?`,
    )
    .get(original, scanId)!;
  const now = timestamp();
  if (!("deepStatus" in request)) {
    if (
      !["failed", "interrupted", "canceled"].includes(state.status) ||
      scan.status !== "failed"
    )
      throw new Error(
        "Saved result publication failures can only update a stopped Deep Scan.",
      );
    if (scan.seal_manifest_digest === null)
      db.prepare(
        `UPDATE deep_scan_runs SET publication_error_message=?,updated_at=?
        WHERE scan_id=? AND publication_error_message IS NOT ?`,
      ).run(message, now, scanId, message);
    return;
  }
  const manifestPath =
    request.manifestPath ??
    (state.manifestPath === join(dir, "scan-manifest.json")
      ? state.manifestPath
      : null);
  if (request.manifestPath)
    checkManifest(
      dir,
      request.manifestPath,
      request.stagedManifestPath,
      "Deep Scan failure manifest path",
    );
  // Siblings can hit different limits. Keep each attempt's diagnostic and
  // make the coordinator's pause request replayable even if its reply is lost.
  const permanent =
    state.status === "running" &&
    !(scan.plugin && isSubscriptionLimit(original))
      ? original
      : null;
  const quota =
    request.deepStatus === "usage_limit" && isSubscriptionLimit(message);
  if (quota && scan.plugin && !scan.snapshot && !permanent)
    message +=
      " Cannot resume because the original checkout inventory is unavailable. Start a new scan after the allowance resets.";
  const pause =
    quota &&
    scan.running &&
    scan.snapshot &&
    (state.status === "running" || state.resumeAvailable) &&
    !permanent &&
    !manifestPath &&
    !state.manifestPath &&
    !request.stagedManifestPath;
  const status = pause ? "interrupted" : terminalFailureStatus(request);
  if (
    state.status === "failed" ||
    state.status === "interrupted" ||
    scan.status === "failed"
  ) {
    if (
      state.status === status &&
      original === message &&
      (pause || (scan.status === "failed" && scan.same_failure)) &&
      state.manifestPath === manifestPath
    )
      return;
    throw new Error(
      "Deep Scan terminal failure state is immutable; failure status, message, manifest path, and parent failure must exactly match.",
    );
  }
  const pending =
    state.status === "succeeded" &&
    state.manifestPath === null &&
    (state.terminalReason === "capped" || state.terminalReason === "saturated");
  if ((state.status !== "running" && !pending) || scan.status !== "running")
    throw new Error("Only a running Deep Scan can be failed or interrupted.");
  if (state.manifestPath !== null && state.manifestPath !== manifestPath)
    throw new Error("Deep Scan coordinator manifest path is immutable.");
  // Cleanup must not overwrite a terminal cause saved by a worker.
  const cause = permanent ?? message;
  if (pause) {
    db.prepare(
      `UPDATE deep_scan_runs SET status='interrupted',cancel_requested=1,
      error_message=?,updated_at=? WHERE scan_id=?`,
    ).run(cause, now, scanId);
    // Different workers can receive different subscription-limit messages.
    // Recover the attempts exactly once when the owner resumes this generation.
    db.function("is_usage_limit", (value) =>
      Number(isSubscriptionLimit(value)),
    );
    cancelActiveWorkers(db, scanId, now, "coordinator_shutdown");
    db.prepare(
      `UPDATE deep_scan_workers SET status='canceled',stop_reason='coordinator_shutdown',updated_at=?
       WHERE scan_id=? AND status='failed' AND is_usage_limit(error_message)`,
    ).run(now, scanId);
    db.prepare(
      `UPDATE scans SET source_scopes_json=json_insert(coalesce(source_scopes_json,'{}'),'$.quotaPausedAt',?),updated_at=? WHERE id=?`,
    ).run(now, now, scanId);
    return;
  }
  let publication;
  try {
    requireEmptyDrafts(db, scanId, dir, workers());
  } catch (error) {
    if (!(error instanceof DeepStateUnavailable)) throw error;
    publication = {
      kind: "stopped" as const,
      completedAt: now,
      message: cause,
      outcome: scan.canceled_at ? ("canceled" as const) : status,
    };
  }
  // Persist the cause with the manifest even if draft publication later fails.
  db.prepare(
    `UPDATE deep_scan_runs SET status=?, phase='terminal', cancel_requested=1,
    error_message=?,manifest_path=?,completed_at=?,updated_at=? WHERE scan_id=?`,
  ).run(status, cause, manifestPath, now, now, scanId);
  cancelActiveWorkers(db, scanId, now);
  if (!markRunningScanFailed(db, scanId, cause, now))
    throw new Error(
      "Deep Scan failure could not be persisted to its parent scan.",
    );
  db.prepare("UPDATE scan_progress SET updated_at=? WHERE scan_id=?").run(
    now,
    scanId,
  );
  return publication;
}
