import { codexWorkerTurnError, SubscriptionLimit } from "../deep-scan/errors";
import { isRecord } from "../record";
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
import { optionalText, stripScanText } from "./scan-text";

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
  resumeGeneration: z.int().positive().optional(),
  model: z.string().optional(),
  reasoningEffort: z.string().optional(),
});
export const publicationFailure = z.strictObject({
  ...identity,
  message: z.string(),
});
export const failure = publicationFailure.extend({
  manifestPath: upsert.shape.promptPath.optional(),
  stagedManifestPath: upsert.shape.promptPath.optional(),
  deepStatus: z.enum(["failed", "interrupted"]).default("failed"),
});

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
      const value: unknown = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(
          Buffer.concat([...file.chunks()]),
        ),
      );
      if (!isRecord(value) || value.coordinatorGeneration !== generation)
        return;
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

export function saveWorkerSettings(
  db: DatabaseSync,
  {
    scanId,
    model,
    reasoningEffort,
  }: Pick<z.infer<typeof claim>, "scanId" | "model" | "reasoningEffort">,
) {
  const selected = optionalText(model, 200);
  if (selected || reasoningEffort !== undefined)
    db.prepare(
      "UPDATE scans SET model=COALESCE(?,model),reasoning_effort=COALESCE(?,reasoning_effort) WHERE id=?",
    ).run(selected, reasoningEffort ?? null, scanId);
}

export function claimCoordinator(
  db: DatabaseSync,
  dir: string,
  request: z.infer<typeof claim>,
  state: DeepState,
) {
  const { scanId, coordinatorGeneration: requested } = request;
  const generation = state.coordinatorGeneration;
  const now = timestamp();
  let disposition = "claimed";
  let restore: ReturnType<typeof ledgerRecovery>;
  const resuming = request.resumeGeneration !== undefined;
  if (resuming) {
    requireGeneration(generation, request.resumeGeneration);
    saveWorkerSettings(db, request);
    db.prepare(
      "UPDATE deep_scan_runs SET status='running', error_message=NULL WHERE scan_id=?",
    ).run(scanId);
  }
  const renewing = !resuming && requested !== undefined;
  if (renewing) requireGeneration(generation, requested);
  else {
    const legacy = generation === 1;
    if (!resuming && coordinatorLeaseLive(db, dir, scanId, state, now))
      return "observing";
    if (!legacy || state.phase !== "setup") {
      restore = recover(db, scanId, dir, legacy, now);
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
  state: DeepState,
  workers: () => Worker[],
) {
  const { scanId } = request;
  const message = stripScanText(request.message);
  if (!message) throw new Error("message is required.");
  requireGeneration(state.coordinatorGeneration, request.coordinatorGeneration);
  const scan = db
    .prepare(
      `SELECT s.status, s.canceled_at, s.recipe_json IS NULL AS plugin, s.seal_manifest_digest, json_quote(s.failure_message) AS failure,
    s.target_snapshot_digest IS NOT NULL AND (s.target_revision='unversioned'
      OR json_type(s.source_scopes_json,'$.resumeDigest')='text') AS verifiable,
    json_quote(r.error_message) AS original FROM scans s JOIN deep_scan_runs r ON r.scan_id=s.id WHERE s.id=?`,
    )
    .get(scanId)!;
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
  const original = JSON.parse(String(scan.original)) as string | null;
  if (
    state.status === "failed" ||
    state.status === "interrupted" ||
    scan.status === "failed"
  ) {
    if (
      state.status === request.deepStatus &&
      scan.status === "failed" &&
      original === message &&
      JSON.parse(String(scan.failure)) === message &&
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
  const cause = state.status === "running" ? (original ?? message) : message;
  if (
    request.deepStatus === "interrupted" &&
    scan.plugin &&
    codexWorkerTurnError(message) instanceof SubscriptionLimit &&
    state.status === "running" &&
    !state.cancelRequested &&
    !scan.canceled_at &&
    !scan.seal_manifest_digest &&
    !manifestPath
  ) {
    // Older Git scans lack the raw snapshot required to resume. Publish
    // their saved work, as for a concurrent permanent worker failure.
    if (!original && scan.verifiable) {
      db.prepare(
        "UPDATE deep_scan_runs SET status='interrupted',error_message=?,updated_at=? WHERE scan_id=?",
      ).run(message, now, scanId);
      cancelActiveWorkers(db, scanId, now, "coordinator_shutdown");
      db.prepare(
        `UPDATE scans SET updated_at=?, source_scopes_json=json_insert(
        coalesce(source_scopes_json,'{}'), '$.quotaPausedAt', ?) WHERE id=?`,
      ).run(now, now, scanId);
      return;
    }
    request.deepStatus = "failed";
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
      outcome: scan.canceled_at ? ("canceled" as const) : request.deepStatus,
    };
  }
  // Persist the cause with the manifest even if draft publication later fails.
  db.prepare(
    `UPDATE deep_scan_runs SET status=?, phase='terminal', cancel_requested=1,
    error_message=?,manifest_path=?,completed_at=?,updated_at=? WHERE scan_id=?`,
  ).run(request.deepStatus, cause, manifestPath, now, now, scanId);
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
