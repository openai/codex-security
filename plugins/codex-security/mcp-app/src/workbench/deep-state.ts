import { existsSync } from "node:fs";
import { basename, join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { parseJson } from "../helpers/json";
import {
  databaseEncoding,
  openWorkbenchDatabase,
  workbenchDatabasePath,
} from "./database";
import { withScanCompletionLock } from "./completion-lock";
import {
  claim,
  claimCoordinator,
  DeepRequiresPython,
  failDeepScan,
  failure,
  publicationFailure,
  requireContinuation,
  requireGeneration,
} from "./deep-coordinator";
import { deferPublication, type DeepPublication } from "./deep-publication";
import { finish, finishDeepScan } from "./deep-finish";
import { launch, launchDeepScan } from "./deep-launch";
import { DeferredRepositoryRepair } from "./migrations";
import { begin, beginRegistered } from "./deep-begin";
import {
  iteration,
  recordIteration,
  upsert,
  upsertWorker,
  type Worker,
} from "./deep-workers";
import { stripScanText } from "./scan-text";
import { transaction } from "./transaction";

const requests = {
  "begin-deep-scan": z.union([begin, launch]),
  "claim-deep-scan-coordinator": claim,
  "fail-deep-scan": failure,
  "finish-deep-scan": finish,
  "record-deep-scan-publication-failure": publicationFailure,
  "get-deep-scan": z.strictObject({
    scanId: upsert.shape.scanId,
    threadId: z.string(),
  }),
  "acknowledge-deep-scan-result": z.strictObject({
    scanId: upsert.shape.scanId,
  }),
  "upsert-deep-scan-worker": upsert,
  "record-deep-scan-iteration": iteration,
};

// JSON quoting keeps NULs in SQLite text on Node 22. Decode strictly before
// comparing ownership, immutable paths or terminal state.
function workers(
  db: DatabaseSync,
  id: string,
  decode: TextDecoder,
  byId = false,
): Worker[] {
  return db
    .prepare(
      `
    SELECT CAST(json_object(
      'id', id, 'kind', kind, 'status', status, 'mergeState', merge_state,
      'promptPath', prompt_path, 'artifactDir', artifact_dir,
      'resultManifestPath', result_manifest_path, 'attempt', attempt,
      'sdkThreadId', sdk_thread_id, 'completionSequence', completion_sequence,
      'error', error_message, 'createdAt', created_at, 'startedAt', started_at,
      'completedAt', completed_at, 'updatedAt', updated_at
    ) AS BLOB) AS worker, CAST(scan_id AS BLOB) AS scan_id
    FROM deep_scan_workers WHERE ${byId ? "id" : "scan_id"} = ? ORDER BY created_at, id
  `,
    )
    .all(id)
    .map((row) => {
      const worker = parseJson(
        decode.decode(row.worker as Uint8Array),
      ) as Worker;
      if (byId) worker.scanId = decode.decode(row.scan_id as Uint8Array);
      return worker;
    });
}

function runState(db: DatabaseSync, scanId: string, decode: TextDecoder) {
  const row = db
    .prepare(
      `
    SELECT CAST(json_object(
      'scanId', scan_id, 'schemaVersion', schema_version, 'workflowVersion', workflow_version,
      'serviceTier', service_tier, 'coordinatorGeneration', coordinator_generation,
      'status', status, 'phase', phase, 'manifestPath', manifest_path, 'terminalReason', terminal_reason,
      'dispatchedCount', discovery_runs_dispatched, 'completionSequence', completion_sequence,
      'noNewStreak', consecutive_no_new, 'consecutiveErrors', consecutive_errors,
      'createdAt', created_at, 'updatedAt', updated_at, 'completedAt', completed_at,
      'config', json_object('workers', workers, 'subagents', subagents, 'stopAfterNoNew', stop_after_no_new,
         'stopAfterConsecutiveErrors', stop_after_consecutive_errors, 'maxDiscoveryRuns', max_discovery_runs)
    ) AS BLOB) AS state,
    max_time_hours, cancel_requested, canonical_inventory_path,
    CAST(discovery_user_context_json AS BLOB) AS context,
    CAST(error_message AS BLOB) AS original, CAST(publication_error_message AS BLOB) AS publication
    FROM deep_scan_runs WHERE scan_id = ?
  `,
    )
    .get(scanId);
  if (!row)
    throw new Error("Codex Security Deep Scan orchestration state not found.");
  const state = parseJson(decode.decode(row.state as Uint8Array)) as {
    schemaVersion: number;
    workflowVersion: string;
    updatedAt: string;
    terminalReason: string | null;
    coordinatorGeneration: number;
    dispatchedCount: number;
    completionSequence: number;
    status: string;
    phase: string;
    manifestPath: string | null;
    createdAt: string;
    noNewStreak: number;
    config: { maxDiscoveryRuns: number; stopAfterNoNew: number };
  };
  const errors = [row.publication, row.original]
    .filter((value) => value !== null)
    .map((value) => decode.decode(value as Uint8Array));
  return {
    canonicalInventory: row.canonical_inventory_path,
    state: {
      ...state,
      config: { ...state.config, maxTimeHours: row.max_time_hours as number },
      cancelRequested: Boolean(row.cancel_requested),
      error: errors.length
        ? errors.join("\nOriginal Deep Scan failure:\n")
        : null,
      ...(row.context === null
        ? {}
        : { userContext: parseJson(decode.decode(row.context as Uint8Array)) }),
    },
  };
}

export type DeepState = ReturnType<typeof runState>["state"];

export async function deepScanCommand(
  command: keyof typeof requests,
  stateDirectory: string,
  payload: unknown,
  pluginRoot?: string,
) {
  const parsed = requests[command].safeParse(payload);
  if (!parsed.success) return { requiresPython: true };
  type Request = z.infer<(typeof requests)[keyof typeof requests]>;
  const request = parsed.data as Request;
  const writing = command !== "get-deep-scan";
  // Windows output paths require the workbench's handle and reparse-point checks.
  if ("workerId" in request && process.platform === "win32")
    return { requiresPython: true };
  if (command === "begin-deep-scan" && process.platform !== "linux")
    return { requiresPython: true };
  const locked =
    command === "claim-deep-scan-coordinator" ||
    command === "finish-deep-scan" ||
    "message" in request;
  if (locked && (process.platform !== "linux" || !existsSync("/usr/bin/flock")))
    return { requiresPython: true };
  const db = await openWorkbenchDatabase(
    workbenchDatabasePath(stateDirectory),
    { deferred: !writing, requireRepository: command === "begin-deep-scan" },
  ).catch((error) => {
    if (error instanceof DeferredRepositoryRepair) return;
    throw error;
  });
  if (!db) return { requiresPython: true };
  try {
    const decode = new TextDecoder(databaseEncoding(db), {
      fatal: true,
      ignoreBOM: true,
    });
    const mutation = (
      request: Exclude<Request, { targetPath: string }>,
      extra: Record<string, unknown> = {},
    ) => {
      const { scanId } = request;
      if (command === "acknowledge-deep-scan-result") {
        db.prepare(
          `UPDATE deep_scan_runs SET pending_target_project_path = NULL
          WHERE scan_id = ? AND pending_target_project_path IS NOT NULL AND status = 'succeeded'
          AND EXISTS (SELECT 1 FROM scans WHERE id = deep_scan_runs.scan_id AND status = 'complete')`,
        ).run(scanId);
        return {};
      }
      if ("workflowVersion" in request)
        extra = beginRegistered(db, decode, request);
      const row = db
        .prepare(
          `
        SELECT CAST(json_object('scanDir', s.scan_dir, 'scope', s.scope, 'targetPath', s.target_path,
          'userContext', s.user_context) AS BLOB) AS scan, s.status = 'running' AS running, s.canceled_at, s.phase,
          CAST(s.recipe_json AS BLOB) AS recipe,
          s.handoff_status, CAST(s.handoff_claim_token AS BLOB) AS token,
          CAST(coalesce(nullif(s.deep_scan_owner_thread_id,''), w.thread_id) AS BLOB) AS owner, w.id AS workspace
        FROM scans s LEFT JOIN workspaces w ON w.id = s.workspace_id WHERE s.id = ?`,
        )
        .get(scanId);
      if (!row) throw new DeepRequiresPython();
      if ("threadId" in request) {
        if (!row.workspace)
          throw new Error(
            "Codex Security workspace not found. Reopen it to continue.",
          );
        const thread = stripScanText(request.threadId);
        if (!thread) throw new Error("thread-id is required.");
        if (Array.from(thread).length > 512)
          throw new Error("Text value must be no longer than 512 characters.");
        if (
          row.owner === null ||
          thread !== decode.decode(row.owner as Uint8Array)
        )
          throw new Error(
            "A scan can only be orchestrated from its owning Codex thread.",
          );
      }
      const scan = parseJson(decode.decode(row.scan as Uint8Array)) as {
        scanDir: string;
        scope: string;
      };
      const run = runState(db, scanId, decode);
      let { state } = run;
      // Archived paths and legacy successful manifests require the workbench's
      // relocation and canonical artifact validation before returning saved paths.
      if (
        state.schemaVersion !== 1 ||
        basename(scan.scanDir).includes(".previous-") ||
        (state.status === "succeeded" &&
          run.canonicalInventory === null &&
          state.manifestPath !== null &&
          state.manifestPath !== join(scan.scanDir, "scan-manifest.json"))
      )
        throw new DeepRequiresPython();
      const recipe =
        row.recipe === null
          ? undefined
          : (parseJson(decode.decode(row.recipe as Uint8Array)) as {
              target: { kind: string; paths?: string[] };
              excludePaths?: string[];
              scopeFilePaths?: string[];
              severityRubric?: unknown;
            });
      if (
        row.recipe !== null &&
        (!recipe?.target?.kind ||
          (recipe.target.kind === "paths" &&
            !Array.isArray(recipe.target.paths)))
      )
        throw new DeepRequiresPython();
      const requireRunning = () => {
        if (state.status !== "running" || state.cancelRequested)
          throw new Error(
            "Only a running Deep Scan can update orchestration state.",
          );
        if (!row.running || row.canceled_at !== null)
          throw new Error(
            "Only a running scan can update Deep Scan orchestration state.",
          );
      };
      if (
        (locked || command === "begin-deep-scan") &&
        (!Number.isSafeInteger(state.coordinatorGeneration) ||
          state.coordinatorGeneration >= Number.MAX_SAFE_INTEGER ||
          !["deep-security-scan/v1", "deep-scan-mcp/v1"].includes(
            state.workflowVersion,
          ))
      )
        throw new DeepRequiresPython();
      let plan: DeepPublication | undefined;
      if (command === "claim-deep-scan-coordinator" && "threadId" in request) {
        const lease = request as z.infer<typeof claim>;
        requireContinuation(
          row.handoff_status,
          row.token === null ? null : decode.decode(row.token as Uint8Array),
          lease.claimToken,
        );
        requireRunning();
        extra.coordinatorDisposition = claimCoordinator(
          db,
          scan.scanDir,
          lease,
          state,
        );
      } else if ("terminalReason" in request)
        plan = finishDeepScan(db, scan.scanDir, request, state, requireRunning);
      else if ("message" in request)
        plan = failDeepScan(db, scan.scanDir, request, state, () =>
          workers(db, scanId, decode),
        );
      else if ("workerId" in request) {
        const current = workers(db, request.workerId, decode, true)[0];
        if (
          !Number.isSafeInteger(state.completionSequence) ||
          !Number.isSafeInteger(state.completionSequence + 1) ||
          (current && !Number.isSafeInteger(current.attempt))
        )
          throw new DeepRequiresPython();
        if ("inputWorkerId" in request) requireRunning();
        requireGeneration(
          state.coordinatorGeneration,
          request.coordinatorGeneration,
        );
        if ("kind" in request)
          upsertWorker(
            db,
            scan.scanDir,
            request,
            state,
            current,
            requireRunning,
          );
        else recordIteration(db, scan.scanDir, request, current);
      }
      const response = () => {
        if (writing) state = runState(db, scanId, decode).state;
        return {
          ...extra,
          deepScan: {
            ...scan,
            ...state,
            sdkOwnsCompletion: row.recipe !== null,
            ...(recipe && "severityRubric" in recipe
              ? { severityRubric: recipe.severityRubric }
              : {}),
            includePaths:
              recipe?.target.kind === "paths"
                ? recipe.target.paths
                : [scan.scope],
            excludePaths: recipe?.excludePaths ?? [],
            filePaths: recipe?.scopeFilePaths ?? [],
            workerUsageDirectory: join(
              stateDirectory,
              "codex-home",
              "worker-usage",
              scanId,
            ),
            discoveryStarted:
              !["preflight", "threat_model"].includes(String(row.phase)) ||
              ["discovery", "reducing"].includes(state.phase),
            canonicalArtifacts: null,
            workers: workers(db, scanId, decode),
            dedupInputs: db
              .prepare(
                `SELECT dedup_worker_id AS dedupWorkerId, discovery_worker_id AS discoveryWorkerId,
          input_order AS inputOrder FROM deep_scan_dedup_inputs WHERE scan_id = ? ORDER BY dedup_worker_id,input_order`,
              )
              .all(scanId),
          },
        };
      };
      return plan
        ? deferPublication(db, scanId, plan, response, pluginRoot)
        : response();
    };
    if ("targetPath" in request)
      return await launchDeepScan(
        db,
        decode,
        request,
        (scanId, extra) => mutation({ scanId }, extra),
        pluginRoot,
      );
    const { scanId } = request;
    const apply = () => {
      const result = transaction(
        db,
        writing ? "BEGIN IMMEDIATE" : "BEGIN",
        () => mutation(request),
      );
      return typeof result === "function" ? result() : result;
    };
    return locked
      ? await withScanCompletionLock(stateDirectory, scanId, apply)
      : apply();
  } catch (error) {
    if (error instanceof DeepRequiresPython) return { requiresPython: true };
    throw error;
  } finally {
    db.close();
  }
}
