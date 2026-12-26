import { pausedProgress, pauseDetails } from "./quota-state";
import { invalidDeadline } from "../deep-scan/deadline";
import { concurrentConfirmation } from "./deep-admission";
import { instructionDigest } from "./instruction-digest";
import { requireClaim } from "./scan-owner";
import { lstatSync } from "node:fs";
import { basename, join } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import * as z from "zod/v4";
import type { DeepScanRunState } from "../deep-scan/types.js";
import { parseJson } from "../helpers/json";
import {
  databaseDecoder,
  withWorkbenchDatabase,
  workbenchDatabasePath,
} from "./database";
import { withScanCompletionLock } from "./completion-lock";
import {
  claim,
  claimCoordinator,
  DeepStateUnavailable,
  failDeepScan,
  failure,
  publicationFailure,
  terminalFailureStatus,
  deepClaimError,
  requireOrchestrator,
  requireGeneration,
} from "./deep-coordinator";
import { deferPublication, type DeepPublication } from "./deep-publication";
import {
  archivedPath,
  discoveryArtifacts,
  promoteManifest,
} from "./deep-manifest";
import { deadlineReached, finish, finishDeepScan } from "./deep-finish";
import { launch, launchDeepScan } from "./deep-launch";
import { inspectAfterWriters, retryScanStart } from "./scan-start";
import { begin, beginRegistered, verifyRecoveryCheckout } from "./deep-begin";
import {
  iteration,
  recordIteration,
  upsert,
  upsertWorker,
  type Worker,
} from "./deep-workers";
import { optionalText } from "./scan-text";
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

function savedText(decode: TextDecoder, bytes: SQLOutputValue) {
  if (bytes === null) return null;
  if (!(bytes instanceof Uint8Array)) throw new DeepStateUnavailable();
  return decode.decode(bytes);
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
      'createdAt', CASE WHEN status!='interrupted' OR typeof(created_at)='text' THEN created_at END,
      'updatedAt', updated_at, 'completedAt', completed_at,
      'config', json_object('workers', workers, 'subagents', subagents, 'stopAfterNoNew', stop_after_no_new,
         'stopAfterConsecutiveErrors', stop_after_consecutive_errors, 'maxDiscoveryRuns', max_discovery_runs)
    ) AS BLOB) AS state,
    max_time_hours, cancel_requested, canonical_inventory_path,
    CASE WHEN status='interrupted' THEN (SELECT ${pauseDetails} FROM scans WHERE scans.id=run.scan_id) END AS pause,
    CAST(discovery_user_context_json AS BLOB) AS context,
    CAST(error_message AS BLOB) AS original, CAST(publication_error_message AS BLOB) AS publication
    FROM deep_scan_runs run WHERE scan_id = ?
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
    status: DeepScanRunState["status"];
    phase: string;
    manifestPath: string | null;
    createdAt: string;
    noNewStreak: number;
    config: { maxDiscoveryRuns: number; stopAfterNoNew: number };
  };
  const publication = savedText(decode, row.publication);
  const original = savedText(decode, row.original);
  const usagePause = pausedProgress(row.pause);
  const errors = [publication, original].filter((value) => value !== null);
  return {
    original,
    canonicalInventory: row.canonical_inventory_path,
    state: {
      ...state,
      ...(usagePause && { usagePause }),
      config: {
        ...state.config,
        // An unreadable deadline must still reach the owner as a blocked pause.
        maxTimeHours:
          usagePause?.resumeAvailable === false
            ? undefined
            : (row.max_time_hours as number),
      },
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

export type DeepScanCommand = keyof typeof requests;
export type DeepScanInputs = {
  [K in DeepScanCommand]: z.input<(typeof requests)[K]>;
};

export function isDeepScanCommand(command: string): command is DeepScanCommand {
  return Object.hasOwn(requests, command);
}

export async function deepScanCommand(
  command: DeepScanCommand,
  stateDirectory: string,
  payload: unknown,
) {
  type Request = z.infer<(typeof requests)[DeepScanCommand]>;
  const schema: z.ZodType<Request> = requests[command];
  const parsed = schema.safeParse(payload);
  if (!parsed.success) throw new Error(`Invalid ${command} request.`);
  const request = parsed.data;
  const writing = command !== "get-deep-scan";
  const resumeGeneration =
    command === "begin-deep-scan" && "coordinatorGeneration" in request
      ? request.coordinatorGeneration
      : undefined;
  const locked =
    resumeGeneration !== undefined ||
    command === "claim-deep-scan-coordinator" ||
    command === "finish-deep-scan" ||
    "message" in request;
  return withWorkbenchDatabase(
    workbenchDatabasePath(stateDirectory),
    { deferred: !writing },
    run,
  );
  async function run(db: DatabaseSync) {
    const decode = databaseDecoder(db);
    let verifyCheckout: (() => void) | undefined;
    // Read the bundle before acquiring the write lock. The update preserves
    // the first measurement even if another request has started this worker.
    const discoveryDigest = process.env._CODEX_SECURITY_DISCOVERY_DIGEST;
    const digest =
      "kind" in request &&
      request.status === "running" &&
      request.kind !== "setup" &&
      discoveryDigest &&
      /^[0-9a-f]{64}$/u.test(discoveryDigest) &&
      !db
        .prepare(
          "SELECT 1 FROM deep_scan_workers WHERE id=? AND started_at IS NOT NULL",
        )
        .get(request.workerId)
        ? instructionDigest(undefined, discoveryDigest)
        : null;
    let promotion: ReturnType<typeof promoteManifest> | undefined;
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
      if ("newScanTarget" in extra) return extra;
      const row = db
        .prepare(
          `
        SELECT CAST(json_object('scanDir', s.scan_dir, 'scope', s.scope, 'targetPath', s.target_path,
          'model',s.model,'reasoningEffort',s.reasoning_effort,'userContext', s.user_context) AS BLOB) AS scan, s.status = 'running' AS running, s.canceled_at, s.phase,
          CAST(s.recipe_json AS BLOB) AS recipe,
          json_type(s.source_scopes_json,'$.quotaPausedAt') AS paused,
          s.handoff_status, CAST(s.handoff_claim_token AS BLOB) AS token,
          CAST(coalesce(nullif(s.deep_scan_owner_thread_id,''), w.thread_id) AS BLOB) AS owner, w.id AS workspace
        FROM scans s LEFT JOIN workspaces w ON w.id = s.workspace_id WHERE s.id = ?`,
        )
        .get(scanId);
      if (!row) throw new DeepStateUnavailable();
      if ("threadId" in request) {
        if (!row.workspace)
          throw new Error(
            "Codex Security workspace not found. Reopen it to continue.",
          );
        const thread = optionalText(request.threadId, 512);
        if (!thread) throw new Error("thread-id is required.");
        requireOrchestrator(thread, savedText(decode, row.owner));
      }
      const scan = parseJson(decode.decode(row.scan as Uint8Array)) as {
        scanDir: string;
        scope: string;
      };
      const run = runState(db, scanId, decode);
      let { state } = run;
      if (state.schemaVersion !== 1) throw new DeepStateUnavailable();
      state.manifestPath = archivedPath(scan.scanDir, state.manifestPath);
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
        throw new DeepStateUnavailable();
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
        throw new DeepStateUnavailable();
      let plan: DeepPublication | undefined;
      // A stale resume generation only observes the current state.
      const resume =
        "workflowVersion" in request &&
        resumeGeneration === state.coordinatorGeneration &&
        state.status === "interrupted" &&
        Boolean(row.running);
      if (
        "threadId" in request &&
        (resume || command === "claim-deep-scan-coordinator")
      ) {
        const lease: z.infer<typeof claim> = request;
        if (resume) {
          if (!state.usagePause)
            throw new Error(
              "Cannot verify the usage-limit pause or original snapshot. Cancel the paused scan before starting a new one.",
            );
          if (!state.usagePause.resumeAvailable)
            throw new Error(invalidDeadline);
          const pending = concurrentConfirmation(
            db,
            request.confirmedConcurrentScanId,
          );
          if (pending) return pending;
        } else {
          const token = savedText(decode, row.token);
          requireClaim({ row, token }, lease.claimToken, deepClaimError);
          requireRunning();
        }
        const disposition = claimCoordinator(
          db,
          scan.scanDir,
          lease,
          state,
          Boolean(row.paused),
          verifyCheckout,
        );
        if (disposition === "verify") return "verify" as const;
        extra.coordinatorDisposition = disposition;
        if (disposition !== "observing")
          extra.workbenchDatabasePath = workbenchDatabasePath(stateDirectory);
      } else if ("terminalReason" in request)
        plan = finishDeepScan(db, scan.scanDir, request, state, requireRunning);
      else if ("message" in request)
        plan = failDeepScan(db, scan.scanDir, request, run, () =>
          workers(db, scanId, decode),
        );
      else if ("workerId" in request) {
        const current = workers(db, request.workerId, decode, true)[0];
        if (
          !Number.isSafeInteger(state.completionSequence) ||
          !Number.isSafeInteger(state.completionSequence + 1) ||
          (current && !Number.isSafeInteger(current.attempt))
        )
          throw new DeepStateUnavailable();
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
            digest,
            requireRunning,
          );
        else recordIteration(db, scan.scanDir, request, current);
      }
      if (
        "stagedManifestPath" in request &&
        request.stagedManifestPath &&
        request.manifestPath &&
        (state.status === "running" ||
          ("deepStatus" in request && state.status === "succeeded"))
      ) {
        promotion = promoteManifest(
          scan.scanDir,
          request.manifestPath,
          request.stagedManifestPath,
        );
      }
      const response = () => {
        if (writing) state = runState(db, scanId, decode).state;
        state.manifestPath = archivedPath(scan.scanDir, state.manifestPath);
        const canonicalArtifacts =
          run.canonicalInventory === null &&
          state.status === "succeeded" &&
          state.manifestPath !== null &&
          state.manifestPath !== join(scan.scanDir, "scan-manifest.json")
            ? discoveryArtifacts(scan.scanDir, false)
            : null;
        if (
          canonicalArtifacts &&
          state.terminalReason === "capped" &&
          state.completionSequence === 0 &&
          deadlineReached(state) &&
          lstatSync(canonicalArtifacts.candidateLedgerPath).size !== 0
        )
          throw new Error(
            "A capped Deep Scan without completed discoveries requires an empty candidate ledger.",
          );
        const saved = workers(db, scanId, decode);
        if (basename(scan.scanDir).includes(".previous-")) {
          for (const worker of saved) {
            worker.promptPath = archivedPath(scan.scanDir, worker.promptPath);
            worker.artifactDir = archivedPath(scan.scanDir, worker.artifactDir);
            worker.resultManifestPath = archivedPath(
              scan.scanDir,
              worker.resultManifestPath,
            );
          }
        }
        return {
          ...extra,
          deepScan: {
            ...scan,
            ...state,
            sdkOwnsCompletion: row.recipe !== null,
            ...(row.paused &&
              state.status === "running" && { quotaResumed: true }),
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
            canonicalArtifacts,
            workers: saved,
            dedupInputs: db
              .prepare(
                `SELECT dedup_worker_id AS dedupWorkerId, discovery_worker_id AS discoveryWorkerId,
          input_order AS inputOrder FROM deep_scan_dedup_inputs WHERE scan_id = ? ORDER BY dedup_worker_id,input_order`,
              )
              .all(scanId),
          },
        };
      };
      return plan ? deferPublication(db, scanId, plan, response) : response();
    };
    if ("targetPath" in request)
      return await launchDeepScan(db, decode, request, (scanId, extra) =>
        mutation({ scanId }, extra),
      );
    const { scanId } = request;
    const apply = async () => {
      try {
        // Recheck ownership and lease liveness after hashing. Passive observers
        // and renewals of a held lease never need to read the checkout.
        const execute = () =>
          transaction(db, writing ? "BEGIN IMMEDIATE" : "BEGIN", () =>
            mutation(request),
          );
        let result = execute();
        if (result === "verify")
          result = await retryScanStart(db, async () => {
            verifyCheckout = await inspectAfterWriters(db, () =>
              verifyRecoveryCheckout(
                db,
                scanId,
                decode,
                command === "claim-deep-scan-coordinator",
              ),
            );
            return execute();
          });
        return typeof result === "function" ? await result() : result;
      } finally {
        // Publication may fail after committing the terminal row. The lock
        // keeps that row authoritative for both success and failure.
        if (promotion) {
          const status =
            "deepStatus" in request
              ? terminalFailureStatus(request)
              : "succeeded";
          const committed = db
            .prepare(
              "SELECT 1 FROM deep_scan_runs WHERE scan_id=? AND status=? AND manifest_path=?",
            )
            .get(
              scanId,
              status,
              "manifestPath" in request ? (request.manifestPath ?? null) : null,
            );
          promotion(Boolean(committed));
        }
      }
    };
    return locked
      ? await withScanCompletionLock(stateDirectory, scanId, apply)
      : await apply();
  }
}
