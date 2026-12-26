import { isDeepStrictEqual } from "node:util";
import { checkoutSnapshot } from "./registration-target";
import { checkoutFailure, savedVolume } from "./scan-target";
import { optionalText } from "./scan-text";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { parseJson } from "../helpers/json";
import { isRecord } from "../record";
import { deepClaimError, requireOrchestrator } from "./deep-coordinator";
import { timestamp, upsert } from "./deep-workers";
import { matchesGeneration, repositoryScope } from "./repository-scope";
import { saved } from "./running-scan";
import { targetBinding } from "./workspace-setup";
import { inspectTarget, deepSetup } from "./setup-inspection";
import { requireClaim, requireModelOwner, scanOwner } from "./scan-owner";

const text = z.string().optional();
export const begin = z.strictObject({
  scanId: upsert.shape.scanId,
  coordinatorGeneration: upsert.shape.coordinatorGeneration,
  threadId: z.string(),
  modelThreadId: text,
  workflowVersion: z.enum(["deep-security-scan/v1", "deep-scan-mcp/v1"]),
  claimToken: text,
  model: text,
  reasoningEffort: text,
  serviceTier: text,
  projectConfigPath: text,
  deepScanProjectJson: text,
  scanRoot: text,
  joinOnly: z.boolean().optional(),
  userContextStdin: z.boolean().optional(),
  userContext: text,
  scope: text,
  confirmedConcurrentScanId: z.array(z.string()).optional(),
});
const positive = z.int().positive();
export const deepSettings = z.strictObject({
  workers: positive,
  subagents: z.int().nonnegative(),
  stopAfterNoNew: positive,
  stopAfterConsecutiveErrors: positive,
  maxDiscoveryRuns: positive,
  maxTimeHours: z.number().positive().max(96),
});

function registeredCheckout(
  db: DatabaseSync,
  decode: TextDecoder,
  scanId: string,
) {
  const stored = db
    .prepare(
      `
    SELECT CAST(w.deep_scan_config_json AS BLOB) AS config,
      CAST(json_object('path',s.target_path,'generation',s.repository_generation,
        'userContext',s.user_context,'owner',s.deep_scan_owner_thread_id,'workspace',w.thread_id) AS BLOB) AS registration,
      r.status AS existing
    FROM scans s JOIN workspaces w ON w.id=s.workspace_id
    JOIN security_targets t ON t.id=s.target_id AND t.current_path=s.target_path
    LEFT JOIN deep_scan_runs r ON r.scan_id=s.id
    WHERE s.id=?`,
    )
    .get(scanId);
  const mismatch =
    "The saved scan no longer matches the selected repository checkout.";
  if (!stored) throw new Error(mismatch);
  const registration = JSON.parse(
    decode.decode(stored.registration as Uint8Array),
  ) as {
    path: string;
    userContext: string | null;
    generation: string | null;
    owner: string | null;
    workspace: string | null;
  };
  const { path, generation } = registration;
  if (generation) {
    const live = repositoryScope(db, path, decode);
    if (live?.path !== path || !matchesGeneration(live, generation))
      throw new Error(mismatch);
  } else {
    const inspected = inspectTarget(path, db);
    if (
      targetBinding(db, inspected.target, inspected.tools).generation !== null
    )
      throw new Error(mismatch);
  }
  return { stored, registration };
}

// Use the stored registration snapshot for the lifetime of a run. In particular,
// a rejoin must not depend on the current home or project configuration.
export function beginRegistered(
  db: DatabaseSync,
  decode: TextDecoder,
  request: z.infer<typeof begin>,
) {
  const { scanId, modelThreadId } = request;
  if (
    request.userContext !== undefined ||
    request.userContextStdin ||
    (request.scope ?? ".") !== "." ||
    (request.confirmedConcurrentScanId?.length &&
      request.coordinatorGeneration === undefined)
  )
    throw new Error("scan-id cannot be combined with target setup fields.");
  const caller = optionalText(request.threadId, 512);
  if (!caller) throw new Error("thread-id is required.");
  const scan = scanOwner(db, scanId);
  const { row, token: claim, continuation: thread } = scan;
  const { stored, registration } = registeredCheckout(db, decode, scanId);
  const { path, owner, workspace } = registration;
  requireModelOwner(scan, modelThreadId);
  const now = timestamp();
  const adopting =
    row.mode === "deep" &&
    row.status === "running" &&
    (row.cli || thread === caller) &&
    owner === null &&
    workspace === null &&
    row.handoff_status === "delivered";
  if (!adopting) requireOrchestrator(caller, owner || workspace);
  requireClaim(scan, request.claimToken, deepClaimError);
  if (adopting) {
    if (claim === null && (modelThreadId !== undefined || thread !== null))
      requireOrchestrator(caller, thread);
    // Only a registered scan may claim a workspace shared by historical scans.
    if (row.cli)
      db.prepare(
        "UPDATE workspaces SET thread_id=?,updated_at=? WHERE id=?",
      ).run(caller, now, row.workspace_id);
    db.prepare(
      "UPDATE scans SET deep_scan_owner_thread_id=?,updated_at=? WHERE id=?",
    ).run(caller, now, scanId);
  }
  if (row.mode !== "deep")
    throw new Error("Deep Scan orchestration requires a scan in deep mode.");
  if (request.joinOnly && stored.existing === null && stored.config === null)
    return { newScanTarget: path };
  const config =
    stored.config === null
      ? stored.existing === null
        ? deepSetup(request.deepScanProjectJson)
        : {}
      : parseJson(decode.decode(stored.config as Uint8Array));
  if (!isRecord(config))
    throw new Error("The saved Deep Scan configuration is invalid.");
  if (stored.existing === null) {
    if (request.coordinatorGeneration !== undefined)
      throw new Error("This scan has no paused Deep Scan to resume.");
    const model = optionalText(request.model, 200);
    if (model || request.reasoningEffort !== undefined)
      db.prepare(
        "UPDATE scans SET model=COALESCE(?,model),reasoning_effort=COALESCE(?,reasoning_effort) WHERE id=?",
      ).run(model, request.reasoningEffort ?? null, scanId);
    if (row.status !== "running")
      throw new Error("Only a running Deep Scan can start orchestration.");
    const parsed = deepSettings.safeParse(config.settings);
    if (!parsed.success)
      throw new Error("The saved Deep Scan settings are invalid.");
    if (stored.config === null)
      db.prepare(
        "UPDATE workspaces SET deep_scan_config_json=? WHERE id=?",
      ).run(JSON.stringify(config), row.workspace_id);
    insertDeepRun(
      db,
      scanId,
      parsed.data,
      request,
      now,
      null,
      registration.userContext,
    );
  }
  return {
    startDisposition: stored.existing === null ? "created" : "joined",
    ...(scan.active === scanId && "validation" in config
      ? { validationProviderConfiguration: config.validation }
      : {}),
  };
}

export function insertDeepRun(
  db: DatabaseSync,
  scanId: string,
  c: z.infer<typeof deepSettings>,
  request: Pick<z.infer<typeof begin>, "workflowVersion" | "serviceTier">,
  now: string,
  projectPath: string | null,
  userContext: string | null,
) {
  db.prepare(
    `INSERT INTO deep_scan_runs(scan_id,schema_version,workflow_version,status,phase,workers,
      subagents,stop_after_no_new,stop_after_consecutive_errors,max_discovery_runs,max_time_hours,
      discovery_user_context_json,created_at,updated_at,service_tier,pending_target_project_path)
      VALUES (?,1,?,'running','setup',?,?,?,?,?,?,?,?,?,?,?)`,
  ).run(
    scanId,
    request.workflowVersion,
    c.workers,
    c.subagents,
    c.stopAfterNoNew,
    c.stopAfterConsecutiveErrors,
    c.maxDiscoveryRuns,
    c.maxTimeHours,
    saved(userContext),
    now,
    now,
    request.serviceTier ?? null,
    projectPath,
  );
}

// Hold the completion lock, but release the SQLite writer while hashing.
// Both explicit resume and takeover must use the original checkout.
export async function verifyRecoveryCheckout(
  db: DatabaseSync,
  scanId: string,
  decode: TextDecoder,
  takeover: boolean,
) {
  const query = db.prepare(`SELECT target_path, target_revision AS revision,
      target_snapshot_digest AS snapshot,target_inode AS inode,target_device AS device,
      target_volume_uuid AS uuid,scan_dir,repository_generation,
      json_extract(source_scopes_json,'$.deepScanGitInventory') AS inventory
    FROM scans WHERE id=?`);
  query.setReadBigInts(true);
  const scan = query.get(scanId)!;
  const path = String(scan.target_path);
  const { revision, snapshot, inode, device, uuid, inventory } = scan;
  const volume = savedVolume(db, path, uuid, revision);
  function verifyDirectory() {
    // Explicit resumes already validate registration in beginRegistered.
    if (takeover) registeredCheckout(db, decode, scanId);
    if (checkoutFailure(path, inode, device, volume, true) !== null)
      throw new Error(
        "Cannot resume: the original checkout is missing or was replaced.",
      );
  }
  verifyDirectory();
  const checkout = checkoutSnapshot(inspectTarget(path, db));
  // Clean filters can hide edits or modify other files. Check raw bytes last.
  if (
    !checkout ||
    checkout.revision !== revision ||
    !snapshot ||
    (await checkout.digest(String(snapshot))) !== snapshot ||
    (checkout.root &&
      (!inventory || (await checkout.inventory()) !== inventory)) ||
    !checkout.current()
  )
    throw new Error(
      "Cannot resume: the original checkout revision or contents changed. Restore the checkout or cancel the scan.",
    );
  return () => {
    verifyDirectory();
    if (!isDeepStrictEqual(query.get(scanId), scan))
      throw new Error("The saved scan changed. Rejoin before resuming.");
  };
}
