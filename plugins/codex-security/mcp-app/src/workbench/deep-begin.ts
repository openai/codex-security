import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { parseJson } from "../helpers/json";
import { isRecord } from "../record";
import { DeepRequiresPython, requireContinuation } from "./deep-coordinator";
import { timestamp, upsert } from "./deep-workers";
import { repositoryScope } from "./repository-scope";
import { saved } from "./running-scan";
import { targetBinding } from "./workspace-setup";
import { inspectTarget, deepSetup } from "./setup-inspection";
import { stripScanText } from "./scan-text";

const text = z.string().optional();
export const begin = z.strictObject({
  scanId: upsert.shape.scanId,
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
  userContextStdin: z.literal(false).optional(),
  scope: z.literal(".").optional(),
  confirmedConcurrentScanId: z.array(z.string()).max(0).optional(),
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

// Use the registration snapshot first. The shared setup resolver handles
// bundled defaults and defers user TOML configuration to Python.
export function beginRegistered(
  db: DatabaseSync,
  decode: TextDecoder,
  request: z.infer<typeof begin>,
) {
  const { scanId, modelThreadId } = request;
  const row = db
    .prepare(
      `SELECT s.workspace_id, s.handoff_status, w.active_scan_id,
    CAST(w.deep_scan_config_json AS BLOB) AS config,
    CAST(json_object('path',s.target_path,'generation',s.repository_generation,
      'userContext',s.user_context,'claim',s.handoff_claim_token,'thread',s.continuation_thread_id,
      'owner',s.deep_scan_owner_thread_id,'workspace',w.thread_id) AS BLOB) AS registration,
    r.status AS existing
    FROM scans s JOIN workspaces w ON w.id=s.workspace_id
    JOIN security_targets t ON t.id=s.target_id AND t.current_path=s.target_path
    LEFT JOIN deep_scan_runs r ON r.scan_id=s.id
    WHERE s.id=? AND s.mode='deep' AND s.status='running' AND (s.recipe_json IS NOT NULL OR s.deep_scan_owner_thread_id IS NOT NULL)`,
    )
    .get(scanId);
  if (
    !row ||
    (row.config === null && (request.joinOnly || row.existing !== null))
  )
    throw new DeepRequiresPython();
  const config =
    row.config === null
      ? deepSetup(request.deepScanProjectJson)
      : parseJson(decode.decode(row.config as Uint8Array));
  const registration = JSON.parse(
    decode.decode(row.registration as Uint8Array),
  ) as {
    path: string;
    userContext: string | null;
    generation: string | null;
    claim: string | null;
    thread: string | null;
    owner: string | null;
    workspace: string | null;
  };
  const { path, generation, claim, thread, owner, workspace } = registration;
  if (!isRecord(config)) throw new DeepRequiresPython();
  const parsed = deepSettings.safeParse(config.settings);
  if (!parsed.success) throw new DeepRequiresPython();
  if (generation) {
    const live = repositoryScope(db, path, decode);
    if (live?.path !== path || live.generation !== generation)
      throw new DeepRequiresPython();
  } else {
    const inspected = inspectTarget(path, db);
    if (
      !inspected ||
      targetBinding(db, inspected.target, inspected.tools)?.generation !== null
    )
      throw new DeepRequiresPython();
  }
  const caller = stripScanText(request.threadId);
  const model =
    request.model === undefined ? null : stripScanText(request.model) || null;
  if (
    !caller ||
    Array.from(caller).length > 512 ||
    (model && Array.from(model).length > 200)
  )
    throw new DeepRequiresPython();
  if (
    modelThreadId !== undefined &&
    claim === null &&
    (row.handoff_status === "pending" ||
      modelThreadId !== (thread || owner || workspace))
  )
    throw new DeepRequiresPython();

  const now = timestamp();
  if (
    owner === null &&
    workspace === null &&
    row.handoff_status === "delivered"
  ) {
    requireContinuation(row.handoff_status, claim, request.claimToken);
    if (
      thread !== caller &&
      claim === null &&
      !(modelThreadId === undefined && thread === null)
    )
      throw new Error(
        "A scan can only be orchestrated from its owning Codex thread.",
      );
    db.prepare("UPDATE workspaces SET thread_id=?,updated_at=? WHERE id=?").run(
      caller,
      now,
      row.workspace_id,
    );
    db.prepare(
      "UPDATE scans SET deep_scan_owner_thread_id=?,updated_at=? WHERE id=?",
    ).run(caller, now, scanId);
  } else {
    if ((owner || workspace) !== caller)
      throw new Error(
        "A scan can only be orchestrated from its owning Codex thread.",
      );
    requireContinuation(row.handoff_status, claim, request.claimToken);
  }
  if (model || request.reasoningEffort !== undefined)
    db.prepare(
      "UPDATE scans SET model=COALESCE(?,model),reasoning_effort=COALESCE(?,reasoning_effort) WHERE id=?",
    ).run(model, request.reasoningEffort ?? null, scanId);
  if (row.existing === null) {
    if (row.config === null)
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
    startDisposition: row.existing === null ? "created" : "joined",
    ...(row.active_scan_id === scanId && "validation" in config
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
