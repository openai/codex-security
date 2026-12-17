import { randomUUID } from "node:crypto";
import { realpathSync, rmdirSync, statSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { begin, beginRegistered, insertDeepRun } from "./deep-begin";
import { DeepRequiresPython } from "./deep-coordinator";
import { timestamp, upsert } from "./deep-workers";
import { registrationTarget } from "./registration-target";
import {
  createScanDirectory,
  filesystemId,
  insertRunningScan,
  needsFeedback,
  saved,
} from "./running-scan";
import { otherRunningDeepScans } from "./scan-context";
import { inspectScanTarget, recheckScanTarget } from "./scan-start";
import { deepSetup, inspectSetup, optionalText } from "./setup-inspection";
import { transaction } from "./transaction";
import { targetBinding } from "./workspace-setup";

export const launch = begin.omit({ scanId: true, claimToken: true }).extend({
  targetPath: z.string(),
  scope: z.string().optional(),
  scanRoot: upsert.shape.promptPath,
  userContextStdin: z.boolean().optional(),
  userContext: z.string().optional(),
  confirmedConcurrentScanId: z.array(z.string()).optional(),
});

// Terminal results may be recovered by another thread until acknowledged.
// Compare the original spelling of the project path even if it no longer exists.
const terminal = `
  FROM scans s JOIN deep_scan_runs r ON r.scan_id=s.id
  JOIN workspaces w ON w.id=s.workspace_id
  WHERE s.target_path=? AND s.scope=? AND r.discovery_user_context_json=?
    AND (r.pending_target_project_path IS NULL OR r.pending_target_project_path=?)
    AND s.mode='deep' AND s.recipe_json IS NULL AND s.canceled_at IS NULL
    AND ((s.status='running' AND coalesce(s.deep_scan_owner_thread_id,w.thread_id) != ?)
      OR (s.status='complete' AND r.pending_target_project_path IS NOT NULL))
    AND s.handoff_status='delivered' AND s.handoff_claim_token IS NULL
    AND s.continuation_thread_id IS NULL AND w.active_scan_id=s.id
    AND r.status='succeeded' AND r.phase='terminal' AND r.cancel_requested=0
    AND r.terminal_reason IN ('capped','saturated') AND r.manifest_path IS NOT NULL
    AND r.completed_at IS NOT NULL`;

export async function launchDeepScan<T>(
  db: DatabaseSync,
  decode: TextDecoder,
  args: z.infer<typeof launch>,
  result: (scanId: string, extra: Record<string, unknown>) => T,
  pluginRoot?: string,
) {
  const threadId = optionalText(args.threadId, 512);
  if (!threadId) throw new Error("thread-id is required.");
  const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
  const before = version();
  const inspected = await inspectSetup({ ...args, mode: "deep" }, db);
  if (!inspected) throw new DeepRequiresPython();
  const {
    setup: { target, scope },
    tools,
    git,
  } = inspected;
  const repository = target.targetPath;
  const pending = () => {
    if (args.joinOnly) return { newScanTarget: repository };
    const scans = otherRunningDeepScans(db, null);
    if (!scans) throw new DeepRequiresPython();
    if (
      scans.some(
        (scan) => !args.confirmedConcurrentScanId?.includes(scan.scanId),
      )
    )
      return { confirmationRequired: true, otherRunningDeepScans: scans };
  };
  // A launch committed between these reads must not prompt its own thread
  // for permission to run a second scan.
  const { existing, admission } = transaction(db, "BEGIN", () => {
    const existing = db
      .prepare(
        `
    SELECT s.id FROM scans s JOIN workspaces w ON w.id=s.workspace_id
    WHERE (w.thread_id=? OR w.thread_id IS NULL) AND coalesce(s.deep_scan_owner_thread_id,w.thread_id)=?
      AND s.target_path=? AND s.scope=? AND s.mode='deep' AND s.status='running'
    ORDER BY s.updated_at DESC,s.started_at DESC,s.id LIMIT 1`,
      )
      .get(threadId, threadId, repository, scope);
    return { existing, admission: existing ? undefined : pending() };
  });
  if (existing) {
    return transaction(db, "BEGIN IMMEDIATE", () => {
      if (version() !== before) throw new DeepRequiresPython();
      const scanId = String(existing.id);
      return result(
        scanId,
        beginRegistered(db, decode, {
          scanId,
          threadId,
          modelThreadId: args.modelThreadId,
          joinOnly: args.joinOnly,
          workflowVersion: args.workflowVersion,
          model: args.model,
          reasoningEffort: args.reasoningEffort,
          serviceTier: args.serviceTier,
          deepScanProjectJson: args.deepScanProjectJson,
        }),
      );
    });
  }
  const userContext = optionalText(args.userContext);
  const projectPath = args.projectConfigPath ?? "";
  const match = [repository, scope, saved(userContext), projectPath, threadId];
  if (admission && !db.prepare(`SELECT 1 ${terminal} LIMIT 1`).get(...match))
    return admission;

  const binding = targetBinding(db, target, tools);
  if (!binding) throw new DeepRequiresPython();
  const identity = await registrationTarget(
    { target, tools, git },
    { kind: "repository" },
    [scope],
  );
  if (!identity) throw new DeepRequiresPython();
  await recheckScanTarget(db, { binding, identity, scope, summary: null }, () =>
    inspectScanTarget(db, { ...args, mode: "deep" }),
  );
  let scanDir: string | undefined;
  try {
    return transaction(db, "BEGIN IMMEDIATE", () => {
      const metadata = statSync(repository, { bigint: true });
      if (
        metadata.dev !== binding.original.dev ||
        metadata.ino !== binding.original.ino ||
        !realpathSync
          .native(repository, { encoding: "buffer" })
          .equals(Buffer.from(repository))
      )
        throw new Error(
          "The selected scan target changed while the scan was starting. Try again.",
        );
      // A concurrent launch or checkout repair invalidates the admission and
      // owner checks. Retry through the workbench before publishing any state.
      if (before !== version()) throw new DeepRequiresPython();
      const previous = db
        .prepare(
          `SELECT s.id,s.target_id,w.deep_scan_config_json ${terminal}
        AND s.target_revision=? AND s.target_snapshot_digest=? AND s.target_device=? AND s.target_inode=?
        ORDER BY (coalesce(s.deep_scan_owner_thread_id,w.thread_id)=?) DESC,
          r.completed_at DESC,s.updated_at DESC,s.id LIMIT 1`,
        )
        .get(
          ...match,
          identity.revision,
          identity.snapshot,
          filesystemId(metadata.dev),
          filesystemId(metadata.ino),
          threadId,
        );
      if (previous) {
        if (previous.target_id !== binding.id) throw new DeepRequiresPython();
        const config = JSON.parse(String(previous.deep_scan_config_json));
        return result(String(previous.id), {
          startDisposition: "joined",
          ...(config?.validation && {
            validationProviderConfiguration: config.validation,
          }),
        });
      }
      const consent = pending();
      if (consent) return consent;
      const config = deepSetup(args.deepScanProjectJson);
      if (!config || needsFeedback(db, binding)) throw new DeepRequiresPython();
      const model = optionalText(args.model, 200);
      const now = timestamp(),
        workspaceId = randomUUID(),
        scanId = randomUUID();
      binding.register(now);
      db.prepare(
        `INSERT INTO workspaces(id,thread_id,target_id,target_path,target_title,default_scope,default_mode,
        user_context,submitted,created_at,updated_at,deep_scan_config_json)
        VALUES (?,?,?,?,?,?,'deep',?,1,?,?,?)`,
      ).run(
        workspaceId,
        threadId,
        binding.id,
        repository,
        target.displayName,
        scope,
        userContext,
        now,
        now,
        JSON.stringify(config),
      );
      scanDir = createScanDirectory(
        args.scanRoot,
        repository,
        identity.revision,
        now,
      );
      insertRunningScan(db, {
        scanId,
        workspaceId,
        repository,
        scope,
        mode: "deep",
        binding,
        identity,
        scanDir,
        timestamp: now,
        handoffStatus: "delivered",
        threadId,
        model,
        reasoningEffort: args.reasoningEffort,
        userContext,
        pluginRoot,
      });
      insertDeepRun(
        db,
        scanId,
        config.settings,
        args,
        now,
        projectPath,
        userContext,
      );
      return result(scanId, {
        startDisposition: "created",
        ...(config.validation && {
          validationProviderConfiguration: config.validation,
        }),
      });
    });
  } catch (error) {
    if (scanDir) rmdirSync(scanDir);
    if ((error as { errcode?: number }).errcode === 5)
      throw new DeepRequiresPython();
    throw error;
  }
}
