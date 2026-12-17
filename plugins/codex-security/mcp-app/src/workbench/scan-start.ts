import { deepSettings } from "./deep-begin";
import { randomUUID } from "node:crypto";
import { rmdirSync } from "node:fs";
import { expandHome } from "../helpers/resolve-security-md";
import { resolvedPathText } from "../helpers/helper-files";
import { basename } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { ScanStartName } from "./cli-options";
import {
  concurrentConfirmation,
  existingDeepScan,
  workspaceVersion,
} from "./deep-admission";
import { openWorkbenchDatabase } from "./database";
import { captureTarget } from "./registration-target";
import {
  createScanDirectory,
  insertRunningScan,
  filesystemId,
  diffValues,
} from "./running-scan";
import { requireModelOwner, requireUuid, scanOwner } from "./scan-owner";
import { scanContext } from "./scan-context";
import {
  inspectSetup,
  inspectTarget,
  optionalText,
  diffSummary,
  type Setup,
} from "./setup-inspection";
import { transaction } from "./transaction";
import { targetBinding } from "./workspace-setup";

export type ScanStart = Partial<Setup> & {
  workspaceId?: string;
  workspaceVersion?: string;
  confirmedConcurrentScanId?: string[];
  threadId?: string;
  scanRoot: string;
  model?: string;
  reasoningEffort?: string;
  userContext?: string;
  targetSummary?: string;
  joinOnly?: boolean;
};

export function discardEmptyScanDirectory(path?: string) {
  if (!path) return;
  try {
    rmdirSync(path);
  } catch {
    // Keep any files already written, and preserve the original launch error.
  }
}

export class RetryStart extends Error {}

// A concurrent start can win while the target is being hashed. In that case
// repeat the admission and owner checks against the winning transaction.
export async function retryScanStart<T>(
  db: DatabaseSync,
  start: () => Promise<T>,
) {
  for (let attempt = 0; ; attempt++) {
    try {
      db.exec("PRAGMA busy_timeout=5000");
      return await start();
    } catch (error) {
      if (
        attempt >= 4 ||
        (!(error instanceof RetryStart) &&
          (error as { errcode?: number }).errcode !== 5)
      )
        throw error;
    }
  }
}
const changed =
  "The selected scan target changed while the scan was starting. Try again.";

export function launchBinding(
  db: DatabaseSync,
  inspected: Awaited<ReturnType<typeof inspectSetup>>,
  checkCurrent: () => void,
) {
  // A concurrent first launch can register a checkout after setup saw no
  // target. Read ownership from the same database version as that lookup.
  return transaction(db, "BEGIN", () => {
    checkCurrent();
    return targetBinding(db, inspected.setup.target, inspected.tools);
  });
}

async function inspect(
  db: DatabaseSync,
  args: Setup,
  checkCurrent: () => void,
) {
  const inspected = await inspectSetup(args, db);
  const {
    setup: { target, scope, diffTarget },
    tools,
    git,
  } = inspected;
  const binding = launchBinding(db, inspected, checkCurrent);
  const diff = diffTarget
    ? {
        kind: diffTarget.kind,
        base: diffTarget.baseRevision,
        head: diffTarget.headRevision,
        ...(diffTarget.kind === "working_tree"
          ? { digest: diffTarget.contentDigest }
          : {}),
      }
    : undefined;
  const identity = await captureTarget({ target, tools, git }, [scope], diff);
  if (!identity)
    throw new Error("Could not snapshot the selected working-tree changes.");
  const summary = diffTarget ? diffSummary(diffTarget) : null;
  return { binding, identity, scope, summary };
}

type Selection = Pick<
  Awaited<ReturnType<typeof inspect>>,
  "binding" | "scope" | "identity"
>;

function sameTarget(first: Selection, second: Selection) {
  return (
    first.binding.id === second.binding.id &&
    first.binding.generation === second.binding.generation &&
    first.binding.original.dev === second.binding.original.dev &&
    first.binding.original.ino === second.binding.original.ino &&
    first.scope === second.scope &&
    first.identity.revision === second.identity.revision &&
    first.identity.snapshot === second.identity.snapshot &&
    JSON.stringify(first.identity.diff) === JSON.stringify(second.identity.diff)
  );
}

export { inspect as inspectScanTarget };

// Recheck the checkout after waiting for writers. Never hold the write
// lock while hashing or wait on it after the final snapshot.
export async function recheckScanTarget<T extends Selection>(
  db: DatabaseSync,
  selected: T,
  inspect: () => Promise<T>,
) {
  transaction(db, "BEGIN IMMEDIATE", () => {});
  const current = await inspect();
  if (!sameTarget(selected, current)) throw new Error(changed);
  db.exec("PRAGMA busy_timeout=0");
  return current;
}

function selectedWorkspace(db: DatabaseSync, id: string) {
  // JSON avoids truncating context or title strings at an embedded NUL.
  const row = db
    .prepare(
      `SELECT json_object(
      'submitted',submitted,'threadId',thread_id,'targetPath',target_path,
      'targetId',target_id,'updatedAt',updated_at,'mode',default_mode,'scope',default_scope,
      'diffTargetKind',diff_target_kind,'diffBaseRevision',diff_base_revision,
      'diffHeadRevision',diff_head_revision,'diffContentDigest',diff_content_digest,
      'config',deep_scan_config_json,
      'targetSummary',target_summary,'userContext',user_context
    ) AS data FROM workspaces WHERE id=?`,
    )
    .get(id);
  if (!row)
    throw new Error(
      "Codex Security workspace not found. Reopen it to continue.",
    );
  const workspace = JSON.parse(String(row.data), (_, v) =>
    v === null ? undefined : v,
  ) as Setup & {
    config?: string;
    submitted: number;
    targetId: string;
    updatedAt: string;
    threadId?: string;
    targetSummary?: string;
    userContext?: string;
  };
  if (!workspace.submitted || !workspace.targetPath)
    throw new Error("Save the Codex Security setup before starting the scan.");
  return workspace;
}

function joinedScan(
  db: DatabaseSync,
  selected: Selection,
  repository: string,
  thread: string,
  mode: string,
  context: string | null,
  summary: string | null,
  headless: boolean,
) {
  const { identity, scope, binding } = selected;
  const row = db
    .prepare(
      `
    SELECT s.id,s.target_id,s.repository_generation
    FROM scans s JOIN workspaces w ON w.active_scan_id=s.id
    WHERE coalesce(s.continuation_thread_id,w.thread_id)=? AND s.recipe_json IS NULL
      AND w.target_path=? AND w.default_scope=? AND w.default_mode=?
      AND w.user_context IS ? AND w.target_summary IS ? AND w.submitted=1
      AND w.diff_target_kind IS ? AND w.diff_base_revision IS ?
      AND w.diff_head_revision IS ? AND w.diff_content_digest IS ?
      AND s.target_revision=? AND s.target_snapshot_digest IS ?
      AND s.target_device=? AND s.target_inode=? AND s.status='running'
      AND s.handoff_status='delivered'
      AND (s.handoff_claim_token IS NOT NULL)=?
      AND (s.handoff_claim_token IS NULL OR s.continuation_thread_id=w.thread_id)
    ORDER BY s.updated_at DESC,s.started_at DESC,s.id LIMIT 1`,
    )
    .get(
      thread,
      repository,
      scope,
      mode,
      context,
      summary,
      ...diffValues(identity),
      identity.revision,
      identity.snapshot,
      filesystemId(binding.original.dev),
      filesystemId(binding.original.ino),
      Number(headless),
    );
  if (!row) return;
  if (
    row.target_id !== binding.id ||
    row.repository_generation !== binding.generation
  )
    throw new Error(changed);
  requireModelOwner(scanOwner(db, String(row.id)), thread);
  return String(row.id);
}

function context(
  db: DatabaseSync,
  id: string,
  workspace: boolean,
  disposition: "created" | "joined",
  pluginRoot?: string,
) {
  const load = scanContext(db, id, undefined, pluginRoot, false);
  if (!load) throw new Error("Could not load the selected scan.");
  const config = db
    .prepare(
      `SELECT w.deep_scan_config_json AS config FROM workspaces w
      JOIN scans s ON w.id=s.workspace_id WHERE s.id=?`,
    )
    .get(id)!.config;
  const validation = config ? JSON.parse(String(config)).validation : undefined;
  return async () => {
    const result = await load();
    if (!result) {
      if (disposition === "joined")
        throw new Error("Could not load the selected scan.");
      throw new Error("Could not load the newly registered scan.");
    }
    return {
      ...(workspace
        ? result.workspace
        : { ...result, startDisposition: disposition }),
      ...("validationProvider" in result.workspace &&
      result.workspace.mode !== "deep"
        ? { validationProviderConfiguration: validation }
        : {}),
    };
  };
}

export async function startScan(
  path: string,
  command: ScanStartName,
  args: ScanStart,
  pluginRoot?: string,
) {
  if (!args.scanRoot) throw new Error("A scan artifact root is required.");
  const scanRoot = resolvedPathText(
    expandHome(args.scanRoot, process.env.HOME),
    false,
  );
  const db = await openWorkbenchDatabase(path, {
    deferred: true,
  });
  try {
    const result = await retryScanStart(db, () =>
      start(db, command, { ...args, scanRoot }, pluginRoot),
    );
    return typeof result === "function" ? await result() : result;
  } finally {
    db.close();
  }
}

async function start(
  db: DatabaseSync,
  command: ScanStartName,
  args: ScanStart,
  pluginRoot?: string,
) {
  const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
  const before = version();
  const saved = command === "start-scan";
  const headless = command === "start-headless-standard-scan";
  const workspaceId = saved
    ? requireUuid(args.workspaceId ?? "", "workspace-id")
    : randomUUID();
  const workspace = saved ? selectedWorkspace(db, workspaceId) : undefined;
  const setup = workspace ?? {
    ...args,
    targetPath: args.targetPath!,
    mode: headless ? ("standard" as const) : args.mode,
  };
  const { mode } = setup;
  if (!setup.targetPath || !mode || (!saved && mode === "deep"))
    throw new Error("A standard or diff scan target is required.");
  const repository = resolvedPathText(
    expandHome(setup.targetPath, process.env.HOME),
    false,
  );
  if (!workspace && args.validationProjectJson != null) {
    const project = JSON.parse(args.validationProjectJson);
    if (!project || typeof project !== "object" || Array.isArray(project))
      throw new Error("Project validation settings must be a JSON object.");
  }
  const thread = optionalText(setup.threadId, 512);
  if (!saved && !thread) throw new Error("thread-id is required.");
  const active = () =>
    db
      .prepare(
        "SELECT id,target_id,repository_generation FROM scans WHERE workspace_id=? AND status='running' AND canceled_at IS NULL",
      )
      .get(workspaceId);
  const checkCurrent = () => {
    if (version() === before) return;
    if (
      workspace &&
      !active() &&
      selectedWorkspace(db, workspaceId).updatedAt !== workspace.updatedAt
    )
      throw new Error(
        "Codex Security setup changed while the scan was starting. Try again.",
      );
    throw new RetryStart(changed);
  };
  const consent = () => {
    const pending = concurrentConfirmation(db, args.confirmedConcurrentScanId);
    return (
      pending && {
        ...pending,
        workspaceVersion: workspaceVersion(db, workspaceId).version,
      }
    );
  };
  if (workspace) {
    const existing = active();
    if (args.confirmedConcurrentScanId?.length) {
      const expected = workspaceVersion(db, workspaceId);
      const matches = existing
        ? args.workspaceVersion?.split(".")[0] === expected.digest
        : args.workspaceVersion === expected.version;
      if (!matches)
        throw new Error(
          "Concurrent scan confirmation requires the current workspace setup. Try again.",
        );
    }
    if (existing) {
      const inspected = inspectTarget(repository, db);
      const binding = targetBinding(db, inspected.target, inspected.tools);
      if (
        existing.target_id !== binding.id ||
        existing.repository_generation !== binding.generation
      )
        throw new Error(changed);
      return context(db, String(existing.id), true, "joined", pluginRoot);
    }
    if (mode === "deep" && workspace.config !== undefined) {
      const parsed = deepSettings.safeParse(
        JSON.parse(workspace.config)?.settings,
      );
      if (!parsed.success)
        throw new Error(
          "Invalid saved Deep Scan settings. Save the setup again. " +
            parsed.error.message,
        );
    }
    if (mode === "deep") {
      const pending = consent();
      if (pending) {
        const checked = await inspectSetup(setup, db);
        if (
          !thread ||
          !existingDeepScan(db, thread, repository, checked.setup.scope)
        )
          return pending;
      }
    }
  } else if (
    args.joinOnly &&
    !db
      .prepare(
        "SELECT 1 FROM scans WHERE target_path=? AND status='running' LIMIT 1",
      )
      .get(repository)
  ) {
    return {
      newScanTarget: inspectTarget(setup.targetPath, db).target.targetPath,
    };
  }
  const selected = await inspect(db, setup, checkCurrent);
  const { binding, scope, identity } = selected;
  if (workspace && workspace.targetId !== binding.id)
    throw new Error(
      "The saved workspace no longer matches the selected repository target.",
    );
  const targetSummary =
    (workspace && mode !== "diff"
      ? null
      : optionalText(setup.targetSummary, 2400)) ?? selected.summary;
  const userContext = optionalText(setup.userContext);
  await recheckScanTarget(db, selected, () => inspect(db, setup, checkCurrent));
  let scanDir: string | undefined;
  try {
    return transaction(db, "BEGIN IMMEDIATE", () => {
      checkCurrent();
      if (!workspace) {
        const existing = joinedScan(
          db,
          selected,
          repository,
          thread!,
          mode,
          userContext,
          targetSummary,
          headless,
        );
        if (existing) return context(db, existing, false, "joined", pluginRoot);
        if (args.joinOnly) return { newScanTarget: repository };
      }
      if (mode === "deep") {
        if (thread && existingDeepScan(db, thread, repository, scope))
          throw new Error(
            "This Codex thread already has an active Deep Scan for the selected target and scope. Rejoin that scan instead of starting another one.",
          );
        const pending = consent();
        if (pending) return pending;
      }
      const timestamp = new Date().toISOString(),
        scanId = randomUUID();
      binding.register(timestamp);
      if (!workspace)
        db.prepare(
          `INSERT INTO workspaces(id,thread_id,target_id,target_path,target_title,target_summary,
          default_scope,default_mode,user_context,diff_target_kind,diff_base_revision,diff_head_revision,
          diff_content_digest,submitted,created_at,updated_at,deep_scan_config_json)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)`,
        ).run(
          workspaceId,
          thread,
          binding.id,
          repository,
          basename(repository),
          targetSummary,
          scope,
          mode,
          userContext,
          ...diffValues(identity),
          timestamp,
          timestamp,
          args.validationProjectJson ?? null,
        );
      scanDir = createScanDirectory(
        args.scanRoot,
        repository,
        identity.revision,
        timestamp,
      );
      insertRunningScan(db, {
        scanId,
        workspaceId,
        repository,
        mode,
        scope,
        binding,
        identity,
        scanDir,
        timestamp,
        handoffStatus: workspace ? "pending" : "delivered",
        model: optionalText(args.model, 200),
        reasoningEffort: args.reasoningEffort,
        threadId: thread,
        targetSummary,
        userContext,
        pluginRoot,
      });
      if (headless) {
        const claim = db
          .prepare(
            `UPDATE scans SET handoff_claim_token=?, continuation_thread_id=?
             WHERE id=? AND status='running' AND handoff_status='delivered'
               AND handoff_claim_token IS NULL AND continuation_thread_id IS NULL`,
          )
          .run(randomUUID(), thread, scanId);
        if (claim.changes !== 1)
          throw new Error(
            "Codex Security headless scan ownership could not be recorded.",
          );
      }
      return context(db, scanId, saved, "created", pluginRoot);
    });
  } catch (error) {
    discardEmptyScanDirectory(scanDir);
    throw error;
  }
}
