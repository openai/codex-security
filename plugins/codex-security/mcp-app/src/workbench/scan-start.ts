import { deepSettings } from "./deep-begin";
import { randomUUID } from "node:crypto";
import { rmdirSync } from "node:fs";
import { basename, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { ScanStartName } from "../workbench-operations";
import {
  concurrentConfirmation,
  existingDeepScan,
  workspaceVersion,
} from "./deep-admission";
import { DeepRequiresPython } from "./deep-coordinator";
import { openWorkbenchDatabase } from "./database";
import { DeferredRepositoryRepair } from "./migrations";
import { captureTarget } from "./registration-target";
import {
  createScanDirectory,
  insertRunningScan,
  needsFeedback,
  filesystemId,
  diffValues,
} from "./running-scan";
import { requireModelOwner, requireUuid, scanOwner } from "./scan-owner";
import { scanContext } from "./scan-context";
import {
  inspectSetup,
  inspectTarget,
  optionalText,
  commitResolver,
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

const defer = { requiresPython: true } as const;
const changed =
  "The selected scan target changed while the scan was starting. Try again.";

async function inspect(db: DatabaseSync, args: Setup) {
  if (args.diffTargetKind === "working_tree") {
    if (args.mode !== "diff" || args.scope !== ".") return;
    const inspected = inspectTarget(args.targetPath, db);
    if (
      !inspected?.target.targetMetadata.isGit ||
      !inspected.target.targetMetadata.reviewChangesSupported
    )
      return;
    const commit = commitResolver(inspected.git);
    const head = inspected.target.targetMetadata.revision;
    if (
      !head ||
      commit(args.diffBaseRevision || "HEAD", "Working-tree base") !== head ||
      commit(args.diffHeadRevision || head, "Working-tree HEAD") !== head
    )
      throw new Error(
        "Repository HEAD changed after these working-tree changes were selected. Select Uncommitted changes again.",
      );
    const binding = targetBinding(db, inspected.target, inspected.tools);
    if (!binding) return;
    const identity = await captureTarget(inspected, ["."], {
      kind: "working_tree",
      base: head,
      head,
    });
    if (
      !identity ||
      (args.diffContentDigest &&
        args.diffContentDigest !== identity.diff?.digest)
    )
      return;
    return { binding, identity, scope: ".", summary: "Uncommitted changes" };
  }
  const inspected = await inspectSetup(args, db);
  if (!inspected) return;
  const {
    setup: { target, scope, diffTarget },
    tools,
    git,
  } = inspected;
  const binding = targetBinding(db, target, tools);
  if (!binding) return;
  const diff = diffTarget
    ? {
        kind: diffTarget.kind,
        base: diffTarget.baseRevision,
        head: diffTarget.headRevision,
      }
    : undefined;
  const identity = await captureTarget({ target, tools, git }, [scope], diff);
  if (!identity) return;
  const summary = diff
    ? diff.kind === "commit"
      ? "Commit " + diff.head.slice(0, 7)
      : diff.base.slice(0, 7) + "…" + diff.head.slice(0, 7)
    : null;
  return { binding, identity, scope, summary };
}

type Selection = Pick<
  NonNullable<Awaited<ReturnType<typeof inspect>>>,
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
  inspect: () => Promise<T | undefined>,
) {
  transaction(db, "BEGIN IMMEDIATE", () => {});
  const current = await inspect();
  if (!current || !sameTarget(selected, current)) throw new Error(changed);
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
    return defer;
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
  if (!load) return;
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
      if (disposition === "joined") return defer;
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
  if (
    process.platform !== "linux" ||
    !args.scanRoot ||
    resolve(args.scanRoot) !== args.scanRoot ||
    (command !== "start-scan" && args.confirmedConcurrentScanId?.length)
  )
    return defer;
  const db = await openWorkbenchDatabase(path, {
    deferred: true,
    requireRepository: true,
  }).catch((error) => {
    if (!(error instanceof DeferredRepositoryRepair)) throw error;
  });
  if (!db) return defer;
  try {
    const result = await start(db, command, args, pluginRoot).catch((error) => {
      if (error instanceof DeepRequiresPython) return defer;
      throw error;
    });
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
  if (!workspaceId) return defer;
  const workspace = saved ? selectedWorkspace(db, workspaceId) : undefined;
  const setup = workspace ?? {
    ...args,
    targetPath: args.targetPath!,
    mode: headless ? ("standard" as const) : args.mode,
  };
  const { targetPath: repository, mode } = setup;
  if (!repository || !mode || (!saved && mode === "deep")) return defer;
  const thread = optionalText(setup.threadId, 512);
  if (!saved && !thread) throw new Error("thread-id is required.");
  const active = () =>
    db
      .prepare(
        "SELECT id,target_id,repository_generation FROM scans WHERE workspace_id=? AND status='running' AND canceled_at IS NULL",
      )
      .get(workspaceId);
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
      const binding =
        inspected && targetBinding(db, inspected.target, inspected.tools);
      if (
        !binding ||
        existing.target_id !== binding.id ||
        existing.repository_generation !== binding.generation
      )
        return defer;
      return (
        context(db, String(existing.id), true, "joined", pluginRoot) ?? defer
      );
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
        if (!checked) return defer;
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
    return inspectTarget(repository, db)
      ? { newScanTarget: repository }
      : defer;
  }
  const selected = await inspect(db, setup);
  if (!selected) return defer;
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
  await recheckScanTarget(db, selected, () => inspect(db, setup));
  let scanDir: string | undefined;
  try {
    return transaction(db, "BEGIN IMMEDIATE", () => {
      if (version() !== before) {
        if (
          workspace &&
          !active() &&
          selectedWorkspace(db, workspaceId).updatedAt !== workspace.updatedAt
        )
          throw new Error(
            "Codex Security setup changed while the scan was starting. Try again.",
          );
        return defer;
      }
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
        if (existing)
          return typeof existing === "string"
            ? (context(db, existing, false, "joined", pluginRoot) ?? defer)
            : defer;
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
      if (needsFeedback(db, binding)) return defer;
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
      const result = context(db, scanId, saved, "created", pluginRoot);
      if (!result) throw new DeferredRepositoryRepair();
      return result;
    });
  } catch (error) {
    if (scanDir) rmdirSync(scanDir);
    if (
      error instanceof DeferredRepositoryRepair ||
      (error as { errcode?: number }).errcode === 5
    )
      return defer;
    throw error;
  }
}
