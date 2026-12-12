import { lstatSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { ancestors } from "../helpers/inventory-paths";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { openWorkbenchDatabase } from "./database";
import { linuxGitGeneration } from "./git-generation";
import { DeferredRepositoryRepair } from "./migrations";
import {
  canUpgradeLinuxGenerations,
  stableTargetId,
} from "./repository-migrations";
import { matchesScanOwners } from "./repository-scope";
import { requireUuid } from "./scan-owner";
import {
  scanResult,
  validationSelection,
  workspaceState,
} from "./scan-context";
import {
  deepSetup,
  diffSummary,
  inspectSetup,
  inspectTarget,
  optionalText,
  type Setup,
} from "./setup-inspection";
import { transaction } from "./transaction";

const defer = { requiresPython: true };
type Inspected = NonNullable<Awaited<ReturnType<typeof inspectSetup>>>;

export async function inspectionCommand(
  command: "inspect-target" | "inspect-setup",
  args: Setup,
) {
  if (command === "inspect-target")
    return inspectTarget(args.targetPath)?.target ?? defer;
  const result = await inspectSetup(args);
  if (!result) return defer;
  if (args.mode === "deep") {
    const deepScanConfig = deepSetup(args.deepScanProjectJson);
    if (!deepScanConfig) return defer;
    return {
      ...result.setup,
      deepScanConfig,
      ...validationSelection(deepScanConfig),
    };
  }
  if (args.deepScanProjectJson !== undefined) return defer;
  return {
    ...result.setup,
    ...validationSelection(
      args.validationProjectJson && parseJson(args.validationProjectJson),
    ),
  };
}

type WorkspaceCommand = "create-workspace" | "get-workspace" | "save-workspace";
export type WorkspaceSetup = Partial<Setup> & {
  workspaceId: string;
  threadId?: string;
  targetTitle?: string;
  targetSummary?: string;
  userContext?: string;
};

// Prepare in the caller's database snapshot. Register only while holding the
// writer lock and after verifying that the snapshot is still current.
export function targetBinding(
  database: DatabaseSync,
  target: Inspected["setup"]["target"],
  tools: Inspected["tools"],
) {
  const { targetPath: path, targetMetadata } = target;
  const original = statSync(path, { bigint: true });
  const id = tools.target?.id ?? stableTargetId(path);
  let root = path;
  for (const parent of ancestors(path))
    if (lstatSync(join(parent, ".git"), { throwIfNoEntry: false }))
      root = parent;
  const generation = targetMetadata.isGit
    ? linuxGitGeneration(path, tools.git, tools.stat)?.generation
    : null;
  if (generation === undefined || !canUpgradeLinuxGenerations(database)) return;
  if (tools.target) {
    if (
      root !== tools.target.root ||
      generation !== tools.target.identity ||
      !matchesScanOwners(database, id, path, generation)
    )
      return;
  } else if (
    database
      .prepare(
        "SELECT 1 FROM scans WHERE target_id = ? OR target_path = ? LIMIT 1",
      )
      .get(id, path)
  )
    return;
  return {
    id,
    generation,
    original,
    register(timestamp: string) {
      const current = statSync(path, { bigint: true });
      if (
        original.dev !== current.dev ||
        original.ino !== current.ino ||
        !realpathSync
          .native(path, { encoding: "buffer" })
          .equals(Buffer.from(path))
      )
        throw new Error(
          "The repository target changed while it was being registered.",
        );
      if (tools.target) return;
      database
        .prepare(
          `
        INSERT INTO security_targets(id, current_path, display_name, repository_identity, git_checkout_root, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `,
        )
        .run(
          id,
          path,
          target.displayName,
          generation,
          root,
          timestamp,
          timestamp,
        );
    },
  };
}

const alreadyStarted =
  "This workspace already has a scan. Open a new workspace to change setup.";

function setupState(database: DatabaseSync, id: string, inspected?: Inspected) {
  const state = workspaceState(database, id);
  return {
    ...state,
    setupValidation: { error: null, valid: !!inspected },
    ...(inspected
      ? {
          targetMetadata: inspected.setup.target.targetMetadata,
          diffTarget: inspected.setup.diffTarget,
        }
      : {}),
  };
}

async function prepare(
  database: DatabaseSync,
  command: WorkspaceCommand,
  args: WorkspaceSetup,
) {
  const id = requireUuid(args.workspaceId, "workspace-id");
  const create = command === "create-workspace";
  const read = command === "get-workspace";
  const thread = optionalText(args.threadId, 512);
  if (!create) {
    const row = database
      .prepare(
        "SELECT json_quote(active_scan_id) AS active, thread_id IS ? AS owner FROM workspaces WHERE id = ?",
      )
      .get(thread, id);
    if (!row)
      throw new Error(
        "Codex Security workspace not found. Reopen it to continue.",
      );
    if (read && args.threadId !== undefined && !row.owner)
      throw new Error("Codex Security workspace not found in this thread.");
    const active = JSON.parse(String(row.active));
    if (active !== null) {
      if (!read) throw new Error(alreadyStarted);
      const saved = scanResult(database, active);
      if (!saved || saved.scan.workspace_id !== id) return defer;
      return { saved, workspace: workspaceState(database, id) };
    }
  }
  const previous = create ? null : workspaceState(database, id);
  const selected =
    read && previous
      ? ({
          targetPath: previous.targetPath,
          mode: previous.mode,
          scope: previous.scope,
          diffTargetKind: previous.diffTarget?.kind,
          diffBaseRevision: previous.diffTarget?.baseRevision,
          diffHeadRevision: previous.diffTarget?.headRevision,
          diffContentDigest: previous.diffTarget?.contentDigest,
        } as Partial<Setup>)
      : args;
  const path = selected.targetPath;
  const mode = selected.mode ?? "standard";
  if (mode !== "standard" && mode !== "diff" && mode !== "deep") return defer;
  if (
    create &&
    [path, args.scope].some((value) => value && [...value].length > 4096)
  )
    throw new Error("Text value must be no longer than 4096 characters.");

  let inspected: Inspected | undefined;
  if (path) {
    try {
      inspected = await inspectSetup(
        { ...selected, targetPath: path },
        database,
      );
    } catch (error) {
      // Invalid drafts retain the original spelling and rejected checkout
      // boundaries. Let Python record or restore those before any write.
      if (create || read) return defer;
      throw error;
    }
    if (!inspected) return defer;
  } else if ((!read && !create) || mode === "diff") return defer;
  if (read) return setupState(database, id, inspected);

  let config = args.validationProjectJson ?? null;
  if (!create && mode === "deep") {
    const snapshot = deepSetup(args.deepScanProjectJson);
    if (!snapshot) return defer;
    config = JSON.stringify(snapshot);
  } else if (args.deepScanProjectJson !== undefined) return defer;
  const binding =
    inspected &&
    targetBinding(database, inspected.setup.target, inspected.tools);
  if (inspected && !binding) return defer;
  const target = inspected?.setup.target;
  const diff = inspected?.setup.diffTarget;
  const changed = previous?.targetPath !== target?.targetPath;
  const title = create
    ? optionalText(args.targetTitle, 200)
    : changed
      ? target!.displayName
      : previous!.targetTitle;
  let summary =
    args.targetSummary !== undefined
      ? optionalText(args.targetSummary, 2400)
      : changed
        ? null
        : (previous?.targetSummary ?? null);
  if (!create && !summary && diff) summary = diffSummary(diff);

  const values = {
    id,
    mode,
    title,
    summary,
    target: binding?.id ?? null,
    path: target?.targetPath ?? null,
    scope:
      inspected?.setup.scope ?? (optionalText(args.scope) ? args.scope! : "."),
    context: optionalText(args.userContext),
    kind: diff?.kind ?? null,
    base: diff?.baseRevision ?? null,
    head: diff?.headRevision ?? null,
    digest: diff?.kind === "working_tree" ? diff.contentDigest : null,
    now: new Date().toISOString(),
  };
  return () => {
    binding?.register(values.now);
    if (create)
      database
        .prepare(
          `
        INSERT INTO workspaces(id, thread_id, target_id, target_path, target_title, target_summary, default_scope,
          default_mode, user_context, diff_target_kind, diff_base_revision, diff_head_revision, diff_content_digest, created_at, updated_at)
        VALUES ($id, $thread, $target, $path, $title, $summary, $scope, $mode, $context, $kind, $base, $head, $digest, $now, $now)
      `,
        )
        .run({ ...values, thread });
    else {
      const saved = database
        .prepare(
          `
        UPDATE workspaces SET target_id=$target, target_path=$path, target_title=$title, target_summary=$summary,
          default_scope=$scope, default_mode=$mode, user_context=$context, diff_target_kind=$kind, diff_base_revision=$base,
          diff_head_revision=$head, diff_content_digest=$digest, deep_scan_config_json=$config, submitted=1, updated_at=$now
        WHERE id=$id AND active_scan_id IS NULL AND target_path_unvalidated=0
      `,
        )
        .run({ ...values, config });
      if (saved.changes !== 1) throw new Error(alreadyStarted);
    }
    return setupState(database, id, inspected);
  };
}

export async function workspaceCommand(
  path: string,
  command: WorkspaceCommand,
  args: WorkspaceSetup,
) {
  if (process.platform !== "linux") return defer;
  const database = await openWorkbenchDatabase(path, {
    deferred: true,
    requireRepository: true,
  }).catch((error: unknown) => {
    if (!(error instanceof DeferredRepositoryRepair)) throw error;
  });
  if (!database) return defer;
  try {
    // Run Git probes in a read snapshot, without blocking progress writers.
    // Never write against a different set of checkout or workspace records.
    const version = () =>
      database.prepare("PRAGMA data_version").get()!.data_version;
    const before = version();
    database.exec("BEGIN");
    let prepared;
    try {
      prepared = await prepare(database, command, args);
    } finally {
      database.exec("ROLLBACK");
    }
    if (typeof prepared !== "function") {
      if (!("saved" in prepared)) return prepared;
      const files = await prepared.saved.loadFiles();
      if (!files) return defer;
      const results = { ...prepared.saved.result, ...files };
      requireFiniteNumbers(results);
      return {
        ...prepared.workspace,
        results,
        userContext: results.userContext,
      };
    }
    return transaction(database, "BEGIN IMMEDIATE", () =>
      version() === before ? prepared() : defer,
    );
  } finally {
    database.close();
  }
}
