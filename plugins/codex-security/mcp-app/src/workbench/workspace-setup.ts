import { lstatSync, realpathSync, statSync } from "node:fs";
import { expandHome } from "../helpers/resolve-security-md";
import { resolvedPathText } from "../helpers/helper-files";
import { isRecord } from "../record";
import { join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { ancestors } from "../helpers/inventory-paths";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { openWorkbenchDatabase } from "./database";
import { linuxGitGeneration } from "./git-generation";
import { stableTargetId } from "./repository-migrations";
import { repositoryOwner } from "./repository-scope";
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

type Inspected = NonNullable<Awaited<ReturnType<typeof inspectSetup>>>;

export async function inspectionCommand(
  command: "inspect-target" | "inspect-setup",
  args: Setup,
) {
  if (command === "inspect-target")
    return inspectTarget(args.targetPath).target;
  const result = await inspectSetup(args);
  if (args.mode === "deep") {
    const deepScanConfig = deepSetup(args.deepScanProjectJson);
    return {
      ...result.setup,
      deepScanConfig,
      ...validationSelection(deepScanConfig),
    };
  }
  if (args.deepScanProjectJson !== undefined)
    throw new Error("Project Deep Scan settings require Deep Scan mode.");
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
  const live = targetMetadata.isGit
    ? linuxGitGeneration(path, tools.git, tools.stat)
    : undefined;
  if (targetMetadata.isGit && !live)
    throw new Error("Cannot establish the selected Git checkout identity.");
  const owner = repositoryOwner(
    database,
    id,
    path,
    tools.target?.identity ?? null,
    live,
    true,
  );
  if (!owner || (owner.historical && !tools.target)) {
    throw new Error(
      "The repository checkout at " +
        path +
        " no longer matches its recorded security scan history; refusing to reuse its target.",
    );
  }
  const { generation } = owner;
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
      if (tools.target) {
        // Do not infer a missing historical boundary from today's checkout.
        const previous = tools.target.root;
        const wider =
          previous && [...ancestors(previous)].includes(root) ? root : previous;
        // An old scan with no binding can still belong to this checkout,
        // but only a target without history may be rebound to a generation.
        const identity = owner.historical ? tools.target.identity : generation;
        if (wider !== previous || identity !== tools.target.identity) {
          const result = database
            .prepare(
              `UPDATE security_targets SET git_checkout_root=?,repository_identity=?,updated_at=?
            WHERE id=? AND current_path=? AND repository_identity IS ?
            AND (repository_identity IS ? OR NOT EXISTS (
              SELECT 1 FROM scans WHERE target_id=? OR target_path=?))`,
            )
            .run(
              wider,
              identity,
              timestamp,
              id,
              path,
              tools.target.identity,
              identity,
              id,
              path,
            );
          if (!result.changes)
            throw new Error(
              "The repository target changed while it was being registered.",
            );
        }
        return;
      }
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

function rejectedCheckoutRoots(value: string) {
  try {
    const lexical = resolve(expandHome(value, process.env.HOME));
    const canonical = resolvedPathText(lexical, false);
    const roots = new Set([lexical, canonical]);
    for (const path of [lexical, canonical]) {
      for (const parent of ancestors(path)) {
        if (!lstatSync(join(parent, ".git"), { throwIfNoEntry: false }))
          continue;
        roots.add(parent);
        roots.add(resolvedPathText(parent, false));
      }
    }
    return JSON.stringify([...roots].sort());
  } catch {
    return null;
  }
}

function setupState(
  database: DatabaseSync,
  id: string,
  inspected?: Inspected,
  rejected?: ReturnType<typeof inspectTarget>,
  error: string | null = null,
) {
  const state = workspaceState(database, id);
  return {
    ...state,
    setupValidation: { error, valid: !!inspected },
    ...(rejected && { targetMetadata: rejected.target.targetMetadata }),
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
      if (!saved || saved.scan.workspace_id !== id)
        throw new Error("Codex Security scan not found.");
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
  const path = optionalText(selected.targetPath)
    ? selected.targetPath
    : undefined;
  const scope = optionalText(selected.scope) ? selected.scope! : ".";
  const mode = selected.mode ?? "standard";
  if (mode !== "standard" && mode !== "diff" && mode !== "deep")
    throw new Error("Unknown scan mode.");
  if (
    create &&
    [path, scope].some((value) => value && [...value].length > 4096)
  )
    throw new Error("Text value must be no longer than 4096 characters.");

  const draftDiff =
    create && mode === "diff"
      ? {
          diffTargetKind: args.diffTargetKind,
          diffBaseRevision:
            optionalText(args.diffBaseRevision, 512) ?? undefined,
          diffHeadRevision:
            optionalText(args.diffHeadRevision, 512) ?? undefined,
          diffContentDigest:
            optionalText(args.diffContentDigest, 128) ?? undefined,
        }
      : undefined;
  let inspected: Inspected | undefined;
  let rejected: ReturnType<typeof inspectTarget> | undefined;
  let validationError: string | null = null;
  if (path) {
    try {
      inspected = await inspectSetup(
        create
          ? { targetPath: path, mode, scope, ...draftDiff }
          : { ...selected, targetPath: path, scope },
        database,
      );
    } catch (error) {
      if (!create && !read) throw error;
      validationError = error instanceof Error ? error.message : String(error);
      // A valid repository with an invalid scope still gets an identity.
      try {
        rejected = inspectTarget(path, database);
      } catch {
        /* Preserve the original setup diagnostic. */
      }
    }
  } else if (!read && !create)
    throw new Error("Scan target must be an absolute local directory path.");
  if (read)
    return setupState(database, id, inspected, rejected, validationError);

  let config = args.validationProjectJson ?? null;
  if (!create && mode === "deep") {
    config = JSON.stringify(deepSetup(args.deepScanProjectJson));
  } else if (args.deepScanProjectJson !== undefined)
    throw new Error("Project Deep Scan settings require Deep Scan mode.");
  else if (config !== null && !isRecord(parseJson(config)))
    throw new Error("Project validation settings must be a JSON object.");
  const target = inspected?.setup.target ?? rejected?.target;
  const tools = inspected?.tools ?? rejected?.tools;
  const binding =
    target && tools ? targetBinding(database, target, tools) : undefined;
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
    path: target?.targetPath ?? path ?? null,
    scope: inspected?.setup.scope ?? scope,
    context: optionalText(args.userContext),
    kind: diff?.kind ?? draftDiff?.diffTargetKind ?? null,
    base: diff?.baseRevision ?? draftDiff?.diffBaseRevision ?? null,
    head: diff?.headRevision ?? draftDiff?.diffHeadRevision ?? null,
    digest:
      diff?.kind === "working_tree"
        ? diff.contentDigest
        : (draftDiff?.diffContentDigest ?? null),
    now: new Date().toISOString(),
  };
  return () => {
    binding?.register(values.now);
    if (create)
      database
        .prepare(
          `
        INSERT INTO workspaces(id, thread_id, target_id, target_path, target_title, target_summary, default_scope,
          default_mode, user_context, diff_target_kind, diff_base_revision, diff_head_revision, diff_content_digest, created_at, updated_at, target_path_unvalidated, rejected_checkout_roots_json)
        VALUES ($id, $thread, $target, $path, $title, $summary, $scope, $mode, $context, $kind, $base, $head, $digest, $now, $now, $unvalidated, $roots)
      `,
        )
        .run({
          ...values,
          thread,
          unvalidated: Number(!!path && !target),
          roots: path && !target ? rejectedCheckoutRoots(path) : null,
        });
    else {
      const saved = database
        .prepare(
          `
        UPDATE workspaces SET target_id=$target, target_path=$path, target_title=$title, target_summary=$summary,
          default_scope=$scope, default_mode=$mode, user_context=$context, diff_target_kind=$kind, diff_base_revision=$base,
          diff_head_revision=$head, diff_content_digest=$digest, deep_scan_config_json=$config, submitted=1, updated_at=$now, target_path_unvalidated=0,
          rejected_checkout_roots_json=COALESCE(rejected_checkout_roots_json,CASE WHEN target_path_unvalidated=1 AND target_id IS NULL THEN 'null' END)
        WHERE id=$id AND active_scan_id IS NULL
      `,
        )
        .run({ ...values, config });
      if (saved.changes !== 1) throw new Error(alreadyStarted);
    }
    return setupState(database, id, inspected, rejected, validationError);
  };
}

export async function workspaceCommand(
  path: string,
  command: WorkspaceCommand,
  args: WorkspaceSetup,
) {
  const database = await openWorkbenchDatabase(path, {
    deferred: true,
  });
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
      if (!files) throw new Error("Could not load the saved scan files.");
      const results = { ...prepared.saved.result, ...files };
      requireFiniteNumbers(results);
      return {
        ...prepared.workspace,
        results,
        userContext: results.userContext,
      };
    }
    return transaction(database, "BEGIN IMMEDIATE", () => {
      if (version() !== before)
        throw new Error(
          "Codex Security setup changed while it was being saved. Try again.",
        );
      return prepared();
    });
  } finally {
    database.close();
  }
}
