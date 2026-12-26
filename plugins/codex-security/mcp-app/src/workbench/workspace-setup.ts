import { isDeepStrictEqual } from "node:util";
import { optionalText } from "./scan-text";
import { realpathSync, statSync } from "node:fs";
import { expandHome } from "../helpers/resolve-security-md";
import { resolvedPathText } from "../helpers/helper-files";
import { isRecord } from "../record";
import { resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { ancestors } from "../helpers/inventory-paths";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { withWorkbenchDatabase } from "./database";
import {
  checkoutBoundaries,
  enclosingCheckouts,
  filesystemId,
} from "./git-generation";
import { stableTargetId } from "./repository-migrations";
import {
  liveGeneration,
  repositoryOwner,
  setupTools,
} from "./repository-scope";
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
  type Setup,
} from "./setup-inspection";
import { dataVersion, transaction } from "./transaction";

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
// writer lock. Recheck ownership if another connection committed meanwhile.
export function targetBinding(
  database: DatabaseSync,
  target: Inspected["setup"]["target"],
  inspected: Inspected["tools"],
) {
  const version = dataVersion(database);
  const { targetPath: path, targetMetadata } = target;
  const original = statSync(path, { bigint: true });
  const id = inspected.target?.id ?? stableTargetId(path);
  const root = [...enclosingCheckouts(path)].at(-1) ?? path;
  const live = targetMetadata.isGit
    ? liveGeneration(database, path, inspected)
    : undefined;
  if (targetMetadata.isGit && !live)
    throw new Error("Cannot establish the selected Git checkout identity.");
  function checkedOwner(tools: Inspected["tools"]) {
    const saved = tools.target;
    const alias = saved && saved.path !== path;
    const owner = repositoryOwner(
      database,
      id,
      path,
      saved?.identity ?? null,
      live,
      "register",
    );
    if (
      !owner ||
      (owner.historical && (!saved || alias)) ||
      // An unscanned Python draft can have a v2 fingerprint on macOS.
      // Require a match on the current devices, never a historical alias.
      (alias &&
        owner.generation !== saved.identity &&
        !live?.volumes?.prior().includes(saved.identity ?? ""))
    ) {
      throw new Error(
        "The repository checkout at " +
          path +
          " no longer matches its recorded security scan history; refusing to reuse its target.",
      );
    }
    return owner;
  }
  const prepared = checkedOwner(inspected);
  const { generation } = prepared;
  const changed =
    "The repository target changed while it was being registered.";
  function verify() {
    if (!current()) throw new Error(changed);
    // Recheck draft eligibility under the writer lock even for changes
    // made by this connection, which do not increment its data_version.
    if (
      dataVersion(database) === version &&
      (!inspected.target || inspected.target.path === path)
    )
      return { tools: inspected, owner: prepared };
    const tools = setupTools(path, database);
    if (
      tools.git !== inspected.git ||
      tools.stat !== inspected.stat ||
      (inspected.target
        ? !isDeepStrictEqual(inspected.target, tools.target)
        : tools.target &&
          (tools.target.id !== id || tools.target.identity !== generation))
    )
      throw new Error(changed);
    const owner = checkedOwner(tools);
    if (owner.generation !== generation) throw new Error(changed);
    return { tools, owner };
  }
  function current() {
    const stat = statSync(path, { bigint: true });
    return (
      (!live || live.current()) &&
      original.dev === stat.dev &&
      original.ino === stat.ino &&
      realpathSync
        .native(path, { encoding: "buffer" })
        .equals(Buffer.from(path))
    );
  }
  return {
    id,
    generation,
    original,
    aliases: "aliases" in prepared ? prepared.aliases : undefined,
    volume: live?.volumes?.target.uuid ?? null,
    device: filesystemId(original.dev),
    inode: filesystemId(original.ino),
    current,
    verify,
    register(timestamp: string) {
      const {
        tools: { target: saved },
        owner,
      } = verify();
      if (!saved) {
        const inserted = database
          .prepare(
            `INSERT INTO security_targets(id,current_path,display_name,repository_identity,git_checkout_root,created_at,updated_at)
           VALUES ($id,$path,$name,$generation,$root,$timestamp,$timestamp) ON CONFLICT(id) DO NOTHING`,
          )
          .run({
            id,
            path,
            name: target.displayName,
            generation,
            root,
            timestamp,
          });
        if (!inserted.changes)
          throw new Error(
            "A saved checkout already owns this target. Verify the selected repository path.",
          );
        return;
      }
      // Do not infer a missing historical boundary from today's checkout.
      const wider =
        saved.root && [...ancestors(saved.root)].includes(root)
          ? root
          : saved.root;
      // Only targets without history may be rebound to a generation.
      const { path: stored, identity: previous } = saved;
      const identity = owner.historical ? previous : generation;
      if (stored !== path || wider !== saved.root || identity !== previous) {
        const result = database
          .prepare(
            `UPDATE security_targets SET current_path=$path,git_checkout_root=$wider,repository_identity=$identity,updated_at=$timestamp
           WHERE id=$id AND current_path=$stored AND repository_identity IS $previous
             AND (repository_identity IS $identity OR NOT EXISTS (
               SELECT 1 FROM scans WHERE target_id=$id OR target_path=$path))`,
          )
          .run({ id, path, stored, wider, previous, identity, timestamp });
        if (!result.changes) throw new Error(changed);
        if (stored !== path)
          database
            .prepare(
              "UPDATE workspaces SET target_path=? WHERE target_id=? AND target_path=?",
            )
            .run(path, id, stored);
      }
      if ("upgrade" in owner) owner.upgrade?.();
    },
  };
}

const alreadyStarted =
  "This workspace already has a scan. Open a new workspace to change setup.";

function rejectedCheckoutRoots(value: string) {
  try {
    const lexical = resolve(expandHome(value, process.env.HOME));
    const canonical = resolvedPathText(lexical, false);
    const roots = new Set<string>();
    for (const path of new Set([lexical, canonical]))
      for (const root of checkoutBoundaries(path, false)) roots.add(root);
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

export function savedSetup(db: DatabaseSync, id: string) {
  // JSON avoids truncating context or title strings at an embedded NUL.
  const row = db
    .prepare(
      `SELECT json_object(
      'submitted',submitted,'threadId',thread_id,'targetPath',target_path,
      'targetId',target_id,'updatedAt',updated_at,'mode',default_mode,'scope',default_scope,
      'diffTargetKind',diff_target_kind,'diffBaseRevision',diff_base_revision,
      'diffHeadRevision',diff_head_revision,'diffContentDigest',diff_content_digest,
      'targetSummary',target_summary,'userContext',user_context,'targetTitle',target_title,
      'activeScanId',active_scan_id,'config',deep_scan_config_json,
      'unvalidated',target_path_unvalidated,'rejectedRoots',rejected_checkout_roots_json
    ) AS data FROM workspaces WHERE id=?`,
    )
    .get(id);
  if (!row)
    throw new Error(
      "Codex Security workspace not found. Reopen it to continue.",
    );
  return JSON.parse(String(row.data), (_, v: unknown) =>
    v === null ? undefined : v,
  ) as Omit<WorkspaceSetup, "workspaceId"> & {
    config?: string;
    activeScanId?: string;
    submitted: number;
    targetId?: string;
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
  const previous = create ? undefined : savedSetup(database, id);
  if (previous) {
    if (
      read &&
      args.threadId !== undefined &&
      previous.threadId !== (thread ?? undefined)
    )
      throw new Error("Codex Security workspace not found in this thread.");
    if (previous.activeScanId !== undefined) {
      if (!read) throw new Error(alreadyStarted);
      const saved = scanResult(database, previous.activeScanId);
      if (!saved || saved.scan.workspace_id !== id)
        throw new Error("Codex Security scan not found.");
      return { saved, workspace: workspaceState(database, id) };
    }
  }
  const selected = read ? previous! : args;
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
      : (previous?.targetTitle ?? null);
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
    if (previous && !isDeepStrictEqual(previous, savedSetup(database, id)))
      throw new Error(
        "Codex Security setup changed while it was being saved. Try again.",
      );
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
  return withWorkbenchDatabase(path, { deferred: true }, async (database) => {
    // Run Git probes in a read snapshot, without blocking progress writers.
    database.exec("BEGIN");
    let prepared;
    try {
      prepared = await prepare(database, command, args);
    } finally {
      database.exec("ROLLBACK");
    }
    if (typeof prepared !== "function") {
      if (!("saved" in prepared)) return prepared;
      const { results } = await prepared.saved.load();
      requireFiniteNumbers(results);
      return {
        ...prepared.workspace,
        results,
        userContext: results.userContext,
      };
    }
    return transaction(database, "BEGIN IMMEDIATE", prepared);
  });
}
