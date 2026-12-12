import { randomUUID } from "node:crypto";
import { lstatSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { normalizedScanRelativePath } from "../contract-values";
import { resolvedPathText } from "../helpers/helper-files";
import { ancestors } from "../helpers/inventory-paths";
import { parseJsonNumbers } from "../helpers/json";
import { canonicalJson, isRecord } from "../record";
import { scanParentProblem } from "../scan-read-root";
import { openWorkbenchDatabase } from "./database";
import { DeferredRepositoryRepair } from "./migrations";
import { registrationTarget } from "./registration-target";
import { scanContract } from "./scan-contract";
import { inspectTarget } from "./setup-inspection";
import { transaction } from "./transaction";
import { targetBinding } from "./workspace-setup";

export type Registration = {
  repository: string;
  scanDir: string;
  registration: string;
};
const defer = { requiresPython: true } as const;

function contains(parent: string, child: string) {
  const path = relative(parent, child);
  return path !== ".." && !path.startsWith("../");
}

function requireOutput(repository: string, dir: string) {
  const info = lstatSync(dir, { throwIfNoEntry: false });
  if (!info?.isDirectory() || resolvedPathText(dir) !== dir)
    throw new Error(
      "Scan directory must be an existing canonical non-symlink directory.",
    );
  const uid = process.geteuid!();
  if (info.uid !== uid)
    throw new Error("Scan directory must be owned by the current user.");
  for (const parent of ancestors(dirname(dir))) {
    const reason = scanParentProblem(lstatSync(parent), uid);
    if (reason) throw new Error(`Scan output parent ${reason}.`);
  }
  if (contains(repository, dir) || contains(dir, repository))
    throw new Error(
      "The scan artifact directory must be outside and not contain the selected target.",
    );
  if (readdirSync(dir).length)
    throw new Error(
      "The scan artifact directory must be empty before the scan starts.",
    );
}

function launchRecipe(args: Registration) {
  const repository = args.repository;
  let data: unknown;
  let unsupported = false;
  try {
    data = parseJsonNumbers(args.registration, (value) => {
      if (typeof value !== "number" || !Number.isFinite(value))
        unsupported = true;
      return value;
    });
  } catch {
    throw new Error("Scan launch recipe must be a valid JSON object.");
  }
  if (unsupported) return;
  if (!isRecord(data)) return;
  const registration = data;
  if (registration.workflowId != null) return;
  const recipe = registration.recipe;
  if (!isRecord(recipe))
    throw new Error("Scan launch recipe must be a JSON object.");
  if (typeof recipe.repository !== "string")
    throw new Error(
      "Scan launch recipe repository must match the scanned repository.",
    );
  if (recipe.repository.startsWith("~")) return;
  if (!isAbsolute(recipe.repository))
    throw new Error("Scan target must be an absolute local directory path.");
  const requested = resolvedPathText(recipe.repository, false);
  if (!statSync(requested, { throwIfNoEntry: false })?.isDirectory())
    throw new Error(
      `Scan target is not a readable local directory: ${requested}`,
    );
  if (requested !== repository)
    throw new Error(
      "Scan launch recipe repository must match the scanned repository.",
    );
  if (recipe.mode !== "standard" && recipe.mode !== "deep")
    throw new Error("Scan launch recipe mode must be standard or deep.");
  if (!isRecord(recipe.config))
    throw new Error("Scan launch recipe config must be a JSON object.");
  const target = recipe.target;
  if (
    !isRecord(target) ||
    !["repository", "paths", "refs", "working_tree"].includes(
      target.kind as string,
    )
  )
    throw new Error(
      "Scan launch recipe target must identify a supported scan target.",
    );
  const paths = target.paths;
  if (!Array.isArray(paths) || !paths.every((path) => typeof path === "string"))
    throw new Error(
      "Scan launch recipe target paths must be an array of strings.",
    );
  if (target.kind === "paths" && !paths.length)
    throw new Error(
      "A scoped scan launch recipe must include at least one target path.",
    );
  if (target.kind !== "paths" && paths.length)
    throw new Error(
      "Only scoped scan launch recipes can include target paths.",
    );
  const files: string[] = [];
  for (const path of paths) {
    const invalid =
      "Scan launch recipe target paths must exist inside the repository.";
    if (
      !path ||
      path.startsWith("/") ||
      path.split("/").includes("..") ||
      /[\\\0]/u.test(path)
    )
      throw new Error(invalid);
    if (!path.isWellFormed()) return;
    const selected = resolve(repository, path);
    const info = statSync(selected, { throwIfNoEntry: false });
    if (!info || !contains(repository, resolvedPathText(selected)))
      throw new Error(invalid);
    if (info.isFile()) files.push(path);
  }
  const exclusions = "excludePaths" in recipe ? recipe.excludePaths : [];
  if (
    !Array.isArray(exclusions) ||
    !exclusions.every(
      (path) =>
        typeof path === "string" &&
        normalizedScanRelativePath(path, true) === path,
    )
  )
    throw new Error(
      "Scan launch recipe exclusions must be literal repository-relative paths.",
    );
  if (
    (target.kind === "refs" || target.kind === "working_tree") &&
    (typeof target.base !== "string" || typeof target.head !== "string")
  )
    throw new Error(
      "Diff scan launch recipes require resolved base and head revisions.",
    );
  delete recipe._codexSecurityFileScopes;
  delete recipe._codexSecurityHostedScanId;
  delete recipe.scopeFilePaths;
  if (files.length) recipe.scopeFilePaths = files;
  return {
    registration,
    recipe,
    target,
    paths,
    config: recipe.config,
    mode: recipe.mode,
  };
}

function version(pluginRoot?: string) {
  const file = import.meta.url.startsWith("file:")
    ? fileURLToPath(import.meta.url)
    : import.meta.url;
  try {
    const { version } = JSON.parse(
      readFileSync(
        join(
          pluginRoot ?? dirname(dirname(file)),
          ".codex-plugin",
          "plugin.json",
        ),
        "utf8",
      ),
    );
    return typeof version === "string" && version ? version : null;
  } catch {
    return null;
  }
}

function text(value: unknown) {
  return typeof value === "string" ? value : null;
}

function saved(value: unknown) {
  return canonicalJson(value).replace(
    /[\u007f-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

function filesystemId(value: bigint) {
  const id = BigInt.asUintN(64, value);
  return id < 1n << 63n ? id : "stat:" + id.toString(16);
}

export async function registerCliScan(
  path: string,
  args: Registration,
  pluginRoot?: string,
) {
  if (
    process.platform !== "linux" ||
    resolve(args.scanDir) !== args.scanDir ||
    Object.keys(args).some(
      (k) => !["repository", "scanDir", "registration"].includes(k),
    ) ||
    typeof args.registration !== "string"
  )
    return defer;
  const db = await openWorkbenchDatabase(path, {
    deferred: true,
    requireRepository: true,
  }).catch((error: unknown) => {
    if (!(error instanceof DeferredRepositoryRepair)) throw error;
  });
  if (!db) return defer;
  try {
    return await register(db, args, pluginRoot);
  } finally {
    db.close();
  }
}

async function register(
  db: DatabaseSync,
  args: Registration,
  pluginRoot?: string,
) {
  const dataVersion = () =>
    db.prepare("PRAGMA data_version").get()!.data_version;
  const before = dataVersion();
  const { repository, scanDir } = args;
  const inspected = inspectTarget(repository, db);
  if (!inspected) return defer;
  const { target, tools } = inspected;
  if (target.targetMetadata.isGit && !target.targetMetadata.isWorktree)
    throw new Error(
      "Codex Security requires a checked-out worktree, not a bare Git repository.",
    );
  requireOutput(repository, scanDir);
  const launch = launchRecipe(args);
  if (!launch) return defer;
  const { registration, recipe, paths } = launch;
  const binding = targetBinding(db, target, tools);
  if (!binding) return defer;
  const identity = await registrationTarget(inspected, launch.target, paths);
  if (!identity) return defer;
  const { diff, snapshot, revision, scopes } = identity;
  const mode = diff ? "diff" : launch.mode;
  const kind = isRecord(recipe.import)
    ? "import"
    : recipe.mock === true
      ? "mock"
      : "scan";
  const config = kind === "scan" ? launch.config : {};
  const model = text(
    "model" in registration ? registration.model : config.model,
  );
  const effort = text(
    "reasoningEffort" in registration
      ? registration.reasoningEffort
      : config.model_reasoning_effort,
  );
  const surface =
    registration.surface === "cli" || registration.surface === "sdk"
      ? registration.surface
      : null;
  const scanId = text(registration.scanId)?.toLowerCase() ?? randomUUID();
  if (
    registration.scanId != null &&
    (typeof registration.scanId !== "string" ||
      !/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u.test(scanId))
  )
    return defer;
  if (
    registration.userContext != null &&
    typeof registration.userContext !== "string"
  )
    return defer;
  const packageVersion = text(registration.packageVersion) || null;
  const userContext = text(registration.userContext);
  if (
    [packageVersion, userContext, model, effort].some(
      (value) => value !== null && !value.isWellFormed(),
    )
  )
    return defer;
  const workspace = randomUUID();
  const now = new Date().toISOString();
  const scope = paths.length === 1 ? paths[0] : ".";
  const diffValues = [
    diff?.kind ?? null,
    diff?.base ?? null,
    diff?.head ?? null,
    diff?.digest ?? null,
  ];
  const standard = kind === "scan" && mode === "standard";
  const hosted = registration.hosted === true;
  const phase = standard && !hosted ? "threat_model" : "preflight";
  if (standard && hosted) recipe._codexSecurityHostedScanId = scanId;
  const pluginVersion = version(pluginRoot);
  return transaction(db, "BEGIN IMMEDIATE", () => {
    if (dataVersion() !== before) return defer;
    requireOutput(repository, scanDir);
    if (db.prepare("SELECT 1 FROM scans WHERE scan_dir=?").get(scanDir))
      throw new Error(
        "The scan artifact directory belongs to an existing scan. Use --archive-existing to preserve that scan and start a new one.",
      );
    binding.register(now);
    db.prepare(
      `
      INSERT INTO workspaces(id,target_id,target_path,target_title,default_scope,default_mode,
        diff_target_kind,diff_base_revision,diff_head_revision,diff_content_digest,submitted,created_at,updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,1,?,?)`,
    ).run(
      workspace,
      binding.id,
      repository,
      target.displayName,
      scope,
      mode,
      ...diffValues,
      now,
      now,
    );
    db.prepare(
      `
      INSERT INTO scans(id,workspace_id,target_id,repository_generation,target_path,target_revision,
        target_snapshot_digest,target_device,target_inode,source_scopes_json,scope,mode,
        diff_target_kind,diff_base_revision,diff_head_revision,diff_content_digest,scan_dir,model,reasoning_effort,
        status,phase,handoff_status,started_at,created_at,updated_at,
        launch_surface,launch_package_version,launch_plugin_version,launch_kind)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'running',?,'delivered',?,?,?,?,?,?,?)`,
    ).run(
      scanId,
      workspace,
      binding.id,
      binding.generation,
      repository,
      revision,
      snapshot,
      filesystemId(binding.original.dev),
      filesystemId(binding.original.ino),
      saved(scopes),
      scope,
      mode,
      ...diffValues,
      scanDir,
      model,
      effort,
      phase,
      now,
      now,
      now,
      surface,
      packageVersion,
      pluginVersion,
      kind,
    );
    db.prepare(
      "INSERT INTO scan_progress(scan_id,review_items_total,review_items_completed,reportable_findings_count,updated_at) VALUES (?,0,0,0,?)",
    ).run(scanId, now);
    db.prepare(
      "UPDATE workspaces SET active_scan_id=?, updated_at=? WHERE id=?",
    ).run(scanId, now, workspace);
    db.prepare("UPDATE scans SET recipe_json=?,user_context=? WHERE id=?").run(
      saved(recipe),
      userContext,
      scanId,
    );
    const query = db.prepare(
      "SELECT scans.*,snapshot AS lifecycle FROM scans JOIN scan_lifecycles ON scan_id=scans.id WHERE scans.id=?",
    );
    query.setReadBigInts(true);
    const scan = query.get(scanId)!;
    return {
      contract: scanContract(scan),
      lifecycle: JSON.parse(String(scan.lifecycle)),
      ...(mode === "standard" ? { phase: scan.phase } : {}),
      ...(mode !== "deep" && "maxTimeMinutes" in recipe
        ? { canSaveTimeBudgetStart: true }
        : {}),
      scanDir,
      scanId,
      scopeFileCount: null,
      targetId: binding.id,
      targetRevision: revision,
    };
  });
}
