import { randomUUID } from "node:crypto";
import { readdirSync, statSync } from "node:fs";
import { resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { diffValues, insertRunningScan, saved } from "./running-scan";
import { normalizedScanRelativePath } from "../contract-values";
import { resolvedPathText } from "../helpers/helper-files";
import {
  contains,
  requireScanDirectory,
  archiveTransaction,
  type ArchiveOptions,
} from "./scan-archive";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { isRecord } from "../record";
import { openWorkbenchDatabase } from "./database";
import { expandHome } from "../helpers/resolve-security-md";
import { registerWorkflowScan } from "./finding-workflow";
import { registrationTarget } from "./registration-target";
import { scanContract } from "./scan-contract";
import { recheckScanTarget, retryScanStart } from "./scan-start";
import { inspectTarget, resolveScanTarget } from "./setup-inspection";
import { requireUuid } from "./scan-owner";
import { targetBinding } from "./workspace-setup";

export type Registration = ArchiveOptions & {
  parentScanId?: string;
  repository: string;
  scanDir: string;
  registration: string;
};

function requireOutput(repository: string, dir: string, overwrite = false) {
  requireScanDirectory(dir);
  if (contains(repository, dir) || contains(dir, repository))
    throw new Error(
      "The scan artifact directory must be outside and not contain the selected target.",
    );
  if (!overwrite && readdirSync(dir).length)
    throw new Error(
      "The scan artifact directory must be empty before the scan starts.",
    );
}

function launchRecipe(args: Registration) {
  const repository = args.repository;
  let data: unknown;
  try {
    data = parseJson(args.registration);
    requireFiniteNumbers(data);
  } catch {
    throw new Error("Scan launch recipe must be a valid JSON object.");
  }
  if (!isRecord(data))
    throw new Error("Scan registration must be a JSON object.");
  const registration = data;
  if (
    registration.workflowId != null &&
    typeof registration.workflowId !== "string"
  )
    throw new Error("Scan registration workflowId must be a string.");
  const recipe = registration.recipe;
  const checked = validateRecipe(repository, recipe);
  delete checked.recipe._codexSecurityFileScopes;
  delete checked.recipe._codexSecurityHostedScanId;
  delete checked.recipe.scopeFilePaths;
  if (checked.files.length) checked.recipe.scopeFilePaths = checked.files;
  return { ...checked, registration };
}

export function validateRecipe(repository: string, recipe: unknown) {
  if (!isRecord(recipe))
    throw new Error("Scan launch recipe must be a JSON object.");
  if (
    typeof recipe.repository !== "string" ||
    resolveScanTarget(recipe.repository) !== repository
  )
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
    if (!path.isWellFormed()) throw new Error(invalid);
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
  return {
    files,
    recipe,
    target,
    paths,
    config: recipe.config,
    mode: recipe.mode,
  };
}

function text(value: unknown) {
  return typeof value === "string" ? value : null;
}

export async function registerCliScan(
  path: string,
  args: Registration,
  pluginRoot?: string,
) {
  if (
    Object.keys(args).some(
      (k) =>
        ![
          "repository",
          "scanDir",
          "registration",
          "archiveExisting",
          "archivedScanDir",
          "configuredState",
          "confirmOutput",
          "parentScanId",
        ].includes(k),
    ) ||
    typeof args.registration !== "string"
  )
    throw new Error("Invalid CLI scan registration arguments.");
  const db = await openWorkbenchDatabase(path, {
    deferred: true,
  });
  try {
    const scanDir = expandHome(args.scanDir, process.env.HOME);
    const archivedScanDir =
      args.archivedScanDir === undefined
        ? undefined
        : expandHome(args.archivedScanDir, process.env.HOME);
    const options = { ...args, scanDir, archivedScanDir };
    const inspect = () => inspectRegistration(db, options);
    const selected = await inspect();
    return await retryScanStart(db, async () => {
      const current = await recheckScanTarget(db, selected, inspect);
      return register(db, options, current, pluginRoot);
    });
  } finally {
    db.close();
  }
}

function dataVersion(db: DatabaseSync) {
  return db.prepare("PRAGMA data_version").get()!.data_version;
}

async function inspectRegistration(db: DatabaseSync, args: Registration) {
  const before = dataVersion(db);
  const { scanDir } = args;
  const inspected = inspectTarget(args.repository, db);
  const repository = inspected.target.targetPath;
  const { target, tools } = inspected;
  if (target.targetMetadata.isGit && !target.targetMetadata.isWorktree)
    throw new Error(
      "Codex Security requires a checked-out worktree, not a bare Git repository.",
    );
  if (!args.archiveExisting || args.archivedScanDir)
    requireOutput(repository, scanDir);
  const launch = launchRecipe({ ...args, repository });
  const { paths } = launch;
  const binding = targetBinding(db, target, tools);
  const identity = await registrationTarget(inspected, launch.target, paths);
  if (!identity)
    throw new Error("Could not snapshot the selected working-tree changes.");
  const scope = paths.length === 1 ? paths[0] : ".";
  return { repository, target, launch, binding, identity, scope, before };
}

function register(
  db: DatabaseSync,
  args: Registration,
  selected: Awaited<ReturnType<typeof inspectRegistration>>,
  pluginRoot?: string,
) {
  const { scanDir } = args;
  const { repository, target, launch, binding, identity, scope, before } =
    selected;
  const { registration, recipe } = launch;
  const mode = identity.diff ? "diff" : launch.mode;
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
  if (registration.scanId != null && typeof registration.scanId !== "string")
    throw new Error("scan-id must be a UUID.");
  const scanId =
    registration.scanId == null
      ? randomUUID()
      : requireUuid(registration.scanId, "scan-id");
  if (
    registration.userContext != null &&
    typeof registration.userContext !== "string"
  )
    throw new Error("Scan registration userContext must be a string.");
  const packageVersion = text(registration.packageVersion) || null;
  const userContext = text(registration.userContext);
  if (
    [packageVersion, userContext, model, effort].some(
      (value) => value !== null && !value.isWellFormed(),
    )
  )
    throw new Error("Scan registration requires well-formed Unicode text.");
  const workspace = randomUUID();
  const now = new Date().toISOString();
  const standard = kind === "scan" && mode === "standard";
  const resume =
    process.platform === "win32" &&
    kind === "scan" &&
    (mode === "standard" || mode === "deep")
      ? { scanId, repository, original: binding.original }
      : undefined;
  const hosted = registration.hosted === true;
  if (standard && hosted) recipe._codexSecurityHostedScanId = scanId;
  const parent =
    args.parentScanId === undefined
      ? null
      : requireUuid(args.parentScanId, "parent-scan-id");
  return archiveTransaction(
    db,
    args,
    now,
    (archive) => {
      if (dataVersion(db) !== before)
        throw new Error(
          "The selected scan target changed while the scan was starting. Try again.",
        );
      if (parent) {
        const previous = db
          .prepare(
            "SELECT target_id,repository_generation FROM scans WHERE id=?",
          )
          .get(parent);
        if (!previous) throw new Error("Codex Security scan not found.");
        if (
          previous.repository_generation === null
            ? previous.target_id !== binding.id
            : previous.repository_generation !== binding.generation
        )
          throw new Error(
            "A rerun must belong to the same repository as its parent scan.",
          );
      }
      requireOutput(
        repository,
        scanDir,
        !!args.archiveExisting && !args.archivedScanDir,
      );
      const archivedScanDir = archive();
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
        ...diffValues(identity),
        now,
        now,
      );
      insertRunningScan(db, {
        scanId,
        workspaceId: workspace,
        repository,
        mode,
        scope,
        binding,
        identity,
        scanDir,
        timestamp: now,
        handoffStatus: "delivered",
        model,
        reasoningEffort: effort,
        pluginRoot,
        cli: { kind, surface, packageVersion, hosted },
      });
      db.prepare(
        "UPDATE scans SET recipe_json=?,user_context=?,parent_scan_id=? WHERE id=?",
      ).run(saved(recipe), userContext, parent, scanId);
      if (typeof registration.workflowId === "string")
        registerWorkflowScan(db, registration.workflowId, scanId, scanDir, now);
      const query = db.prepare(
        "SELECT scans.*,snapshot AS lifecycle FROM scans JOIN scan_lifecycles ON scan_id=scans.id WHERE scans.id=?",
      );
      query.setReadBigInts(true);
      const scan = query.get(scanId)!;
      return {
        ...(archivedScanDir ? { archivedScanDir } : {}),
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
        targetRevision: identity.revision,
      };
    },
    resume,
  );
}
