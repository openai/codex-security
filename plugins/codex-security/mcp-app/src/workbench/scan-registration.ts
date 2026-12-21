import { instructionDigest } from "./instruction-digest";
import { matchesGeneration } from "./repository-scope";
import { randomUUID } from "node:crypto";
import { readdirSync, statSync } from "node:fs";
import { resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { transaction } from "./transaction";
import { isWithin } from "../trusted-executable";
import { insertRunningScan, insertWorkspace, saved } from "./running-scan";
import { normalizedScanRelativePath } from "../contract-values";
import { resolvedPathText } from "../helpers/helper-files";
import {
  requireScanDirectory,
  archiveTransaction,
  type ArchiveOptions,
} from "./scan-archive";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { isRecord } from "../record";
import { withWorkbenchDatabase } from "./database";
import { expandHome } from "../helpers/resolve-security-md";
import { registerWorkflowScan } from "./finding-workflow";
import { captureTarget, selectedDiff } from "./registration-target";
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
  if (isWithin(repository, dir) || isWithin(dir, repository))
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
    if (!info || !isWithin(repository, resolvedPathText(selected)))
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

export async function registerCliScan(path: string, args: Registration) {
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
  return withWorkbenchDatabase(path, { deferred: true }, async (db) => {
    const scanDir = expandHome(args.scanDir, process.env.HOME);
    const archivedScanDir =
      args.archivedScanDir === undefined
        ? undefined
        : expandHome(args.archivedScanDir, process.env.HOME);
    const options = { ...args, scanDir, archivedScanDir };
    const inspect = () => inspectRegistration(db, options);
    const selected = await inspect();
    const { registration, recipe } = selected.launch;
    const kind = isRecord(recipe.import)
      ? "import"
      : recipe.mock === true
        ? "mock"
        : "scan";
    const instructions =
      kind === "scan"
        ? instructionDigest(
            process.env._CODEX_SECURITY_INSTRUCTION_ROOT,
            undefined,
            registration.customValidationSources,
          )
        : null;
    return retryScanStart(db, async () => {
      const current = await recheckScanTarget(db, selected, inspect);
      return register(db, options, current, kind, instructions);
    });
  });
}

function prepareRegistration(db: DatabaseSync, args: Registration) {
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
  const binding = targetBinding(db, target, tools);
  return { inspected, launch, binding };
}

async function inspectRegistration(db: DatabaseSync, args: Registration) {
  const { inspected, launch, binding } = transaction(db, "BEGIN", () =>
    prepareRegistration(db, args),
  );
  const repository = inspected.target.targetPath;
  const { paths } = launch;
  const diff = selectedDiff(inspected, launch.target);
  const identity = await captureTarget(inspected, paths, diff);
  if (!identity)
    throw new Error("Could not snapshot the selected working-tree changes.");
  const scope = paths.length === 1 ? paths[0] : ".";
  return { repository, launch, binding, identity, scope };
}

function register(
  db: DatabaseSync,
  args: Registration,
  selected: Awaited<ReturnType<typeof inspectRegistration>>,
  kind: string,
  instructions: string | null,
) {
  const { scanDir } = args;
  const { repository, launch, binding, identity, scope } = selected;
  const { registration, recipe } = launch;
  const mode = identity.diff ? "diff" : launch.mode;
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
  const workspaceId = randomUUID();
  const now = new Date().toISOString();
  const standard = kind === "scan" && mode === "standard";
  const leadsOnly =
    Array.isArray(recipe.leadSources) &&
    recipe.leadSources.length > 0 &&
    !recipe.leadSources.includes("dependencies");
  const resume =
    process.platform === "win32" &&
    kind === "scan" &&
    (mode === "standard" || mode === "deep")
      ? { scanId, repository, original: binding.original }
      : undefined;
  const hosted = registration.hosted === true;
  // Older hosted and local refs scans have indistinguishable recipes.
  // Persist an explicit local origin for new refs scans only.
  if (kind === "scan" && (hosted || identity.diff?.kind === "range"))
    recipe._codexSecurityHostedScanId = hosted ? scanId : null;
  const parent =
    args.parentScanId === undefined
      ? null
      : requireUuid(args.parentScanId, "parent-scan-id");
  return archiveTransaction(
    db,
    args,
    now,
    (archive) => {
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
            : !matchesGeneration(binding, previous.repository_generation)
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
      const submission = {
        workspaceId,
        repository,
        mode,
        scope,
        binding,
        identity,
        timestamp: now,
      };
      insertWorkspace(db, submission);
      insertRunningScan(db, {
        instructions,
        ...submission,
        scanId,
        scanDir,
        handoffStatus: "delivered",
        model,
        reasoningEffort: effort,
        cli: {
          kind,
          surface,
          packageVersion,
          hosted,
          leadsOnly,
        },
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
