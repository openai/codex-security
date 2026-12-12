import { executableSourceRoots, scanConfigSourcePaths } from "./deep-config.js";
import { isRecord } from "./record.js";
import type { JsonObject, JsonValue } from "./config.js";
import { environmentEntry } from "./auth.js";
import { inspectTrustedExecutable } from "./trusted-executable.js";
import { access } from "node:fs/promises";
import { isAbsolute, join, relative, resolve } from "node:path";
import {
  gitHistoryIdentity,
  gitMarkerRoot,
  gitProtectionRoots,
} from "./targets.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import type { SavedScanDependencies } from "./saved-scan.js";
import {
  canonicalConfigPath,
  codexSecurityStateDirectory,
  resolvePluginPython,
  runWorkbench,
  sameFile,
  workbenchEnvironment,
  type PluginPythonOptions,
  type ProcessEnvironment,
  sqliteDatabaseOpener,
  type RuntimeDatabase,
  type WorkbenchCommandOptions,
} from "./runtime.js";

type TargetRelation = "same-target" | "clone" | "shared-ancestor" | "unrelated";

interface ScanTarget {
  id: string;
  target_path: string;
  executableSourcePaths?: string[];
  sourceRoots?: string[];
  pythonDiscoveryRoots?: string[];
  excludeCheckoutPython?: PluginPythonOptions["excludeCheckoutPython"];
  repository_generation?: string | null;
  /** Only caller-relative latest lookups classify targets. */
  relation?: TargetRelation;
}

interface SavedCheckout {
  target_path: string;
  checkout_root: string | null;
}

interface SavedBoundaries {
  byTarget: Map<string, string | null>;
  roots: string[];
  pythonDiscoveryRoots: string[];
  complete: boolean;
  excludeCheckoutPython: PluginPythonOptions["excludeCheckoutPython"];
}

export interface SavedToolDiscovery {
  protectedRoots: readonly string[];
  allowPathLookup: boolean;
}

/** Read saved checkout boundaries before starting tools. The workbench validates the scan. */
export async function savedScanWorkbench(
  requestedId: string | { workflowId: string },
  options: {
    environment: ProcessEnvironment;
    pluginRoot: string;
    configuredPython?: string;
    executableSourcePaths?: readonly string[];
    currentDirectory: string;
    signal?: AbortSignal;
  },
): Promise<
  SavedScanDependencies["runWorkbench"] & {
    environment: ProcessEnvironment;
    readonly protectedRoots: readonly string[];
    readonly nodeDiscovery: SavedToolDiscovery;
  }
> {
  options.signal?.throwIfAborted();
  const environment: ProcessEnvironment = workbenchEnvironment(
    options.environment,
  );
  const { targets, checkouts } = await readTargets(
    requestedId,
    environment,
    options.currentDirectory,
    options.signal,
  );
  const latest = requestedId === "latest" || typeof requestedId !== "string";
  if (targets.length === 0)
    throw new CodexSecurityError(
      typeof requestedId !== "string"
        ? `Workflow ${requestedId.workflowId} has no saved scan. Start it with scan --workflow-id ${requestedId.workflowId}.`
        : latest
          ? "No completed saved scan was found for this repository."
          : "Codex Security scan not found.",
    );
  if (
    targets.some(
      (target) =>
        typeof target.target_path !== "string" ||
        !isAbsolute(target.target_path),
    )
  )
    throw new CodexSecurityError(
      "Saved scan history has no absolute repository target.",
    );

  const callerRoots = await gitProtectionRoots(
    options.currentDirectory,
    options.signal,
  );
  const livePaths = targets.flatMap((row) =>
    row.relation === "unrelated" ? [] : [row.target_path],
  );
  const inputRoots = await savedInputRoots(
    targets,
    options.executableSourcePaths ?? [],
    options.signal,
  );
  const protectedRoots = [
    ...inputRoots,
    ...callerRoots,
    ...new Set(livePaths.flatMap((path) => checkouts.byTarget.get(path) || [])),
    ...(await savedDiscoveryRoots(undefined, livePaths, options.signal)),
  ];
  const discoveryProtectedRoots = await savedDiscoveryRoots(
    checkouts,
    [
      options.currentDirectory,
      ...inputRoots,
      ...targets.map((row) => row.target_path),
    ],
    options.signal,
  );
  let python: string | undefined;
  const workbench: SavedScanDependencies["runWorkbench"] = async (
    args,
    input,
    signal = options.signal,
  ) => {
    signal?.throwIfAborted();
    const selectingLatest =
      requestedId === "latest" && args[0] === "list-scans";
    const target =
      args[0] === "get-scan"
        ? latest
          ? targets.find((row) => row.id === args[2])
          : targets[0]
        : undefined;
    if (args[0] === "get-scan" && !target)
      throw new CodexSecurityError(
        "Saved scan history changed during lookup. Retry the command.",
      );
    // Pin one interpreter; ambient discovery also excludes historical candidate paths.
    python ??= await resolvePluginPython({
      configuredPath: options.configuredPython,
      environment,
      protectedRoot: protectedRoots,
      discoveryProtectedRoots,
      allowPathLookup: checkouts.complete,
      excludeCheckoutPython: checkouts.excludeCheckoutPython,
      currentDirectory: options.currentDirectory,
      signal,
    });
    environment["PYTHON"] = python;
    const execute = (command: readonly string[]) =>
      runWorkbench(
        {
          environment,
          pluginRoot: options.pluginRoot,
          python,
          signal,
          protectedRoot: protectedRoots,
          currentDirectory: options.currentDirectory,
          failureMessage: "Could not read Codex Security scan history",
        },
        command,
        input,
      );
    if (selectingLatest) {
      // Let the workbench enforce the caller's persisted generation and component scope,
      // including history whose original linked worktree has since been removed.
      const scoped = new Map<string, JsonValue[]>();
      const scansAt = async (repository: string): Promise<JsonValue[]> => {
        let scans = scoped.get(repository);
        if (scans === undefined) {
          const result = await execute([
            "list-scans",
            "--repository",
            repository,
            "--status",
            "complete",
          ]);
          scans = Array.isArray(result["scans"]) ? result["scans"] : [];
          scoped.set(repository, scans);
        }
        return scans;
      };
      const callerScans = await scansAt(options.currentDirectory);
      for (const candidate of targets) {
        let selected = callerScans.find(
          (scan) => isRecord(scan) && scan["scanId"] === candidate.id,
        );
        // Dedupe also accepts the same component of an independent same-origin clone.
        // Validate that clone's current ownership before using its saved history.
        if (selected === undefined && candidate.relation === "clone") {
          selected = (await scansAt(candidate.target_path)).find(
            (scan) => isRecord(scan) && scan["scanId"] === candidate.id,
          );
        }
        if (selected !== undefined) return { scans: [selected] };
      }
      if (environment["CODEX_SECURITY_GIT"] === "") {
        throw new CodexSecurityError(
          "Could not verify the saved checkout automatically without a trusted Git executable. Use an explicit saved scan ID: codex-security dedupe --scan SCAN_ID",
        );
      }
      return { scans: [] };
    }
    const result = await execute(
      target ? ["get-scan", "--scan-id", target.id] : args,
    );
    if (typeof requestedId !== "string" && args[0] === "finding-workflow") {
      const workflow = result["workflow"];
      if (!isRecord(workflow) || workflow["scanId"] !== targets[0]!.id)
        throw new CodexSecurityError(
          "Saved workflow changed during lookup. Retry the command.",
        );
    }
    if (target) {
      const scan = result["scan"];
      if (
        !isRecord(scan) ||
        scan["scanId"] !== target.id ||
        typeof scan["targetPath"] !== "string" ||
        resolve(scan["targetPath"]) !== resolve(target.target_path)
      )
        throw new CodexSecurityError(
          "Saved scan history changed during lookup. Retry the command.",
        );
    }
    return result;
  };
  return Object.assign(workbench, {
    environment,
    protectedRoots: [options.currentDirectory, ...protectedRoots],
    nodeDiscovery: {
      protectedRoots: discoveryProtectedRoots,
      allowPathLookup: checkouts.complete,
    },
  });
}

async function readTargets(
  requestedId: string | { workflowId: string },
  environment: ProcessEnvironment,
  currentDirectory: string,
  signal?: AbortSignal,
): Promise<{ targets: ScanTarget[]; checkouts: SavedBoundaries }> {
  try {
    const latest = requestedId === "latest";
    const snapshot = readSnapshot(
      workbenchDatabasePath(environment),
      (database) => {
        const targets = latest
          ? completedScans(database)
          : exactTargets(database, requestedId);
        const checkouts = savedCheckouts(
          database,
          targets.length === 1 ? targets : [],
          environment,
        );
        return { targets, checkouts };
      },
    );
    if (latest)
      snapshot.targets = await latestTargets(
        snapshot.targets,
        currentDirectory,
        environment,
        snapshot.checkouts,
        signal,
      );
    return snapshot;
  } catch (error) {
    signal?.throwIfAborted();
    if (error instanceof CodexSecurityError) throw error;
    throw new CodexSecurityError(
      `Could not read saved scan targets before Python discovery: ${errorMessage(error)}`,
      { cause: error },
    );
  }
}

function loadRecipeSources(
  database: RuntimeDatabase,
  target: ScanTarget,
  environment: ProcessEnvironment,
): void {
  const columns = tableColumns(database, "scans");
  if (!columns.has("recipe_json")) return;
  const scanDir = columns.has("scan_dir") ? "scan_dir" : "NULL AS scan_dir";
  const [row] = readRows<{
    recipe_json: string | null;
    scan_dir: string | null;
  }>(
    database,
    `SELECT recipe_json, ${scanDir} FROM scans WHERE id = ?`,
    target.id,
  );
  if (!row?.recipe_json) return;
  const recipe: unknown = JSON.parse(row.recipe_json);
  const invalidPaths = "Invalid executable source paths in saved scan history.";
  if (!isRecord(recipe)) throw new CodexSecurityError(invalidPaths);
  const paths = (key: string): string[] => {
    const value = recipe[key];
    if (value === undefined) return [];
    if (
      Array.isArray(value) &&
      value.every(
        (path): path is string => typeof path === "string" && isAbsolute(path),
      )
    )
      return value;
    throw new CodexSecurityError(invalidPaths);
  };
  target.executableSourcePaths = paths("executableSourcePaths");
  target.sourceRoots = paths("executableSourceRoots");
  const recorded = target.sourceRoots.length > 0;
  const knowledge = paths("knowledgeBasePaths");
  const knowledgeRoots = paths("knowledgeBaseProtectedRoots");
  // Older Deep Scan recipes kept document contents without their source paths.
  // Skip PATH even if the original checkout no longer has a Git marker.
  if (recipe["mode"] === "deep" && recipe["pythonDiscoveryRoots"] === undefined)
    target.excludeCheckoutPython = "discovery";
  // Older recipes recorded some file inputs only in the selected configuration.
  let missingProfile = false;
  const config = recipe["config"];
  if (isRecord(config)) {
    const configPaths = scanConfigSourcePaths(
      config as JsonObject,
      row.scan_dir ?? undefined,
      environment,
    );
    target.executableSourcePaths.push(...configPaths.model);
    target.sourceRoots.push(...configPaths.nested);
    const profile = config["profile"];
    const profiles = config["profiles"];
    missingProfile =
      recipe["executableSourceRoots"] === undefined &&
      typeof profile === "string" &&
      !(isRecord(profiles) && isRecord(profiles[profile]));
  }
  // File paths cannot recover a checkout whose Git marker has disappeared.
  // A native profile could also have inherited sources absent from the receipt.
  const missingRoots =
    !recorded &&
    (target.executableSourcePaths.length > 0 ||
      target.sourceRoots.length > 0 ||
      (knowledge.length > 0 && !knowledgeRoots.length));
  if (recipe["mode"] === "deep" && (missingProfile || missingRoots))
    target.excludeCheckoutPython = true;
  target.sourceRoots.push(...knowledge, ...knowledgeRoots);
  target.pythonDiscoveryRoots = paths("pythonDiscoveryRoots");
}

async function savedInputRoots(
  targets: ScanTarget[],
  additionalPaths: readonly string[],
  signal?: AbortSignal,
): Promise<string[]> {
  const configPaths = new Set([
    ...additionalPaths,
    ...targets.flatMap((target) => target.executableSourcePaths ?? []),
  ]);
  const configRoots = await Promise.all(
    Array.from(configPaths, (path) => executableSourceRoots(path, signal)),
  );
  return [
    ...configRoots.flat(),
    ...targets.flatMap((target) => target.sourceRoots ?? []),
  ];
}

function workbenchDatabasePath(environment: ProcessEnvironment): string {
  return join(codexSecurityStateDirectory(environment), "workbench.sqlite3");
}

/** @internal Read executable exclusions before launching an ordinary history command. */
export async function savedCheckoutBoundaries(
  environment: ProcessEnvironment,
  scan?: string | { scanDir: string },
  signal?: AbortSignal,
): Promise<(SavedBoundaries & { inputRoots: string[] }) | undefined> {
  const path = workbenchDatabasePath(environment);
  try {
    await access(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  const selected =
    typeof scan === "object"
      ? { scanDir: await canonicalConfigPath(scan.scanDir) }
      : scan;
  const { checkouts, targets } = readSnapshot(path, (database) => {
    const targets =
      selected !== undefined &&
      tableColumns(database, "scans").has("recipe_json")
        ? exactTargets(database, selected)
        : [];
    return {
      checkouts: savedCheckouts(database, targets, environment),
      targets,
    };
  });
  return {
    ...checkouts,
    inputRoots: await savedInputRoots(targets, [], signal),
  };
}

/** @internal Exclude both recorded checkout roots and the currently visible checkouts. */
export async function savedDiscoveryRoots(
  checkouts: SavedBoundaries | undefined,
  paths: readonly string[],
  signal?: AbortSignal,
): Promise<string[]> {
  const targets = [
    ...new Set([
      ...paths,
      ...(checkouts?.roots ?? []),
      ...(checkouts?.pythonDiscoveryRoots ?? []),
    ]),
  ];
  const currentRoots = await Promise.all(
    targets.map((path) => gitProtectionRoots(path, signal)),
  );
  return [...new Set([...targets, ...currentRoots.flat()])];
}

export type RegisteredScan = { id: string; options: WorkbenchCommandOptions };

// Registration can commit before its reply reaches the SDK. The output path
// may already belong to another scan, so only recover the UUID we submitted.
export function recoverScanRegistration(
  options: WorkbenchCommandOptions,
  id: string,
): RegisteredScan | undefined {
  try {
    const lifecycle = readSavedScanLifecycle(options.environment, id);
    if (isRecord(lifecycle) && lifecycle["status"] === "running")
      return { id, options };
  } catch {
    // Keep the registration error if the transaction cannot be confirmed.
  }
}

export function readSavedScanLifecycle(
  environment: ProcessEnvironment,
  scanId: string,
): unknown {
  return readSnapshot(
    workbenchDatabasePath(environment),
    (database) => {
      const [row] = readRows<{ snapshot: string }>(
        database,
        "SELECT snapshot FROM scan_lifecycles WHERE scan_id = ?",
        scanId,
      );
      return row && JSON.parse(row.snapshot);
    },
    0,
  );
}

function readSnapshot<T>(
  path: string,
  select: (database: RuntimeDatabase) => T,
  timeout: 0 | 5000 = 5000,
): T {
  const database = sqliteDatabaseOpener("read-existing")(path);
  try {
    database.exec(`PRAGMA busy_timeout = ${timeout}`);
    database.exec("PRAGMA query_only = ON");
    // Select scans and their saved boundaries from the same snapshot.
    database.exec("BEGIN");
    return select(database);
  } finally {
    database.close();
  }
}

function exactTargets(
  database: RuntimeDatabase,
  requestedId: string | { workflowId: string } | { scanDir: string },
): ScanTarget[] {
  if (typeof requestedId !== "string") {
    if ("scanDir" in requestedId) {
      // Bulk recovery selects the scan registered at this exact output directory.
      if (!tableColumns(database, "scans").has("scan_dir")) return [];
      const targets = readRows<ScanTarget>(
        database,
        "SELECT id, target_path FROM scans WHERE scan_dir = ?",
        requestedId.scanDir,
      );
      if (targets.length || process.platform !== "win32") return targets;
      // Match the workbench's Windows path key even when Bun's path.relative
      // only folds ASCII case. A receipt can predate a case-only rename.
      const scanDir = requestedId.scanDir.toLowerCase();
      return readRows<ScanTarget & { scan_dir: string }>(
        database,
        "SELECT id, target_path, scan_dir FROM scans",
      ).filter((row) => relative(row.scan_dir.toLowerCase(), scanDir) === "");
    }
    const scanId = tableColumns(database, "finding_workflows").has("scan_id")
      ? "workflow.scan_id"
      : "json_extract(workflow.state_json, '$.scanId')";
    return readRows<ScanTarget>(
      database,
      `SELECT scans.id, scans.target_path FROM scans
        JOIN finding_workflows AS workflow ON scans.id = ${scanId} WHERE workflow.id = ?`,
      requestedId.workflowId,
    );
  }
  // Match uuid.UUID's accepted full-ID spellings before considering a prefix.
  const compact = trimBoundary(
    requestedId.replaceAll("urn:", "").replaceAll("uuid:", ""),
    "{",
    "}",
  ).replaceAll("-", "");
  if (/^[0-9a-f]{32}$/i.test(compact)) {
    const id = compact
      .toLowerCase()
      .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
    return readRows<ScanTarget>(
      database,
      "SELECT id, target_path FROM scans WHERE id = ?",
      id,
    );
  }
  if (requestedId.length < 8)
    throw new CodexSecurityError(
      "Scan ID prefixes must be at least eight characters.",
    );
  const matches = readRows<ScanTarget>(
    database,
    "SELECT id, target_path FROM scans WHERE substr(id, 1, ?) = ? LIMIT 2",
    requestedId.length,
    requestedId.toLowerCase(),
  );
  if (matches.length > 1)
    throw new CodexSecurityError(
      `Scan ID prefix "${requestedId}" matches multiple scans; use a longer prefix.`,
    );
  return matches;
}

function tableColumns(database: RuntimeDatabase, table: string): Set<string> {
  return new Set(
    readRows<{ name: string }>(database, `PRAGMA table_info(${table})`).map(
      (row) => row.name,
    ),
  );
}

/** Read registered boundaries without assuming an unversioned scan was outside Git. */
function savedCheckouts(
  database: RuntimeDatabase,
  targets: ScanTarget[],
  environment: ProcessEnvironment,
): SavedBoundaries {
  for (const target of targets)
    loadRecipeSources(database, target, environment);
  const scan = tableColumns(database, "scans");
  const registry = tableColumns(database, "security_targets");
  const workspace = tableColumns(database, "workspaces");
  const sources = [];
  if (scan.has("target_path"))
    sources.push("SELECT target_path, NULL AS checkout_root FROM scans");
  if (workspace.has("target_path")) {
    const validated = workspace.has("target_path_unvalidated")
      ? " AND (target_path_unvalidated = 0 OR target_id IS NOT NULL)"
      : "";
    sources.push(`SELECT target_path, NULL AS checkout_root FROM workspaces
      WHERE target_path IS NOT NULL${validated}`);
  }
  if (registry.has("current_path")) {
    sources.push(`SELECT current_path AS target_path,
      ${registry.has("git_checkout_root") ? "git_checkout_root" : "NULL"} AS checkout_root
      FROM security_targets`);
  }
  const rows =
    sources.length === 0
      ? []
      : readRows<SavedCheckout>(
          database,
          `SELECT target_path, MAX(checkout_root) AS checkout_root
     FROM (${sources.join(" UNION ALL ")}) GROUP BY target_path`,
        );
  const saved = workspace.has("rejected_checkout_roots_json")
    ? "rejected_checkout_roots_json"
    : "NULL";
  const rejected = workspace.has("target_path_unvalidated")
    ? readRows<{ root: string | null }>(
        database,
        `SELECT DISTINCT value AS root FROM workspaces LEFT JOIN json_each(${saved})
         WHERE ${saved} IS NOT NULL OR
             (target_path IS NOT NULL AND target_path_unvalidated = 1 AND target_id IS NULL)`,
      ).map((row) => row.root)
    : [];
  const roots = [...rows.map((row) => row.checkout_root), ...rejected];
  const exclusions = targets.map((target) => target.excludeCheckoutPython);
  return {
    byTarget: new Map(rows.map((row) => [row.target_path, row.checkout_root])),
    roots: roots.filter((root): root is string => root !== null),
    pythonDiscoveryRoots: targets.flatMap(
      (target) => target.pythonDiscoveryRoots ?? [],
    ),
    complete: !roots.includes(null),
    excludeCheckoutPython: exclusions.includes(true)
      ? true
      : exclusions.find((exclusion) => exclusion === "discovery"),
  };
}

function readRows<T>(
  database: RuntimeDatabase,
  sql: string,
  ...parameters: (string | number)[]
): T[] {
  const statement = database.prepare(sql);
  try {
    return statement.all(...parameters) as T[];
  } finally {
    // Bun's manually prepared statements otherwise retain Windows file locks after close.
    // Node finalizes its statements when DatabaseSync.close() runs.
    statement.finalize?.();
  }
}

function completedScans(database: RuntimeDatabase): ScanTarget[] {
  const columns = tableColumns(database, "scans");
  return readRows<
    ScanTarget & {
      updated_at: string;
      progress_updated_at: string;
      started_at: string;
    }
  >(
    database,
    `SELECT scans.id, scans.target_path, scans.updated_at, scans.started_at,
        progress.updated_at AS progress_updated_at,
        ${columns.has("repository_generation") ? "scans.repository_generation" : "NULL"} AS repository_generation
      FROM scans JOIN scan_progress AS progress ON progress.scan_id = scans.id
      WHERE scans.status = 'complete' ${columns.has("canceled_at") ? "AND scans.canceled_at IS NULL" : ""}
        ${columns.has("parent_scan_role") ? "AND scans.parent_scan_role IS NOT 'deep_pass'" : ""}`,
  )
    .map((scan) => {
      const updated = timestampOrderKey(scan.updated_at);
      const progress = timestampOrderKey(scan.progress_updated_at);
      return {
        ...scan,
        updatedKey: updated > progress ? updated : progress,
        startedKey: timestampOrderKey(scan.started_at),
      };
    })
    .sort(
      (left, right) =>
        compareOrderKeys(right.updatedKey, left.updatedKey) ||
        compareOrderKeys(right.startedKey, left.startedKey) ||
        compareOrderKeys(left.id, right.id),
    );
}

async function latestTargets(
  scans: ScanTarget[],
  directory: string,
  environment: ProcessEnvironment,
  checkouts: SavedBoundaries,
  signal?: AbortSignal,
): Promise<ScanTarget[]> {
  const paths = [...new Set(scans.map((scan) => scan.target_path))];
  const related = new Map<string, TargetRelation>();
  for (const path of paths)
    if (await sameFile(path, directory)) related.set(path, "same-target");
  let gitMatchingUnavailable = false;
  const caller = await gitMarkerRoot(directory, signal, "outermost");
  if (caller !== null) {
    // Resolve metadata with a host Git, never a Git executable from any candidate checkout.
    const protectedRoots = await savedDiscoveryRoots(
      checkouts,
      [directory, ...checkouts.byTarget.keys()],
      signal,
    );
    const configured = environmentEntry(environment, "CODEX_SECURITY_GIT");
    const inspected =
      configured === "" ||
      (!checkouts.complete && !isAbsolute(configured ?? ""))
        ? { executable: null, environment }
        : await inspectTrustedExecutable(
            configured ?? "git",
            environment,
            protectedRoots,
          );
    for (const key of Object.keys(environment))
      if (key.toUpperCase() === "CODEX_SECURITY_GIT") delete environment[key];
    environment["CODEX_SECURITY_GIT"] = inspected.executable ?? "";
    gitMatchingUnavailable = inspected.executable === null;
    if (inspected.executable !== null) {
      const git = {
        executable: inspected.executable,
        environment: inspected.environment,
      };
      const identity = await gitHistoryIdentity(directory, git, signal);
      const origin = repositoryOrigin(identity.origin);
      for (const path of paths) {
        signal?.throwIfAborted();
        if (identity.commonDirectory === null) break;
        if (related.has(path)) continue;
        const candidate = await gitHistoryIdentity(path, git, signal);
        if (candidate.commonDirectory === null) {
          const enclosing = await gitMarkerRoot(path, signal, "outermost");
          if (enclosing === null) continue;
          const ancestor = await gitHistoryIdentity(enclosing, git, signal);
          if (
            ancestor.commonDirectory !== null &&
            (await sameFile(identity.commonDirectory, ancestor.commonDirectory))
          )
            related.set(path, "shared-ancestor");
          continue;
        }
        if (
          identity.relativePath === null ||
          candidate.relativePath !== identity.relativePath
        )
          continue;
        if (await sameFile(identity.commonDirectory, candidate.commonDirectory))
          related.set(path, "same-target");
        else if (
          origin !== null &&
          repositoryOrigin(candidate.origin) === origin
        )
          related.set(path, "clone");
      }
    }
  }
  const selected: ScanTarget[] = [];
  for (const scan of scans) {
    signal?.throwIfAborted();
    const relation = related.get(scan.target_path) ?? "unrelated";
    // The caller-scoped workbench can recognize a saved generation after its
    // checkout moves. Related paths also constrain the explicitly selected Python.
    if (
      relation === "same-target" ||
      relation === "clone" ||
      (caller !== null && scan.repository_generation != null)
    )
      selected.push({ ...scan, relation });
  }
  if (related.size === 0 && gitMatchingUnavailable)
    throw new CodexSecurityError(
      "No completed saved scan matched this exact path, and Git-based matching across worktrees or clones is unavailable. Use an explicit saved scan ID: codex-security dedupe --scan SCAN_ID",
    );
  return selected;
}

function timestampOrderKey(value: string): string {
  const match =
    /^(\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2})(?:\.([0-9]+))?([Zz]|[+-]\d{2}:\d{2})$/.exec(
      value,
    );
  const seconds = match
    ? Date.parse(`${match[1]}${match[3]}`.toUpperCase())
    : NaN;
  // Legacy naive or malformed rows retain opaque text ordering. The scoped
  // workbench query still owns their diagnostics, without using the host timezone.
  if (!Number.isFinite(seconds)) return `0${value}`;
  const instant = new Date(seconds);
  const whole = instant.toISOString().slice(0, -5);
  // An offset can carry a supported four-digit local year into UTC year 10000.
  const year = String(instant.getUTCFullYear()).padStart(5, "0");
  const digits = match![2] ?? "";
  let fractionEnd = digits.length;
  while (fractionEnd > 0 && digits[fractionEnd - 1] === "0") fractionEnd--;
  const fraction = digits.slice(0, fractionEnd);
  return `${year}${whole.slice(whole.indexOf("-"))}${fraction ? `.${fraction}` : ""}`;
}

function compareOrderKeys(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

// Match the workbench history's host/path identity across HTTPS and SSH origins.
function repositoryOrigin(remote: string | null): string | null {
  if (!remote) return null;
  let host: string;
  let path: string;
  if (remote.includes("://")) {
    let parsed: URL;
    try {
      parsed = new URL(remote);
    } catch {
      return null;
    }
    if (
      !["https:", "ssh:"].includes(parsed.protocol) ||
      parsed.search ||
      parsed.hash
    )
      return null;
    host = parsed.hostname.replace(/^\[|\]$/g, "");
    if (
      parsed.port &&
      parsed.port !== (parsed.protocol === "https:" ? "443" : "22")
    )
      host += `:${parsed.port}`;
    path = remote.match(/^[^:]+:\/\/[^/?#]*([^?#]*)/)?.[1] ?? "";
  } else {
    const colon = remote.indexOf(":");
    if (colon < 0 || /[?#]/.test(remote)) return null;
    host = remote.slice(0, colon).split("@").at(-1)!;
    path = remote.slice(colon + 1);
  }
  path = trimBoundary(path, "/", "/").replace(/\.git$/, "");
  return host && path ? JSON.stringify([host.toLowerCase(), path]) : null;
}

function trimBoundary(
  value: string,
  leading: string,
  trailing: string,
): string {
  let start = 0;
  let end = value.length;
  while (value[start] === leading) start++;
  while (end > start && value[end - 1] === trailing) end--;
  return value.slice(start, end);
}
