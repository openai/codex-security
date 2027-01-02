import { z } from "zod";
import { repositoryOrigin } from "./repository-origin.js";
import { openSqliteDatabase } from "./sqlite.js";
import type { DatabaseSync, StatementSync } from "node:sqlite";
import { scanLookup, shortScanPrefixMessage } from "./workbench-arguments.js";
import { isRecord, nodeErrorCode } from "./record.js";
import type { JsonValue } from "./config.js";
import { environmentEntry } from "./auth.js";
import { inspectTrustedExecutable } from "./trusted-executable.js";
import { access } from "node:fs/promises";
import { isAbsolute, join, resolve, sep, toNamespacedPath } from "node:path";
import {
  gitHistoryIdentity,
  gitMarkerRoot,
  gitProtectionRoots,
} from "./targets.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import type { SavedScanDependencies } from "./saved-scan.js";
import {
  codexSecurityStateDirectory,
  runWorkbench,
  sameFile,
  workbenchEnvironment,
  type ProcessEnvironment,
  type WorkbenchCommandOptions,
} from "./runtime.js";
import { CLI_NAME } from "./version.js";

type TargetRelation = "same-target" | "clone";

interface ScanTarget {
  id: string;
  target_path: string;
  repository_generation?: string | null;
  /** Only caller-relative latest lookups classify targets. */
  relation?: TargetRelation;
}

interface SavedCheckout {
  target_path: string;
  checkout_root: string | null;
}

interface SavedBoundaries {
  targets: string[];
  roots: string[];
  complete: boolean;
}

/** Read saved checkout boundaries before starting tools. The workbench validates the scan. */
export async function savedScanWorkbench(
  requestedId: string | { workflowId: string },
  options: {
    environment: ProcessEnvironment;
    pluginRoot: string;
    currentDirectory: string;
    signal?: AbortSignal;
  },
): Promise<
  SavedScanDependencies["runWorkbench"] & {
    environment: ProcessEnvironment;
    readonly protectedRoots: readonly string[];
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
  if (!latest && targets.length > 1)
    throw new CodexSecurityError(
      `Scan ID prefix "${requestedId}" matches multiple scans; use a longer prefix.`,
    );
  if (
    targets.some(
      (target) =>
        typeof target.target_path !== "string" ||
        target.target_path.includes("\0") ||
        !isAbsolute(target.target_path),
    )
  )
    throw new CodexSecurityError(
      "Saved scan history has no absolute repository target.",
    );

  const protectedRoots = await savedDiscoveryRoots(
    checkouts,
    [options.currentDirectory, ...targets.map((row) => row.target_path)],
    options.signal,
  );
  const workbench: SavedScanDependencies["runWorkbench"] = async (
    args,
    input,
    signal = options.signal,
  ) => {
    signal?.throwIfAborted();
    const execute = (command: readonly string[], payload = input) =>
      runWorkbench(
        {
          environment,
          pluginRoot: options.pluginRoot,
          signal,
          protectedRoot: protectedRoots,
          allowPathLookup: checkouts.complete,
          failureMessage: "Could not read Codex Security scan history",
        },
        command,
        payload,
      );
    if (requestedId === "latest" && args[0] === "list-scans") {
      // The workbench scopes history to the caller's generation and component,
      // even after a worktree moves. Index each scope once, keeping the first match.
      const scoped = new Map<string, Map<string, JsonValue>>();
      const scansAt = async (repository: string) => {
        const cached = scoped.get(repository);
        if (cached) return cached;
        const { scans: rows } = await execute(
          ["list-scans"],
          JSON.stringify({
            repository,
            status: "complete",
            skipUnverifiedRepository: true,
          }),
        );
        const scans = new Map<string, JsonValue>();
        if (Array.isArray(rows)) {
          for (const scan of rows) {
            const id = isRecord(scan) && scan["scanId"];
            if (typeof id === "string" && !scans.has(id)) scans.set(id, scan);
          }
        }
        scoped.set(repository, scans);
        return scans;
      };
      const callerScans = await scansAt(options.currentDirectory);
      for (const { id, relation, target_path } of targets) {
        let selected = callerScans.get(id);
        // Validate a same-origin clone's ownership before using its history.
        if (selected === undefined && relation === "clone")
          selected = (await scansAt(target_path)).get(id);
        if (selected !== undefined) return { scans: [selected] };
      }
      if (environment["CODEX_SECURITY_GIT"] === "") {
        throw new CodexSecurityError(
          `Could not verify the saved checkout automatically without a trusted Git executable. Use an explicit saved scan ID: ${CLI_NAME} dedupe --scan SCAN_ID`,
        );
      }
      return { scans: [] };
    }
    if (args[0] === "get-scan") {
      const target = latest
        ? targets.find((row) => row.id === args[2])
        : targets[0];
      const changed =
        "Saved scan history changed during lookup. Retry the command.";
      if (!target) throw new CodexSecurityError(changed);
      const result = await execute(["get-scan", "--scan-id", target.id]);
      const scan = result["scan"];
      if (
        !isRecord(scan) ||
        scan["scanId"] !== target.id ||
        typeof scan["targetPath"] !== "string" ||
        resolve(scan["targetPath"]) !== resolve(target.target_path)
      )
        throw new CodexSecurityError(changed);
      return result;
    }
    const result = await execute(args);
    if (typeof requestedId !== "string" && args[0] === "finding-workflow") {
      const workflow = result["workflow"];
      if (!isRecord(workflow) || workflow["scanId"] !== targets[0]!.id)
        throw new CodexSecurityError(
          "Saved workflow changed during lookup. Retry the command.",
        );
    }
    return result;
  };
  return Object.assign(workbench, { environment, protectedRoots });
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
        const checkouts = savedCheckouts(database);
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
    else if (environmentEntry(environment, "CODEX_SECURITY_GIT"))
      await selectSavedGit(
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
      `Could not read saved scan targets before tool discovery: ${errorMessage(error)}`,
      { cause: error },
    );
  }
}

function workbenchDatabasePath(environment: ProcessEnvironment): string {
  return join(codexSecurityStateDirectory(environment), "workbench.sqlite3");
}

/** @internal Read executable exclusions before launching an ordinary history command. */
export async function savedCheckoutBoundaries(
  environment: ProcessEnvironment,
): Promise<SavedBoundaries | undefined> {
  return readExistingSnapshot(environment, savedCheckouts);
}

async function readExistingSnapshot<T>(
  environment: ProcessEnvironment,
  select: (database: SnapshotDatabase) => T,
): Promise<T | undefined> {
  const path = workbenchDatabasePath(environment);
  try {
    await access(path);
  } catch (error) {
    if (nodeErrorCode(error) === "ENOENT") return undefined;
    throw error;
  }
  return readSnapshot(path, select);
}

/** @internal Exclude both recorded checkout roots and the currently visible checkouts. */
export async function savedDiscoveryRoots(
  checkouts: SavedBoundaries | undefined,
  paths: readonly string[],
  signal?: AbortSignal,
): Promise<string[]> {
  const targets = [...new Set([...paths, ...(checkouts?.roots ?? [])])];
  const currentRoots = await Promise.all(
    targets.map((path) => gitProtectionRoots(path, signal)),
  );
  return [...new Set([...targets, ...currentRoots.flat()])];
}

const registration = z.object({
  id: z.string().min(1),
  target_path: z.string().min(1),
  target_revision: z.string(),
  status: z.enum(["running", "complete", "failed"]),
  seal_manifest_digest: z.string().nullable(),
  recipe_json: z.string().nullable(),
});

export type RegisteredScanAuthority = NonNullable<
  Awaited<ReturnType<typeof readRegisteredScanAuthority>>
>;

/** Read the original registration before recovery can start another worker. */
export async function readRegisteredScanAuthority(
  scanDirectory: string,
  environment: ProcessEnvironment,
  signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  return readExistingSnapshot(environment, (database) => {
    const fields = Object.keys(registration.shape);
    const columns = tableColumns(database, "scans");
    if (!columns.has("scan_dir") || fields.some((field) => !columns.has(field)))
      return undefined;
    // JSON quoting keeps embedded NULs from truncating identity fields on Node 22.
    const entries = fields.map((field) => `'${field}', ${field}`).join(", ");
    const [row] = readRows<{ registration: string }>(
      database,
      `SELECT json_object(${entries}) AS registration FROM scans WHERE scan_dir = ?`,
      scanDirectory,
    );
    if (!row) return undefined;
    const stored: unknown = JSON.parse(row.registration);
    if (!registration.validate(stored))
      throw new CodexSecurityError("Invalid saved bulk scan registration.");
    const { recipe_json, ...scan } = stored;
    if (!recipe_json) return undefined;
    const recipe: unknown = JSON.parse(recipe_json);
    if (recipe === null) return undefined;
    if (!isRecord(recipe))
      throw new CodexSecurityError("Invalid saved bulk scan recipe.");
    return { ...scan, recipe };
  });
}

/** Include deleted outputs and the extended paths used by older Windows scans. */
export async function registeredScanLookup(
  parent: string,
  environment: ProcessEnvironment,
) {
  const directories = await readExistingSnapshot(environment, (database) => {
    if (!tableColumns(database, "scans").has("scan_dir")) return [];
    return readRows<{ scan_dir: string }>(
      database,
      "SELECT scan_dir FROM scans WHERE instr(scan_dir, ?) = 1 OR instr(scan_dir, ?) = 1",
      parent + sep,
      toNamespacedPath(parent) + sep,
    );
  });
  const paths = new Set(directories?.map((row) => row.scan_dir));
  return (dir: string) => paths.has(dir) || paths.has(toNamespacedPath(dir));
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
      return row && (JSON.parse(row.snapshot) as unknown);
    },
    0,
  );
}

type SnapshotDatabase = Pick<DatabaseSync, "exec" | "close"> & {
  prepare(sql: string): Pick<StatementSync, "all"> & { finalize?(): void };
};

function openHistory(path: string): SnapshotDatabase {
  if (process.platform !== "darwin" || !process.versions["bun"])
    return openSqliteDatabase(path, { readOnly: true });

  // Apple's SQLite needs writable access to initialize missing WAL sidecars.
  // Bun can open an existing database for this without creating a missing one.
  const { Database } = process.getBuiltinModule("bun:sqlite") as {
    Database: new (
      path: string,
      options: { readwrite: true; create: false },
    ) => SnapshotDatabase;
  };
  return new Database(path, { readwrite: true, create: false });
}

function readSnapshot<T>(
  path: string,
  select: (database: SnapshotDatabase) => T,
  timeout: 0 | 5000 = 5000,
): T {
  const database = openHistory(path);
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

// Node 22 truncates raw SQLite text at NUL. Both selectors need the full
// identity before authorizing tool discovery for a checkout.
const scanIdentity = "'id', scans.id, 'target_path', scans.target_path";

function exactTargets(
  database: SnapshotDatabase,
  requestedId: string | { workflowId: string },
): ScanTarget[] {
  function select(where: string, parameter: string) {
    return readRows<{ target: string }>(
      database,
      `SELECT json_object(${scanIdentity}) AS target FROM scans ${where}`,
      parameter,
    ).map(({ target }) => JSON.parse(target) as ScanTarget);
  }
  if (typeof requestedId !== "string") {
    const scanId = tableColumns(database, "finding_workflows").has("scan_id")
      ? "workflow.scan_id"
      : "json_extract(workflow.state_json, '$.scanId')";
    return select(
      `JOIN finding_workflows AS workflow ON scans.id = ${scanId} WHERE workflow.id = ?`,
      requestedId.workflowId,
    );
  }
  const lookup = scanLookup(requestedId);
  if (!lookup) throw new CodexSecurityError(shortScanPrefixMessage);
  if (lookup.uuid !== undefined)
    return select("WHERE scans.id = ?", lookup.uuid);
  return select("WHERE instr(scans.id, ?) = 1 LIMIT 2", lookup.prefix);
}

function tableColumns(database: SnapshotDatabase, table: string): Set<string> {
  return new Set(
    readRows<{ name: string }>(database, `PRAGMA table_info(${table})`).map(
      (row) => row.name,
    ),
  );
}

/** Read registered boundaries without assuming an unversioned scan was outside Git. */
function savedCheckouts(database: SnapshotDatabase): SavedBoundaries {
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
  return {
    targets: rows.map((row) => row.target_path),
    roots: roots.filter((root): root is string => root !== null),
    complete: !roots.includes(null),
  };
}

function readRows<T>(
  database: SnapshotDatabase,
  sql: string,
  ...parameters: (string | number)[]
): T[] {
  const statement = database.prepare(sql);
  try {
    return statement.all(...parameters) as T[];
  } finally {
    // Bun keeps the read lock until manually prepared statements are finalized.
    statement.finalize?.();
  }
}

function completedScans(database: SnapshotDatabase): ScanTarget[] {
  const columns = tableColumns(database, "scans");
  return readRows<{ target: string }>(
    database,
    `SELECT json_object(${scanIdentity},
        'repository_generation',${columns.has("repository_generation") ? "scans.repository_generation" : "NULL"},
        'updated', CAST(scans.updated_at AS TEXT),
        'started', CAST(scans.started_at AS TEXT),
        'progress', CAST(progress.updated_at AS TEXT)) AS target
      FROM scans JOIN scan_progress AS progress ON progress.scan_id = scans.id
      WHERE scans.status = 'complete' ${columns.has("canceled_at") ? "AND scans.canceled_at IS NULL" : ""}`,
  )
    .map(({ target }) => {
      const { updated, started, progress, ...scan } = JSON.parse(
        target,
      ) as ScanTarget & Record<"updated" | "started" | "progress", string>;
      const updateKey = timestampOrderKey(updated);
      const progressKey = timestampOrderKey(progress);
      return {
        ...scan,
        updatedKey: updateKey > progressKey ? updateKey : progressKey,
        startedKey: timestampOrderKey(started),
      };
    })
    .sort(
      (left, right) =>
        compareOrderKeys(right.updatedKey, left.updatedKey) ||
        compareOrderKeys(right.startedKey, left.startedKey) ||
        compareOrderKeys(left.id, right.id),
    );
}

// Pin a trusted host Git or disable it for this workflow, including retries
// after a local deduplication commit whose acknowledgement was lost.
async function selectSavedGit(
  directory: string,
  environment: ProcessEnvironment,
  checkouts: SavedBoundaries,
  signal?: AbortSignal,
) {
  // Resolve metadata with a host Git, never a Git executable from any candidate checkout.
  const protectedRoots = await savedDiscoveryRoots(
    checkouts,
    [directory, ...checkouts.targets],
    signal,
  );
  const configured = environmentEntry(environment, "CODEX_SECURITY_GIT");
  const inspected =
    configured === "" || (!checkouts.complete && !isAbsolute(configured ?? ""))
      ? { executable: null, environment }
      : await inspectTrustedExecutable(
          configured ?? "git",
          environment,
          protectedRoots,
        );
  for (const key of Object.keys(environment))
    if (key.toUpperCase() === "CODEX_SECURITY_GIT") delete environment[key];
  environment["CODEX_SECURITY_GIT"] = inspected.executable ?? "";
  const { executable } = inspected;
  if (executable !== null)
    return { executable, environment: inspected.environment };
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
  const caller = await gitMarkerRoot(directory, signal, "outermost");
  const git =
    caller === null
      ? undefined
      : await selectSavedGit(directory, environment, checkouts, signal);
  if (git) {
    const { commonDirectory, relativePath, origin } = await gitHistoryIdentity(
      directory,
      git,
      signal,
    );
    const remote = repositoryOrigin(origin);
    for (const path of paths) {
      signal?.throwIfAborted();
      if (commonDirectory === null || relativePath === null) break;
      if (related.has(path)) continue;
      const candidate = await gitHistoryIdentity(path, git, signal);
      if (
        candidate.commonDirectory === null ||
        candidate.relativePath !== relativePath
      )
        continue;
      if (await sameFile(commonDirectory, candidate.commonDirectory))
        related.set(path, "same-target");
      else if (
        remote !== undefined &&
        repositoryOrigin(candidate.origin) === remote
      )
        related.set(path, "clone");
    }
  }
  const selected: ScanTarget[] = [];
  for (const scan of scans) {
    signal?.throwIfAborted();
    const relation = related.get(scan.target_path);
    // The caller-scoped workbench can recognize a saved generation after its
    // checkout moves. Related paths also constrain tool discovery.
    if (
      relation !== undefined ||
      (caller !== null && scan.repository_generation != null)
    )
      selected.push({ ...scan, relation });
  }
  if (related.size === 0 && caller !== null && !git)
    throw new CodexSecurityError(
      `No completed saved scan matched this exact path, and Git-based matching across worktrees or clones is unavailable. Use an explicit saved scan ID: ${CLI_NAME} dedupe --scan SCAN_ID`,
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
